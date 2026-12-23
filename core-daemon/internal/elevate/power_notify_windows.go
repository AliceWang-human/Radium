//go:build windows

package elevate

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	deviceNotifyCallback = 0x00000002

	pbtAPMSuspend         = 0x0004
	pbtAPMResumeSuspend   = 0x0007
	pbtAPMResumeAutomatic = 0x0012

	powerNotifyQueueCap         = 16
	defaultPowerCloseWaitWindow = 2 * time.Second
)

// deviceNotifySubscribeParameters matches Win32 DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS
// in powrprof.h / winuser.h. Kept pinned via runtime.Pinner for the entire registration
// lifetime so the OS can safely inspect it until PowerUnregisterSuspendResumeNotification returns.
type deviceNotifySubscribeParameters struct {
	Callback uintptr
	Context  uintptr
}

type powerNotifyOps struct {
	register   func(flags uint32, recipient *deviceNotifySubscribeParameters) (uintptr, error)
	unregister func(handle uintptr) error
}

var (
	powrprofDLL                            = windows.NewLazySystemDLL("powrprof.dll")
	procPowerRegisterSuspendResumeNotify   = powrprofDLL.NewProc("PowerRegisterSuspendResumeNotification")
	procPowerUnregisterSuspendResumeNotify = powrprofDLL.NewProc("PowerUnregisterSuspendResumeNotification")

	defaultPowerNotifyOps = powerNotifyOps{
		register:   winPowerRegisterSuspendResume,
		unregister: winPowerUnregisterSuspendResume,
	}

	powerCallbackOnce sync.Once
	powerCallbackPtr  uintptr

	powerSubMu         sync.RWMutex
	powerSubSeq        atomic.Uintptr
	powerSubs          = make(map[uintptr]*PowerNotifier)
	leakedPowerPinners []*PowerNotifier
)

func winPowerRegisterSuspendResume(flags uint32, recipient *deviceNotifySubscribeParameters) (uintptr, error) {
	if err := procPowerRegisterSuspendResumeNotify.Find(); err != nil {
		return 0, fmt.Errorf("PowerRegisterSuspendResumeNotification unavailable: %w", err)
	}
	var handle uintptr
	r1, _, _ := procPowerRegisterSuspendResumeNotify.Call(
		uintptr(flags),
		uintptr(unsafe.Pointer(recipient)),
		uintptr(unsafe.Pointer(&handle)),
	)
	if r1 != 0 {
		return 0, fmt.Errorf("PowerRegisterSuspendResumeNotification failed: %w", syscall.Errno(r1))
	}
	if handle == 0 {
		return 0, errors.New("PowerRegisterSuspendResumeNotification returned null handle")
	}
	return handle, nil
}

func winPowerUnregisterSuspendResume(handle uintptr) error {
	if handle == 0 {
		return nil
	}
	if err := procPowerUnregisterSuspendResumeNotify.Find(); err != nil {
		return fmt.Errorf("PowerUnregisterSuspendResumeNotification unavailable: %w", err)
	}
	r1, _, _ := procPowerUnregisterSuspendResumeNotify.Call(handle)
	if r1 != 0 {
		return fmt.Errorf("PowerUnregisterSuspendResumeNotification failed: %w", syscall.Errno(r1))
	}
	return nil
}

// getPowerNotifyCallbackPtr allocates exactly one process-wide Win32 callback slot so
// repeated registrations (or tests) never exhaust Go's fixed Windows callback table.
func getPowerNotifyCallbackPtr() uintptr {
	powerCallbackOnce.Do(func() {
		powerCallbackPtr = windows.NewCallback(powerNotifyOSCallback)
	})
	return powerCallbackPtr
}

// mapPowerBroadcastEvent maps Win32 PBT_APM* power broadcast codes to distinct HacBox power events
// so downstream recovery can distinguish automatic wake (0x12) from subsequent user activity (0x07).
func mapPowerBroadcastEvent(eventType uint32) (string, bool) {
	switch eventType {
	case pbtAPMSuspend:
		return "suspend", true
	case pbtAPMResumeAutomatic:
		return "resume-auto", true
	case pbtAPMResumeSuspend:
		return "resume-user", true
	default:
		return "", false
	}
}

// powerNotifyOSCallback is invoked by Windows on an OS threadpool thread.
// Per Windows x64 ABI, ULONG Type occupies the lower 32 bits of the second register,
// so we explicitly narrow eventType via uint32(eventType).
// The callback MUST NOT block, call PowerUnregisterSuspendResumeNotification, or acquire server locks.
func powerNotifyOSCallback(ctxToken, eventType, _ uintptr) uintptr {
	ev, ok := mapPowerBroadcastEvent(uint32(eventType))
	if !ok {
		return 0
	}
	powerSubMu.RLock()
	sub := powerSubs[ctxToken]
	if sub != nil {
		sub.enqueue(ev)
	}
	powerSubMu.RUnlock()
	return 0
}

// powerEventDispatcher serializes power notifications on a single dedicated goroutine so
// rapid suspend -> resume transitions are delivered in strict FIFO order without ever
// blocking OS callbacks or the Windows SCM handler.
type powerEventDispatcher struct {
	mu         sync.Mutex
	closed     bool
	queue      []string
	wakeCh     chan struct{}
	stopCh     chan struct{}
	workerDone chan struct{}
	onEvent    func(event string)
}

func newPowerEventDispatcher(onEvent func(event string)) *powerEventDispatcher {
	d := &powerEventDispatcher{
		queue:      make([]string, 0, 4),
		wakeCh:     make(chan struct{}, 1),
		stopCh:     make(chan struct{}),
		workerDone: make(chan struct{}),
		onEvent:    onEvent,
	}
	go d.loop()
	return d
}

func (d *powerEventDispatcher) enqueue(ev string) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	// Coalesce consecutive identical transitions (e.g. PBT_APMRESUMEAUTOMATIC + PBT_APMRESUMESUSPEND)
	// while strictly preserving alternating suspend <-> resume ordering.
	if n := len(d.queue); n > 0 && d.queue[n-1] == ev {
		d.mu.Unlock()
		return
	}
	if len(d.queue) >= powerNotifyQueueCap {
		// Drop oldest so the latest power state transition is never lost under backpressure.
		copy(d.queue, d.queue[1:])
		d.queue[len(d.queue)-1] = ev
	} else {
		d.queue = append(d.queue, ev)
	}
	d.mu.Unlock()

	select {
	case d.wakeCh <- struct{}{}:
	default:
	}
}

func (d *powerEventDispatcher) loop() {
	defer close(d.workerDone)
	for {
		d.mu.Lock()
		if d.closed {
			d.queue = nil
			d.mu.Unlock()
			return
		}
		if len(d.queue) == 0 {
			d.mu.Unlock()
			select {
			case <-d.wakeCh:
				continue
			case <-d.stopCh:
				return
			}
		}
		ev := d.queue[0]
		copy(d.queue, d.queue[1:])
		d.queue[len(d.queue)-1] = ""
		d.queue = d.queue[:len(d.queue)-1]
		fn := d.onEvent
		d.mu.Unlock()

		if fn != nil {
			fn(ev)
		}
	}
}

func (d *powerEventDispatcher) stop(waitTimeout time.Duration) {
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		d.queue = nil
		close(d.stopCh)
	}
	d.mu.Unlock()

	if waitTimeout <= 0 {
		return
	}
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()
	select {
	case <-d.workerDone:
	case <-timer.C:
	}
}

// PowerNotifier manages a native Windows PowerRegisterSuspendResumeNotification subscription
// so both Session 0 Windows Services (HacBoxCoreService) and headless/elevated Windows daemons
// receive Modern Standby (S0ix) and S3 suspend/resume events directly from the OS.
type PowerNotifier struct {
	token           uintptr
	handle          uintptr
	params          *deviceNotifySubscribeParameters
	pinner          runtime.Pinner
	ops             powerNotifyOps
	dispatcher      *powerEventDispatcher
	closeWaitWindow time.Duration

	closeOnce sync.Once
	closeErr  error
}

// StartPowerNotifier registers a native Windows suspend/resume notification callback using
// PowerRegisterSuspendResumeNotification(DEVICE_NOTIFY_CALLBACK). Call Close() on shutdown.
func StartPowerNotifier(onEvent func(event string)) (*PowerNotifier, error) {
	return startPowerNotifierWithOps(onEvent, defaultPowerNotifyOps, getPowerNotifyCallbackPtr(), defaultPowerCloseWaitWindow)
}

func startPowerNotifierWithOps(
	onEvent func(event string),
	ops powerNotifyOps,
	cbPtr uintptr,
	closeWait time.Duration,
) (*PowerNotifier, error) {
	if onEvent == nil {
		return nil, errors.New("onEvent callback is required")
	}
	if ops.register == nil || ops.unregister == nil {
		return nil, errors.New("powerNotifyOps register/unregister must be non-nil")
	}

	token := powerSubSeq.Add(1)
	if token == 0 {
		token = powerSubSeq.Add(1)
	}
	params := &deviceNotifySubscribeParameters{
		Callback: cbPtr,
		Context:  token,
	}
	sub := &PowerNotifier{
		token:           token,
		params:          params,
		ops:             ops,
		dispatcher:      newPowerEventDispatcher(onEvent),
		closeWaitWindow: closeWait,
	}
	sub.pinner.Pin(params)

	// Register token BEFORE calling Win32 so even a synchronous callback during registration succeeds.
	powerSubMu.Lock()
	powerSubs[token] = sub
	powerSubMu.Unlock()

	handle, err := ops.register(deviceNotifyCallback, params)
	if err == nil && handle == 0 {
		err = errors.New("PowerRegisterSuspendResumeNotification returned null handle")
	}
	if err != nil {
		powerSubMu.Lock()
		delete(powerSubs, token)
		powerSubMu.Unlock()
		sub.dispatcher.stop(closeWait)
		sub.pinner.Unpin()
		return nil, err
	}
	sub.handle = handle
	return sub, nil
}

func (n *PowerNotifier) enqueue(ev string) {
	if n == nil || n.dispatcher == nil {
		return
	}
	n.dispatcher.enqueue(ev)
}

// Close unregisters the OS power notification callback and shuts down the event dispatcher.
// Safe to call multiple times or concurrently. Never holds powerSubMu across OS unregister.
func (n *PowerNotifier) Close() error {
	if n == nil {
		return nil
	}
	n.closeOnce.Do(func() {
		// 1. Detach from global callback table FIRST (no lock held during OS unregister!).
		powerSubMu.Lock()
		delete(powerSubs, n.token)
		powerSubMu.Unlock()

		// 2. Mark dispatcher closed so any callback that already looked up `n` drops events
		// without blocking, allowing PowerUnregisterSuspendResumeNotification to return promptly.
		n.dispatcher.mu.Lock()
		if !n.dispatcher.closed {
			n.dispatcher.closed = true
			n.dispatcher.queue = nil
			close(n.dispatcher.stopCh)
		}
		n.dispatcher.mu.Unlock()

		// 3. Unregister OS notification with NO locks held (safe against in-flight callbacks).
		if n.handle != 0 {
			n.closeErr = n.ops.unregister(n.handle)
			if n.closeErr == nil {
				n.handle = 0
				// Only unpin params after OS confirms unregistration succeeded.
				n.pinner.Unpin()
			} else {
				// If OS unregister failed, keep `n` (and thus `n.pinner` + `n.params`) rooted
				// so Go's runtime.Pinner finalizer never panics on GC and the OS cannot observe
				// a use-after-free.
				powerSubMu.Lock()
				leakedPowerPinners = append(leakedPowerPinners, n)
				powerSubMu.Unlock()
			}
		} else {
			n.pinner.Unpin()
		}

		// 4. Wait boundedly for any already-running onEvent call to exit cleanly.
		if n.closeWaitWindow > 0 {
			timer := time.NewTimer(n.closeWaitWindow)
			defer timer.Stop()
			select {
			case <-n.dispatcher.workerDone:
			case <-timer.C:
			}
		}
	})
	return n.closeErr
}
