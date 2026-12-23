//go:build windows

package elevate

import (
	"errors"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows/svc"
)

func TestDeviceNotifySubscribeParametersLayout(t *testing.T) {
	var p deviceNotifySubscribeParameters
	ptrSize := unsafe.Sizeof(uintptr(0))
	if got := unsafe.Sizeof(p); got != 2*ptrSize {
		t.Fatalf("sizeof(deviceNotifySubscribeParameters) = %d, want %d", got, 2*ptrSize)
	}
	if got := unsafe.Offsetof(p.Callback); got != 0 {
		t.Fatalf("offsetof(Callback) = %d, want 0", got)
	}
	if got := unsafe.Offsetof(p.Context); got != ptrSize {
		t.Fatalf("offsetof(Context) = %d, want %d", got, ptrSize)
	}
}

func TestStartPowerNotifierLiveWindowsAPI(t *testing.T) {
	cb1 := getPowerNotifyCallbackPtr()
	cb2 := getPowerNotifyCallbackPtr()
	if cb1 == 0 || cb1 != cb2 {
		t.Fatalf("expected single reusable process-wide callback pointer, got cb1=%x cb2=%x", cb1, cb2)
	}

	sub1, err := StartPowerNotifier(func(string) {})
	if err != nil {
		t.Fatalf("StartPowerNotifier #1 against live powrprof.dll failed: %v", err)
	}
	if sub1.handle == 0 {
		t.Fatal("expected non-zero live HPOWERNOTIFY handle")
	}
	sub2, err := StartPowerNotifier(func(string) {})
	if err != nil {
		_ = sub1.Close()
		t.Fatalf("StartPowerNotifier #2 against live powrprof.dll failed: %v", err)
	}
	if sub2.handle == 0 || sub2.handle == sub1.handle {
		_ = sub1.Close()
		_ = sub2.Close()
		t.Fatalf("expected distinct live HPOWERNOTIFY handles, got %x and %x", sub1.handle, sub2.handle)
	}

	if err := sub1.Close(); err != nil {
		t.Fatalf("sub1.Close() #1 failed: %v", err)
	}
	if err := sub1.Close(); err != nil {
		t.Fatalf("sub1.Close() #2 (idempotent) failed: %v", err)
	}
	if err := sub2.Close(); err != nil {
		t.Fatalf("sub2.Close() failed: %v", err)
	}

	powerSubMu.RLock()
	_, still1 := powerSubs[sub1.token]
	_, still2 := powerSubs[sub2.token]
	powerSubMu.RUnlock()
	if still1 || still2 {
		t.Fatalf("closed subscriptions still present in registry: sub1=%v sub2=%v", still1, still2)
	}
}

func TestPowerNotifyCallbackMasksUpper32BitsAndMapsEvents(t *testing.T) {
	var (
		mu     sync.Mutex
		events []string
	)
	done := make(chan struct{})
	ops := powerNotifyOps{
		register: func(flags uint32, recipient *deviceNotifySubscribeParameters) (uintptr, error) {
			if flags != deviceNotifyCallback {
				t.Errorf("flags = 0x%x, want DEVICE_NOTIFY_CALLBACK (0x%x)", flags, deviceNotifyCallback)
			}
			if recipient == nil || recipient.Callback == 0 || recipient.Context == 0 {
				t.Errorf("invalid recipient params: %+v", recipient)
			}
			return 0x1001, nil
		},
		unregister: func(handle uintptr) error { return nil },
	}

	sub, err := startPowerNotifierWithOps(func(ev string) {
		mu.Lock()
		events = append(events, ev)
		n := len(events)
		mu.Unlock()
		if n == 3 {
			close(done)
		}
	}, ops, 0xCAFE, time.Second)
	if err != nil {
		t.Fatalf("startPowerNotifierWithOps: %v", err)
	}
	defer sub.Close()

	// On Windows x64, upper 32 bits of the ULONG Type register are undefined.
	// Verify powerNotifyOSCallback masks to uint32 cleanly and ignores unknown codes.
	const highBits = ^uintptr(0xffffffff)
	powerNotifyOSCallback(sub.token, highBits|uintptr(0x9999), 0) // ignored
	powerNotifyOSCallback(sub.token, highBits|uintptr(pbtAPMSuspend), 0)
	powerNotifyOSCallback(sub.token, highBits|uintptr(pbtAPMResumeAutomatic), 0)
	powerNotifyOSCallback(sub.token, highBits|uintptr(pbtAPMSuspend), 0)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for events, got %v", events)
	}

	mu.Lock()
	got := strings.Join(events, ",")
	mu.Unlock()
	if got != "suspend,resume-auto,suspend" {
		t.Fatalf("events = %q, want %q", got, "suspend,resume-auto,suspend")
	}
}

func TestPowerNotifyDispatcherPreservesOrderCoalescesDuplicatesAndKeepsLatestOnOverflow(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var (
		mu     sync.Mutex
		events []string
	)
	var firstOnce sync.Once
	d := newPowerEventDispatcher(func(ev string) {
		firstOnce.Do(func() {
			close(entered)
			<-release
		})
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	defer d.stop(time.Second)

	d.enqueue("suspend")
	<-entered

	// Duplicate consecutive resumes collapse cleanly.
	d.enqueue("resume")
	d.enqueue("resume")
	d.enqueue("resume")

	// Flood more than powerNotifyQueueCap alternating transitions ending in "resume".
	for i := 0; i < powerNotifyQueueCap+10; i++ {
		if i%2 == 0 {
			d.enqueue("suspend")
		} else {
			d.enqueue("resume")
		}
	}
	// Ensure final queued transition is "resume".
	d.enqueue("resume")

	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		d.mu.Lock()
		empty := len(d.queue) == 0
		d.mu.Unlock()
		if empty {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	d.stop(time.Second)

	mu.Lock()
	got := append([]string(nil), events...)
	mu.Unlock()
	if len(got) < 2 {
		t.Fatalf("expected >= 2 events, got %v", got)
	}
	if got[0] != "suspend" {
		t.Fatalf("first event = %q, want suspend", got[0])
	}
	if got[len(got)-1] != "resume" {
		t.Fatalf("final transition lost on overflow: got %q, want resume (all=%v)", got[len(got)-1], got)
	}
	// Verify no adjacent duplicates inside the drained post-first burst.
	for i := 2; i < len(got); i++ {
		if got[i] == got[i-1] {
			t.Fatalf("consecutive duplicate %q was not coalesced in %v", got[i], got)
		}
	}
}

func TestPowerNotifyCloseDuringInFlightCallbackNeverDeadlocks(t *testing.T) {
	cbInFlight := make(chan struct{})
	allowCbExit := make(chan struct{})
	unregEntered := make(chan struct{})
	unregDone := make(chan struct{})

	var subRef atomic.Pointer[PowerNotifier]
	var deliveredAfterClose atomic.Int32
	var closedFlag atomic.Bool

	ops := powerNotifyOps{
		register: func(uint32, *deviceNotifySubscribeParameters) (uintptr, error) {
			return 0x2002, nil
		},
		unregister: func(handle uintptr) error {
			// Real PowerUnregisterSuspendResumeNotification waits synchronously for any
			// in-flight OS callback to return. Verify this never deadlocks against powerSubMu.
			close(unregEntered)
			// Simulate an OS thread invoking powerNotifyOSCallback concurrently during unregister!
			if s := subRef.Load(); s != nil {
				powerNotifyOSCallback(s.token, uintptr(pbtAPMResumeAutomatic), 0)
			}
			<-allowCbExit
			close(unregDone)
			return nil
		},
	}

	sub, err := startPowerNotifierWithOps(func(string) {
		if closedFlag.Load() {
			deliveredAfterClose.Add(1)
		}
	}, ops, 0xBEEF, time.Second)
	if err != nil {
		t.Fatalf("startPowerNotifierWithOps: %v", err)
	}
	subRef.Store(sub)

	// Simulate an in-flight OS callback thread that calls back right around Close().
	go func() {
		powerNotifyOSCallback(sub.token, uintptr(pbtAPMSuspend), 0)
		close(cbInFlight)
	}()
	<-cbInFlight

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- sub.Close()
	}()

	select {
	case <-unregEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("Close() did not reach ops.unregister promptly")
	}

	close(allowCbExit)
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close() returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close() deadlocked while waiting for unregister/callback")
	}

	closedFlag.Store(true)
	// Late callback after Close() must be silently dropped.
	powerNotifyOSCallback(sub.token, uintptr(pbtAPMResumeSuspend), 0)
	time.Sleep(20 * time.Millisecond)
	if got := deliveredAfterClose.Load(); got != 0 {
		t.Fatalf("expected 0 events delivered after Close(), got %d", got)
	}
}

func TestPowerNotifyRegistrationFailureCleansUpRegistryAndPinner(t *testing.T) {
	cases := []struct {
		name string
		reg  func(uint32, *deviceNotifySubscribeParameters) (uintptr, error)
	}{
		{
			name: "os error",
			reg: func(uint32, *deviceNotifySubscribeParameters) (uintptr, error) {
				return 0, errors.New("simulated ERROR_NOT_SUPPORTED")
			},
		},
		{
			name: "null handle with nil error",
			reg: func(uint32, *deviceNotifySubscribeParameters) (uintptr, error) {
				return 0, nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			beforeCount := func() int {
				powerSubMu.RLock()
				defer powerSubMu.RUnlock()
				return len(powerSubs)
			}()
			ops := powerNotifyOps{
				register:   tc.reg,
				unregister: func(uintptr) error { return nil },
			}
			sub, err := startPowerNotifierWithOps(func(string) {}, ops, 0x1234, time.Second)
			if err == nil || sub != nil {
				t.Fatalf("expected registration failure, got sub=%v err=%v", sub, err)
			}
			powerSubMu.RLock()
			afterCount := len(powerSubs)
			powerSubMu.RUnlock()
			if afterCount != beforeCount {
				t.Fatalf("failed registration leaked powerSubs entry: before=%d after=%d", beforeCount, afterCount)
			}
		})
	}
	// Force GC cycles to verify pinner.Unpin() was called on all failed registrations (no pinnerLeakPanic).
	runtime.GC()
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
}

func TestPowerNotifyUnregisterFailureRetainsPinnerWithoutGCPanic(t *testing.T) {
	var delivered atomic.Int32
	ops := powerNotifyOps{
		register: func(uint32, *deviceNotifySubscribeParameters) (uintptr, error) {
			return 0x3003, nil
		},
		unregister: func(uintptr) error {
			return errors.New("simulated unregister failure")
		},
	}

	var token uintptr
	func() {
		sub, err := startPowerNotifierWithOps(func(string) {
			delivered.Add(1)
		}, ops, 0x4567, time.Second)
		if err != nil {
			t.Fatalf("startPowerNotifierWithOps: %v", err)
		}
		token = sub.token
		t.Cleanup(func() {
			// Clean up the synthetic test-only retained entry after GC checks finish.
			powerSubMu.Lock()
			for i := len(leakedPowerPinners) - 1; i >= 0; i-- {
				if leakedPowerPinners[i] == sub {
					leakedPowerPinners[i].pinner.Unpin()
					leakedPowerPinners = append(leakedPowerPinners[:i], leakedPowerPinners[i+1:]...)
					break
				}
			}
			powerSubMu.Unlock()
		})
		if err := sub.Close(); err == nil {
			t.Fatal("expected Close() to propagate unregister failure")
		}
	}()

	// Trigger GC after local reference goes out of scope: retained pinner must NOT panic.
	runtime.GC()
	runtime.GC()
	time.Sleep(20 * time.Millisecond)

	// Late OS callback after failed unregister must still be ignored because token was deleted.
	powerNotifyOSCallback(token, uintptr(pbtAPMResumeAutomatic), 0)
	time.Sleep(20 * time.Millisecond)
	if got := delivered.Load(); got != 0 {
		t.Fatalf("late callback after failed unregister delivered %d events, want 0", got)
	}
}

func TestSvcHandlerExecuteRegistersAndCleansUpNativePowerNotify(t *testing.T) {
	t.Run("registers after Running, preserves sources, and unregisters before stopFn", func(t *testing.T) {
		var (
			mu          sync.Mutex
			lifecycle   []string
			gotEvents   []string
			diagLogs    []string
			registered  = make(chan *PowerNotifier, 1)
			eventsReady = make(chan struct{})
		)
		recordLife := func(step string) {
			mu.Lock()
			lifecycle = append(lifecycle, step)
			mu.Unlock()
		}

		fakeOps := powerNotifyOps{
			register: func(uint32, *deviceNotifySubscribeParameters) (uintptr, error) {
				recordLife("power-register")
				return 0x5005, nil
			},
			unregister: func(uintptr) error {
				recordLife("power-unregister")
				return nil
			},
		}

		h := &svcHandler{
			runFn: func(stopCh <-chan struct{}) error {
				<-stopCh
				return nil
			},
			stopFn: func() {
				recordLife("stopFn")
			},
			onPowerEvent: func(ev, source string) {
				mu.Lock()
				gotEvents = append(gotEvents, source+":"+ev)
				n := len(gotEvents)
				mu.Unlock()
				if n == 3 {
					close(eventsReady)
				}
			},
			onDiagLog: func(_ int, msg string) {
				mu.Lock()
				diagLogs = append(diagLogs, msg)
				mu.Unlock()
			},
			registerPowerFn: func(onEvent func(event string)) (*PowerNotifier, error) {
				sub, err := startPowerNotifierWithOps(onEvent, fakeOps, 0x9999, time.Second)
				if err == nil {
					registered <- sub
				}
				return sub, err
			},
		}

		reqCh := make(chan svc.ChangeRequest, 8)
		changes := make(chan svc.Status, 8)
		execDone := make(chan struct{})

		go func() {
			defer close(execDone)
			h.Execute(nil, reqCh, changes)
		}()

		// Consume StartPending and Running BEFORE expecting native power registration.
		st1 := <-changes
		if st1.State != svc.StartPending {
			t.Fatalf("first state = %v, want StartPending", st1.State)
		}
		st2 := <-changes
		if st2.State != svc.Running {
			t.Fatalf("second state = %v, want Running", st2.State)
		}
		recordLife("observed-Running")

		var sub *PowerNotifier
		select {
		case sub = <-registered:
		case <-time.After(2 * time.Second):
			t.Fatal("native PowerNotifier was not registered after svc.Running")
		}

		// Deliver 1 native Modern Standby callback + 2 legacy SCM PowerEvents.
		powerNotifyOSCallback(sub.token, uintptr(pbtAPMSuspend), 0)
		reqCh <- svc.ChangeRequest{Cmd: svc.PowerEvent, EventType: pbtAPMSuspend}
		reqCh <- svc.ChangeRequest{Cmd: svc.PowerEvent, EventType: pbtAPMResumeSuspend}

		select {
		case <-eventsReady:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for power events, got %v", gotEvents)
		}

		// Trigger svc.Stop and verify unregister runs BEFORE stopFn.
		reqCh <- svc.ChangeRequest{Cmd: svc.Stop}
		st3 := <-changes
		if st3.State != svc.StopPending {
			t.Fatalf("stop state = %v, want StopPending", st3.State)
		}
		select {
		case <-execDone:
		case <-time.After(2 * time.Second):
			t.Fatal("svcHandler.Execute did not exit after svc.Stop")
		}

		mu.Lock()
		evJoined := strings.Join(gotEvents, ",")
		lifeJoined := strings.Join(lifecycle, ",")
		diagJoined := strings.Join(diagLogs, "|")
		mu.Unlock()

		if !strings.Contains(evJoined, "windows-powernotify:suspend") ||
			!strings.Contains(evJoined, "windows-service:suspend") ||
			!strings.Contains(evJoined, "windows-service:resume-user") {
			t.Fatalf("missing expected power events: %q", evJoined)
		}
		// SCM suspend must precede SCM resume.
		idxScmSus := strings.Index(evJoined, "windows-service:suspend")
		idxScmRes := strings.Index(evJoined, "windows-service:resume-user")
		if idxScmSus > idxScmRes {
			t.Fatalf("SCM events reordered: %q", evJoined)
		}
		idxUnreg := strings.Index(lifeJoined, "power-unregister")
		idxStop := strings.Index(lifeJoined, "stopFn")
		if idxUnreg < 0 || idxStop < 0 || idxUnreg > idxStop {
			t.Fatalf("expected power-unregister before stopFn, got lifecycle=%q", lifeJoined)
		}
		if !strings.Contains(diagJoined, "registered native Windows suspend/resume notification") {
			t.Fatalf("expected registration diagnostic log, got %q", diagJoined)
		}
	})

	t.Run("registration failure degrades gracefully and errCh exit still unregisters", func(t *testing.T) {
		var (
			diagMsg      string
			unregistered atomic.Bool
			stopCalled   atomic.Bool
		)
		h1 := &svcHandler{
			runFn: func(stopCh <-chan struct{}) error {
				<-stopCh
				return nil
			},
			stopFn:       func() { stopCalled.Store(true) },
			onPowerEvent: func(string, string) {},
			onDiagLog:    func(_ int, msg string) { diagMsg = msg },
			registerPowerFn: func(func(string)) (*PowerNotifier, error) {
				return nil, errors.New("simulated unavailable API")
			},
		}
		reqCh := make(chan svc.ChangeRequest, 4)
		changes := make(chan svc.Status, 4)
		done1 := make(chan struct{})
		go func() {
			defer close(done1)
			h1.Execute(nil, reqCh, changes)
		}()
		<-changes // StartPending
		<-changes // Running
		reqCh <- svc.ChangeRequest{Cmd: svc.Stop}
		<-changes // StopPending
		<-done1
		if !stopCalled.Load() || !strings.Contains(diagMsg, "unavailable") {
			t.Fatalf("expected graceful fallback on register failure: stopCalled=%v diag=%q", stopCalled.Load(), diagMsg)
		}

		// Verify unexpected runFn exit (errCh path) also unregisters PowerNotifier before stopFn.
		runRelease := make(chan struct{})
		registeredCh := make(chan struct{})
		fakeOps := powerNotifyOps{
			register: func(uint32, *deviceNotifySubscribeParameters) (uintptr, error) {
				close(registeredCh)
				return 0x6006, nil
			},
			unregister: func(uintptr) error {
				unregistered.Store(true)
				return nil
			},
		}
		h2 := &svcHandler{
			runFn: func(stopCh <-chan struct{}) error {
				<-runRelease
				return errors.New("tcp listener exited")
			},
			stopFn:       func() {},
			onPowerEvent: func(string, string) {},
			registerPowerFn: func(onEvent func(event string)) (*PowerNotifier, error) {
				return startPowerNotifierWithOps(onEvent, fakeOps, 0x8888, time.Second)
			},
		}
		changes2 := make(chan svc.Status, 4)
		done2 := make(chan struct{})
		go func() {
			defer close(done2)
			h2.Execute(nil, make(chan svc.ChangeRequest), changes2)
		}()
		<-changes2 // StartPending
		<-changes2 // Running
		<-registeredCh
		close(runRelease)
		<-changes2 // StopPending
		<-done2
		if !unregistered.Load() {
			t.Fatal("errCh exit path did not unregister native PowerNotifier")
		}
	})
}
