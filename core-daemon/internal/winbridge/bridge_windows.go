//go:build windows

package winbridge

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/windows"
)

// Exact WinDivert 2.2 ABI constants from official windivert.h
const (
	winDivertLayerNetwork = 0

	winDivertShutdownBoth = 3

	winDivertParamQueueLength = 0
	winDivertParamQueueTime   = 1
	winDivertParamQueueSize   = 2

	addrFlagSniffed     uint32 = 1 << 16
	addrFlagOutbound    uint32 = 1 << 17
	addrFlagLoopback    uint32 = 1 << 18
	addrFlagImpostor    uint32 = 1 << 19
	addrFlagIPv6        uint32 = 1 << 20
	addrFlagIPChecksum  uint32 = 1 << 21
	addrFlagTCPChecksum uint32 = 1 << 22
	addrFlagUDPChecksum uint32 = 1 << 23

	afInet  = 2
	afInet6 = 23

	tcpTableOwnerPIDAll = 5
	udpTableOwnerPID    = 1

	reinjectErrFlushInterval  = 15 * time.Second
	defaultStopWaitTimeout    = 3 * time.Second
	failedShutdownWaitTimeout = 250 * time.Millisecond
	maxUDPQueuedPerKey        = 16
	maxUDPInflightCreates     = 128
)

// winDivertFilter captures outbound non-loopback TCP & UDP (IPv4 + IPv6) while bypassing
// critical OS network-bringup and link-local control traffic directly in the kernel filter:
//   - IPv4 DHCPv4 UDP port pairs (68->67 client, 67->68 server)
//   - IPv6 DHCPv6 UDP port pairs (546->547 client, 547->546 server)
//   - IPv4 multicast (224.0.0.0/4) and limited broadcast (255.255.255.255)
//   - IPv6 multicast (ff00::/8)
const winDivertFilter = "outbound and !loopback and (tcp or udp) and (ip or ipv6)" +
	" and (!ip or !udp or ((udp.SrcPort != 68 or udp.DstPort != 67) and (udp.SrcPort != 67 or udp.DstPort != 68)))" +
	" and (!ipv6 or !udp or ((udp.SrcPort != 546 or udp.DstPort != 547) and (udp.SrcPort != 547 or udp.DstPort != 546)))" +
	" and (!ip or ((ip.DstAddr < 224.0.0.0 or ip.DstAddr > 239.255.255.255) and ip.DstAddr != 255.255.255.255))" +
	" and (!ipv6 or ipv6.DstAddr < ff00::)"

// WinDivertAddress mirrors WINDIVERT_ADDRESS (80 bytes exact on amd64/arm64).
type WinDivertAddress struct {
	Timestamp int64
	Flags     uint32
	Reserved2 uint32
	Data      [64]byte
}

func (a *WinDivertAddress) ifIdx() uint32 {
	return binary.LittleEndian.Uint32(a.Data[0:4])
}

type Config struct {
	CoreExecPath  string
	MixedPort     int
	ProxyDialer   N.Dialer
	BypassMode    bool // false = intercept ONLY matched apps (ProxyBridge default), true = intercept all EXCEPT matched apps
	Entries       []model.PerAppEntry
	LogFunc       func(level int, msg string)
	OnFatalError  func(reason string)
	OnStateChange func(active bool, reason string)
}

type processMatcher struct {
	bypassMode bool
	regexes    []*regexp.Regexp
	names      map[string]bool
}

func newProcessMatcher(bypassMode bool, entries []model.PerAppEntry) *processMatcher {
	pm := &processMatcher{
		bypassMode: bypassMode,
		names:      make(map[string]bool),
	}
	for _, e := range entries {
		if !e.Enabled {
			continue
		}
		rx, pn := config.CompilePerAppEntryRegex(e)
		if rx != "" {
			if compiled, err := regexp.Compile(rx); err == nil {
				pm.regexes = append(pm.regexes, compiled)
			}
		}
		if pn != "" {
			pm.names[strings.ToLower(pn)] = true
		}
	}
	return pm
}

func (pm *processMatcher) isEmpty() bool {
	return len(pm.regexes) == 0 && len(pm.names) == 0
}

func (pm *processMatcher) shouldIntercept(execPath string) bool {
	if execPath == "" {
		return pm.bypassMode
	}
	matched := false
	base := strings.ToLower(filepath.Base(execPath))
	if pm.names[base] {
		matched = true
	} else {
		for _, rx := range pm.regexes {
			if rx.MatchString(execPath) {
				matched = true
				break
			}
		}
	}
	if pm.bypassMode {
		return !matched
	}
	return matched
}

type natKey struct {
	remoteIP   netip.Addr
	clientPort uint16
}

type tcpNatEntry struct {
	origDstPort uint16
	pid         uint32
	execPath    string
	lastSeen    atomic.Int64
	activeConns atomic.Int32
}

type udpKey struct {
	srcIP   netip.Addr
	srcPort uint16
}

type udpSession struct {
	key        udpKey
	origIfIdx  uint32
	origSubIdx uint32
	isV6       bool
	conn       net.PacketConn
	cancel     context.CancelFunc
	lastActive atomic.Int64

	writeMu sync.Mutex
	writeQ  []udpQueuedPacket
	writing bool
}

type udpQueuedPacket struct {
	dstIP   netip.Addr
	dstPort uint16
	payload []byte
}

type udpPendingCreate struct {
	queued []udpQueuedPacket
}

type pidCacheItem struct {
	execPath string
	expireAt int64
}

type divertOps struct {
	open          func(filterBytes []byte) (syscall.Handle, error)
	recv          func(h syscall.Handle, pkt []byte, addr *WinDivertAddress) (uint32, error)
	send          func(h syscall.Handle, pkt []byte, addr *WinDivertAddress) (uint32, error)
	shutdown      func(h syscall.Handle, how uint32) error
	close         func(h syscall.Handle) error
	setParam      func(h syscall.Handle, param uint32, val uint64) error
	calcChecksums func(pkt []byte, addr *WinDivertAddress)
}

type bridgeSession struct {
	bridge      *Bridge
	gen         uint64
	cfg         Config
	matcher     atomic.Pointer[processMatcher]
	relayPort   uint16
	tcpLn       net.Listener
	ctx         context.Context
	cancel      context.CancelFunc
	loopWG           sync.WaitGroup
	done             chan struct{}
	shutdownFailedCh chan struct{}
	standbyOnly      bool
	rawHandle        syscall.Handle // immutable handle value for lock-free WinDivertShutdown

	shuttingDown       atomic.Bool
	shutdownOnce       sync.Once
	shutdownFailedOnce sync.Once
	closeOnce          sync.Once
	fatalOnce          sync.Once

	handleMu     sync.Mutex
	handle       syscall.Handle
	handleClosed bool

	closeErrMu  sync.Mutex
	shutdownErr error
	closeErr    error

	natMu            sync.RWMutex
	tcpNat           map[natKey]*tcpNatEntry
	udpMu            sync.Mutex
	udpSesses        map[udpKey]*udpSession
	udpInflight      map[udpKey]*udpPendingCreate
	sendFailStreak   atomic.Int32
	udpQueueDrops    atomic.Int64
	udpInflightDrops atomic.Int64

	errLogMu     sync.Mutex
	errCounts    map[string]int64
	errLastFlush time.Time
}

type Bridge struct {
	lifecycleMu           sync.Mutex // serializes Start/Stop so prior handle Close completes before new Open
	stateMu               sync.Mutex // guards session, gen, closingDone, unconfirmedReleaseErr
	session               *bridgeSession
	gen                   uint64
	closingDone           <-chan struct{}
	unconfirmedReleaseErr error
	stopWaitTimeout       time.Duration // zero => defaultStopWaitTimeout

	selfPID uint32
	ops     *divertOps

	dll               *syscall.LazyDLL
	procOpen          *syscall.LazyProc
	procRecv          *syscall.LazyProc
	procSend          *syscall.LazyProc
	procShutdown      *syscall.LazyProc
	procClose         *syscall.LazyProc
	procSetParam      *syscall.LazyProc
	procCalcChecksums *syscall.LazyProc

	pidMu    sync.RWMutex
	pidCache map[uint32]pidCacheItem
}

var (
	iphlpapiDLL         = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtTcpTable  = iphlpapiDLL.NewProc("GetExtendedTcpTable")
	procGetExtUdpTable  = iphlpapiDLL.NewProc("GetExtendedUdpTable")
	firewallRuleEnsured sync.Once
)

func New() *Bridge {
	return &Bridge{
		selfPID:  uint32(os.Getpid()),
		pidCache: make(map[uint32]pidCacheItem),
	}
}

// Available reports whether official signed WinDivert.dll + WinDivert64.sys are present beside hacbox-core.exe.
func Available(coreExecPath string) bool {
	dllPath, sysPath := resolveWinDivertPaths(coreExecPath)
	if dllPath == "" || sysPath == "" {
		return false
	}
	if _, err := os.Stat(dllPath); err != nil {
		return false
	}
	if _, err := os.Stat(sysPath); err != nil {
		return false
	}
	return true
}

func resolveWinDivertPaths(coreExecPath string) (string, string) {
	if coreExecPath == "" {
		if exe, err := os.Executable(); err == nil {
			coreExecPath = exe
		}
	}
	dir := filepath.Dir(coreExecPath)
	candidates := []string{
		dir,
		filepath.Join(dir, "..", "windivert"),
	}
	for _, d := range candidates {
		dll := filepath.Join(d, "WinDivert.dll")
		sys := filepath.Join(d, "WinDivert64.sys")
		if _, err1 := os.Stat(dll); err1 == nil {
			if _, err2 := os.Stat(sys); err2 == nil {
				return dll, sys
			}
		}
	}
	return "", ""
}

func (b *Bridge) IsActive() bool {
	b.stateMu.Lock()
	s := b.session
	b.stateMu.Unlock()
	return s != nil && !s.standbyOnly && !s.shuttingDown.Load()
}

func (b *Bridge) IsStandby() bool {
	b.stateMu.Lock()
	s := b.session
	b.stateMu.Unlock()
	return s != nil && s.standbyOnly && !s.shuttingDown.Load()
}

func (b *Bridge) effectiveStopWaitTimeout() time.Duration {
	if b.stopWaitTimeout > 0 {
		return b.stopWaitTimeout
	}
	return defaultStopWaitTimeout
}

func (b *Bridge) loadDLL(coreExecPath string) error {
	if b.ops != nil {
		return nil
	}
	if b.dll == nil {
		dllPath, _ := resolveWinDivertPaths(coreExecPath)
		if dllPath == "" {
			return errors.New("WinDivert.dll / WinDivert64.sys not found alongside hacbox-core.exe")
		}
		dll := syscall.NewLazyDLL(dllPath)
		if err := dll.Load(); err != nil {
			return fmt.Errorf("load WinDivert.dll: %w", err)
		}
		b.dll = dll
		b.procOpen = dll.NewProc("WinDivertOpen")
		b.procRecv = dll.NewProc("WinDivertRecv")
		b.procSend = dll.NewProc("WinDivertSend")
		b.procShutdown = dll.NewProc("WinDivertShutdown")
		b.procClose = dll.NewProc("WinDivertClose")
		b.procSetParam = dll.NewProc("WinDivertSetParam")
		b.procCalcChecksums = dll.NewProc("WinDivertHelperCalcChecksums")
	}
	b.ops = &divertOps{
		open: func(filterBytes []byte) (syscall.Handle, error) {
			h, _, openErr := b.procOpen.Call(
				uintptr(unsafe.Pointer(&filterBytes[0])),
				uintptr(winDivertLayerNetwork),
				uintptr(0),
				uintptr(0),
			)
			runtime.KeepAlive(filterBytes)
			handle := syscall.Handle(h)
			if handle == syscall.InvalidHandle || handle == 0 {
				return 0, openErr
			}
			return handle, nil
		},
		recv: func(h syscall.Handle, pkt []byte, addr *WinDivertAddress) (uint32, error) {
			var recvLen uint32
			ret, _, callErr := b.procRecv.Call(
				uintptr(h),
				uintptr(unsafe.Pointer(&pkt[0])),
				uintptr(len(pkt)),
				uintptr(unsafe.Pointer(&recvLen)),
				uintptr(unsafe.Pointer(addr)),
			)
			if ret == 0 {
				return 0, callErr
			}
			return recvLen, nil
		},
		send: func(h syscall.Handle, pkt []byte, addr *WinDivertAddress) (uint32, error) {
			var sent uint32
			ret, _, callErr := b.procSend.Call(
				uintptr(h),
				uintptr(unsafe.Pointer(&pkt[0])),
				uintptr(len(pkt)),
				uintptr(unsafe.Pointer(&sent)),
				uintptr(unsafe.Pointer(addr)),
			)
			if ret == 0 {
				return 0, callErr
			}
			return sent, nil
		},
		shutdown: func(h syscall.Handle, how uint32) error {
			ret, _, callErr := b.procShutdown.Call(uintptr(h), uintptr(how))
			if ret == 0 {
				return callErr
			}
			return nil
		},
		close: func(h syscall.Handle) error {
			ret, _, callErr := b.procClose.Call(uintptr(h))
			if ret == 0 {
				return callErr
			}
			return nil
		},
		setParam: func(h syscall.Handle, param uint32, val uint64) error {
			ret, _, callErr := b.procSetParam.Call(uintptr(h), uintptr(param), uintptr(val))
			if ret == 0 {
				return callErr
			}
			return nil
		},
		calcChecksums: func(pkt []byte, addr *WinDivertAddress) {
			_, _, _ = b.procCalcChecksums.Call(
				uintptr(unsafe.Pointer(&pkt[0])),
				uintptr(len(pkt)),
				uintptr(unsafe.Pointer(addr)),
				0,
			)
		},
	}
	return nil
}

// isRecoverableWinDivertSCMError matches transient Windows Service Control Manager errors
// WinDivert 2.2 hits after rapid driver unload / HacBoxCoreService reinstall:
//   - 1058 ERROR_SERVICE_DISABLED (stale delete-pending / unloading driver state)
//   - 1072 ERROR_SERVICE_MARKED_FOR_DELETE (previous driver instance still finalizing teardown)
//   - 1061 ERROR_SERVICE_CANNOT_ACCEPT_CTRL (driver mid-stop transition)
func isRecoverableWinDivertSCMError(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case windows.ERROR_SERVICE_DISABLED,
			windows.ERROR_SERVICE_MARKED_FOR_DELETE,
			windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL:
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "because it is disabled") ||
		strings.Contains(msg, "marked for deletion") ||
		strings.Contains(msg, "cannot accept control messages")
}

// healWinDivertServiceState flushes a stale WinDivert driver SCM entry left behind by
// a prior unload. Querying its status via SCM (and re-enabling if accidentally disabled)
// without leaving any handle open lets Windows finalize delete-pending cleanup immediately.
func healWinDivertServiceState(logFunc func(int, string)) {
	healedViaAPI := false
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ALL_ACCESS)
	if err != nil {
		scm, err = windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	}
	if err == nil && scm != 0 {
		svcName, _ := windows.UTF16PtrFromString("WinDivert")
		svc, sErr := windows.OpenService(
			scm,
			svcName,
			windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG|windows.SERVICE_CHANGE_CONFIG|windows.SERVICE_STOP,
		)
		if sErr != nil {
			svc, sErr = windows.OpenService(scm, svcName, windows.SERVICE_QUERY_STATUS)
		}
		if sErr == nil && svc != 0 {
			healedViaAPI = true
			var status windows.SERVICE_STATUS
			if qErr := windows.QueryServiceStatus(svc, &status); qErr == nil && status.CurrentState == windows.SERVICE_STOPPED {
				var needed uint32
				_ = windows.QueryServiceConfig(svc, nil, 0, &needed)
				if needed > 0 {
					buf := make([]byte, needed)
					cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
					if cErr := windows.QueryServiceConfig(svc, cfg, needed, &needed); cErr == nil && cfg.StartType == windows.SERVICE_DISABLED {
						if chErr := windows.ChangeServiceConfig(
							svc,
							windows.SERVICE_NO_CHANGE,
							windows.SERVICE_DEMAND_START,
							windows.SERVICE_NO_CHANGE,
							nil, nil, nil, nil, nil, nil, nil,
						); chErr == nil && logFunc != nil {
							logFunc(4, "[winbridge] re-enabled disabled WinDivert driver service to demand-start")
						}
					}
				}
			}
			_ = windows.CloseServiceHandle(svc)
		}
		_ = windows.CloseServiceHandle(scm)
	}

	if !healedViaAPI {
		cmd := exec.Command("sc.exe", "query", "WinDivert")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = cmd.Run()
	}
}

func (b *Bridge) openWinDivertWithRetry(filterBytes []byte, logFunc func(int, string)) (syscall.Handle, error) {
	backoffs := []time.Duration{300 * time.Millisecond, 500 * time.Millisecond, 800 * time.Millisecond, 1200 * time.Millisecond}
	var lastErr error

	for attempt := 0; attempt <= len(backoffs); attempt++ {
		handle, openErr := b.ops.open(filterBytes)
		if openErr == nil && handle != syscall.InvalidHandle && handle != 0 {
			if attempt > 0 && logFunc != nil {
				logFunc(4, fmt.Sprintf("[winbridge] WinDivertOpen recovered automatically after %d retry attempt(s)", attempt))
			}
			return handle, nil
		}
		lastErr = openErr
		if !isRecoverableWinDivertSCMError(openErr) || attempt == len(backoffs) {
			break
		}
		if logFunc != nil {
			logFunc(3, fmt.Sprintf("[winbridge] WinDivertOpen hit transient Windows SCM state (%v); flushing WinDivert service and retrying (%d/%d)...", openErr, attempt+1, len(backoffs)))
		}
		healWinDivertServiceState(logFunc)
		time.Sleep(backoffs[attempt])
	}

	if isRecoverableWinDivertSCMError(lastErr) {
		return 0, fmt.Errorf("WinDivertOpen failed (WinDivert driver SCM state busy/disabled; retry Connect or restart HacBoxCoreService): %v", lastErr)
	}
	return 0, fmt.Errorf("WinDivertOpen failed (requires Administrator / HacBoxCoreService): %v", lastErr)
}

func isReleaseUnconfirmed(shutdownErr, closeErr error) bool {
	if closeErr == nil {
		return false
	}
	if shutdownErr == nil && errors.Is(closeErr, syscall.Errno(6)) {
		// ERROR_INVALID_HANDLE after a clean WinDivertShutdown indicates the handle is already closed.
		return false
	}
	return true
}

func (b *Bridge) waitForDone(done <-chan struct{}, timeout time.Duration) bool {
	if done == nil {
		return true
	}
	select {
	case <-done:
		return true
	default:
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

func (b *Bridge) waitForSessionDone(s *bridgeSession, timeout time.Duration) bool {
	if s == nil || s.done == nil {
		return true
	}
	select {
	case <-s.done:
		return true
	default:
	}
	start := time.Now()
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	failCh := s.shutdownFailedCh
	if failCh == nil || timeout <= failedShutdownWaitTimeout {
		select {
		case <-s.done:
			return true
		case <-timer.C:
			return false
		}
	}

	select {
	case <-s.done:
		return true
	case <-timer.C:
		return false
	case <-failCh:
		// Shutdown failed: tighten remaining wait to failedShutdownWaitTimeout so Stop() returns promptly.
		remaining := timeout - time.Since(start)
		if remaining <= 0 {
			select {
			case <-s.done:
				return true
			default:
				return false
			}
		}
		if remaining > failedShutdownWaitTimeout {
			remaining = failedShutdownWaitTimeout
		}
		return b.waitForDone(s.done, remaining)
	}
}

func (b *Bridge) stopActiveLocked() error {
	timeout := b.effectiveStopWaitTimeout()
	for {
		b.stateMu.Lock()
		s := b.session
		b.session = nil
		done := b.closingDone
		if s != nil {
			done = s.done
			b.closingDone = done
		}
		b.stateMu.Unlock()

		if s != nil {
			// Mark stopping without blocking and run WinDivertShutdown + Wait + Close on the
			// single-owner finalizer goroutine so stopWaitTimeout bounds shutdown itself too.
			s.markStopping()
			s.startFinalizer()
			if !b.waitForSessionDone(s, timeout) {
				err := fmt.Errorf("winbridge session #%d stop timed out after %v (shutdownErr=%v); previous handle still pinned until finalizer exits", s.gen, timeout, s.getShutdownErr())
				if s.cfg.LogFunc != nil {
					s.cfg.LogFunc(2, "[winbridge] "+err.Error())
				}
				return err
			}
			b.stateMu.Lock()
			if b.closingDone == done {
				b.closingDone = nil
			}
			b.stateMu.Unlock()
			if closeErr := s.getCloseErr(); closeErr != nil {
				return closeErr
			}
			continue
		}
		if done != nil {
			if !b.waitForDone(done, timeout) {
				return fmt.Errorf("previous WinDivert session has not finished closing after %v", timeout)
			}
			b.stateMu.Lock()
			if b.closingDone == done {
				b.closingDone = nil
			}
			b.stateMu.Unlock()
			continue
		}
		return nil
	}
}

func (b *Bridge) Start(cfg Config) error {
	b.lifecycleMu.Lock()
	defer b.lifecycleMu.Unlock()

	if stopErr := b.stopActiveLocked(); stopErr != nil {
		b.stateMu.Lock()
		stillPinned := b.closingDone != nil
		unconfirmed := b.unconfirmedReleaseErr
		b.stateMu.Unlock()
		if stillPinned {
			return fmt.Errorf("cannot start WinDivert bridge while previous handle is still closing: %w", stopErr)
		}
		if unconfirmed != nil {
			return fmt.Errorf("cannot start WinDivert bridge after unconfirmed handle release: %w", unconfirmed)
		}
		if cfg.LogFunc != nil {
			cfg.LogFunc(3, fmt.Sprintf("[winbridge] prior WinDivert session reported close error before restart: %v", stopErr))
		}
	}
	b.stateMu.Lock()
	stillPinned := b.closingDone != nil
	unconfirmed := b.unconfirmedReleaseErr
	b.stateMu.Unlock()
	if stillPinned {
		return errors.New("cannot start WinDivert bridge while previous handle is still closing")
	}
	if unconfirmed != nil {
		return fmt.Errorf("cannot start WinDivert bridge after unconfirmed handle release: %w", unconfirmed)
	}

	if err := b.loadDLL(cfg.CoreExecPath); err != nil {
		return err
	}

	matcher := newProcessMatcher(cfg.BypassMode, cfg.Entries)
	b.stateMu.Lock()
	b.gen++
	gen := b.gen
	b.stateMu.Unlock()

	// In allowlist mode with zero apps selected, keep bridge in explicit STANDBY instead of opening driver for nothing
	if !cfg.BypassMode && matcher.isEmpty() {
		ctx, cancel := context.WithCancel(context.Background())
		sess := &bridgeSession{
			bridge:           b,
			gen:              gen,
			cfg:              cfg,
			ctx:              ctx,
			cancel:           cancel,
			done:             make(chan struct{}),
			shutdownFailedCh: make(chan struct{}),
			standbyOnly:      true,
			handleClosed:     true,
			tcpNat:           make(map[natKey]*tcpNatEntry),
			udpSesses:        make(map[udpKey]*udpSession),
			udpInflight:      make(map[udpKey]*udpPendingCreate),
			errCounts:        make(map[string]int64),
		}
		sess.matcher.Store(matcher)
		b.stateMu.Lock()
		b.session = sess
		b.stateMu.Unlock()
		if cfg.LogFunc != nil {
			cfg.LogFunc(4, fmt.Sprintf("[winbridge] session #%d no apps selected yet; transparent bridge standing by", gen))
		}
		return nil
	}

	if b.dll != nil {
		ensureInboundFirewallRule(cfg.CoreExecPath)
	}

	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		return fmt.Errorf("winbridge listen tcp relay: %w", err)
	}
	relayPort := uint16(ln.Addr().(*net.TCPAddr).Port)

	// Open WinDivert at Network layer capturing outbound non-loopback TCP & UDP (IPv4 + IPv6)
	// while excluding family-scoped DHCPv4/v6, IPv4 multicast/limited broadcast, and IPv6 multicast in-kernel.
	filterBytes := append([]byte(winDivertFilter), 0)
	handle, openErr := b.openWinDivertWithRetry(filterBytes, cfg.LogFunc)
	runtime.KeepAlive(filterBytes)
	if openErr != nil {
		_ = ln.Close()
		return openErr
	}

	// Tune WinDivert queue for smooth high-throughput desktop traffic
	if b.ops.setParam != nil {
		_ = b.ops.setParam(handle, winDivertParamQueueLength, 8192)
		_ = b.ops.setParam(handle, winDivertParamQueueTime, 4000)
		_ = b.ops.setParam(handle, winDivertParamQueueSize, 16*1024*1024)
	}

	ctx, cancel := context.WithCancel(context.Background())
	sess := &bridgeSession{
		bridge:           b,
		gen:              gen,
		cfg:              cfg,
		relayPort:        relayPort,
		tcpLn:            ln,
		ctx:              ctx,
		cancel:           cancel,
		done:             make(chan struct{}),
		shutdownFailedCh: make(chan struct{}),
		rawHandle:        handle,
		handle:           handle,
		tcpNat:           make(map[natKey]*tcpNatEntry),
		udpSesses:        make(map[udpKey]*udpSession),
		udpInflight:      make(map[udpKey]*udpPendingCreate),
		errCounts:        make(map[string]int64),
		errLastFlush:     time.Now(),
	}
	sess.matcher.Store(matcher)

	b.stateMu.Lock()
	b.session = sess
	b.stateMu.Unlock()

	sess.loopWG.Add(3)
	go sess.packetLoop(handle)
	go sess.acceptLoop()
	go sess.cleanupLoop()

	if cfg.LogFunc != nil {
		mode := "allowlist"
		if cfg.BypassMode {
			mode = "bypass"
		}
		cfg.LogFunc(4, fmt.Sprintf("[winbridge] session #%d WinDivert active (mode=%s, rules=%d, relay=:%d -> socks=:%d)", gen, mode, len(cfg.Entries), relayPort, cfg.MixedPort))
	}
	return nil
}

// UpdateMatcher atomically hot-swaps the active session's process matcher without
// tearing down WinDivert handles or interrupting established connections.
// Returns false when no live non-standby session is running or when allowlist entries become empty
// (signalling the caller to fall back to a full lifecycle transition if needed).
func (b *Bridge) UpdateMatcher(bypassMode bool, entries []model.PerAppEntry) bool {
	b.stateMu.Lock()
	s := b.session
	b.stateMu.Unlock()
	if s == nil || s.shuttingDown.Load() || s.standbyOnly {
		return false
	}
	next := newProcessMatcher(bypassMode, entries)
	if !bypassMode && next.isEmpty() {
		return false
	}
	s.matcher.Store(next)
	return true
}

func (b *Bridge) Stop() {
	b.lifecycleMu.Lock()
	defer b.lifecycleMu.Unlock()
	_ = b.stopActiveLocked()
}

func (b *Bridge) teardownFatalSession(s *bridgeSession, reason string) {
	b.stateMu.Lock()
	wasCurrent := b.session == s
	if wasCurrent {
		b.session = nil
		b.closingDone = s.done
	}
	b.stateMu.Unlock()

	// Start single-owner background finalizer so handle close runs unconditionally even if
	// this session was already superseded or auto-recovery is throttled/exhausted.
	s.markStopping()
	s.startFinalizer()
	finished := b.waitForSessionDone(s, b.effectiveStopWaitTimeout())
	if finished {
		b.stateMu.Lock()
		if b.closingDone == s.done {
			b.closingDone = nil
		}
		b.stateMu.Unlock()
	} else if s.cfg.LogFunc != nil {
		s.cfg.LogFunc(2, fmt.Sprintf("[winbridge] session #%d fatal teardown timed out waiting for finalizer exit (shutdownErr=%v); keeping handle pinned", s.gen, s.getShutdownErr()))
	}

	if wasCurrent {
		if s.cfg.OnStateChange != nil {
			s.cfg.OnStateChange(false, reason)
		}
		if s.cfg.OnFatalError != nil {
			s.cfg.OnFatalError(reason)
		}
	}
}

func (s *bridgeSession) getShutdownErr() error {
	s.closeErrMu.Lock()
	defer s.closeErrMu.Unlock()
	return s.shutdownErr
}

func (s *bridgeSession) getCloseErr() error {
	s.closeErrMu.Lock()
	defer s.closeErrMu.Unlock()
	return s.closeErr
}

func (s *bridgeSession) markStopping() {
	s.shuttingDown.Store(true)
	if s.cancel != nil {
		s.cancel()
	}
}

func (s *bridgeSession) beginShutdown() {
	s.shutdownOnce.Do(func() {
		s.markStopping()
		if s.tcpLn != nil {
			_ = s.tcpLn.Close()
		}
		// Use immutable rawHandle without acquiring handleMu so a blocked WinDivertSend
		// cannot prevent WinDivertShutdown from unblocking kernel I/O.
		h := s.rawHandle
		if !s.standbyOnly && h != 0 && h != syscall.InvalidHandle && s.bridge.ops != nil && s.bridge.ops.shutdown != nil {
			var shutErr error
			for attempt := 0; attempt < 2; attempt++ {
				shutErr = s.bridge.ops.shutdown(h, winDivertShutdownBoth)
				if shutErr == nil {
					break
				}
			}
			if shutErr != nil {
				s.closeErrMu.Lock()
				s.shutdownErr = shutErr
				s.closeErrMu.Unlock()
				if s.shutdownFailedCh != nil {
					s.shutdownFailedOnce.Do(func() { close(s.shutdownFailedCh) })
				}
				if s.cfg.LogFunc != nil {
					s.cfg.LogFunc(3, fmt.Sprintf("[winbridge] session #%d WinDivertShutdown failed: %v", s.gen, shutErr))
				}
			}
		}

		s.udpMu.Lock()
		for k, sess := range s.udpSesses {
			if sess.cancel != nil {
				sess.cancel()
			}
			if sess.conn != nil {
				_ = sess.conn.Close()
			}
			delete(s.udpSesses, k)
		}
		for k := range s.udpInflight {
			delete(s.udpInflight, k)
		}
		s.udpMu.Unlock()
	})
}

func (s *bridgeSession) startFinalizer() {
	s.closeOnce.Do(func() {
		go func() {
			defer close(s.done)
			s.beginShutdown()
			s.loopWG.Wait()
			s.flushReinjectErrs(true)

			var (
				attemptedClose bool
				closeErr       error
			)
			s.handleMu.Lock()
			if !s.handleClosed && s.handle != 0 && s.handle != syscall.InvalidHandle {
				h := s.handle
				s.handle = 0
				s.handleClosed = true
				attemptedClose = true
				if s.bridge.ops != nil && s.bridge.ops.close != nil {
					closeErr = s.bridge.ops.close(h)
				}
			} else {
				s.handle = 0
				s.handleClosed = true
			}
			s.handleMu.Unlock()

			s.natMu.Lock()
			s.tcpNat = make(map[natKey]*tcpNatEntry)
			s.natMu.Unlock()

			s.closeErrMu.Lock()
			s.closeErr = closeErr
			s.closeErrMu.Unlock()

			if attemptedClose && s.bridge != nil && isReleaseUnconfirmed(s.getShutdownErr(), closeErr) {
				s.bridge.stateMu.Lock()
				s.bridge.unconfirmedReleaseErr = fmt.Errorf("session #%d WinDivert handle release unconfirmed (shutdownErr=%v, closeErr=%w)", s.gen, s.getShutdownErr(), closeErr)
				s.bridge.stateMu.Unlock()
			}

			if s.cfg.LogFunc != nil {
				if attemptedClose {
					if closeErr != nil {
						s.cfg.LogFunc(2, fmt.Sprintf("[winbridge] session #%d WinDivertClose failed: %v", s.gen, closeErr))
					} else {
						s.cfg.LogFunc(4, fmt.Sprintf("[winbridge] session #%d WinDivert handle closed", s.gen))
					}
				} else if s.standbyOnly {
					s.cfg.LogFunc(4, fmt.Sprintf("[winbridge] session #%d standby stopped", s.gen))
				}
			}
		}()
	})
}

func (s *bridgeSession) triggerFatal(reason string) {
	s.fatalOnce.Do(func() {
		// Mark stopping immediately without blocking caller (e.g. packetLoop); the finalizer
		// goroutine owns WinDivertShutdown + Wait + WinDivertClose.
		s.markStopping()
		if s.cfg.LogFunc != nil {
			s.cfg.LogFunc(2, fmt.Sprintf("[winbridge] session #%d fatal driver state detected: %s", s.gen, reason))
		}
		go s.bridge.teardownFatalSession(s, reason)
	})
}

func classifyReinjectErr(err error) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case syscall.Errno(1231):
			return "errno=1231(NETWORK_UNREACHABLE)"
		case syscall.Errno(1232):
			return "errno=1232(HOST_UNREACHABLE)"
		case syscall.Errno(1256):
			return "errno=1256(HOST_DOWN)"
		default:
			return fmt.Sprintf("errno=%d", uint32(errno))
		}
	}
	if err == nil {
		return "unknown"
	}
	return err.Error()
}

func (s *bridgeSession) recordReinjectErr(err error) {
	key := classifyReinjectErr(err)
	now := time.Now()
	s.errLogMu.Lock()
	if s.errCounts == nil {
		s.errCounts = make(map[string]int64)
	}
	s.errCounts[key]++
	shouldFlush := s.errLastFlush.IsZero() || now.Sub(s.errLastFlush) >= reinjectErrFlushInterval
	s.errLogMu.Unlock()
	if shouldFlush {
		s.flushReinjectErrs(false)
	}
}

func (s *bridgeSession) flushReinjectErrs(force bool) {
	now := time.Now()
	s.errLogMu.Lock()
	hasReinject := len(s.errCounts) > 0
	due := force || s.errLastFlush.IsZero() || now.Sub(s.errLastFlush) >= reinjectErrFlushInterval
	if !due {
		s.errLogMu.Unlock()
		return
	}
	var parts []string
	var total int64
	if hasReinject {
		parts = make([]string, 0, len(s.errCounts))
		for k, v := range s.errCounts {
			total += v
			parts = append(parts, fmt.Sprintf("%s=%d", k, v))
		}
		s.errCounts = make(map[string]int64)
	}
	qDrops := s.udpQueueDrops.Swap(0)
	iDrops := s.udpInflightDrops.Swap(0)
	if !hasReinject && qDrops == 0 && iDrops == 0 {
		s.errLogMu.Unlock()
		return
	}
	s.errLastFlush = now
	s.errLogMu.Unlock()

	if total > 0 && s.cfg.LogFunc != nil {
		// Sort keys for deterministic diagnostic output.
		sortStrings(parts)
		s.cfg.LogFunc(3, fmt.Sprintf("[winbridge] session #%d reinject failures (total=%d): %s", s.gen, total, strings.Join(parts, ", ")))
	}
	if (qDrops > 0 || iDrops > 0) && s.cfg.LogFunc != nil {
		s.cfg.LogFunc(3, fmt.Sprintf("[winbridge] session #%d UDP burst drops: queueFull=%d inflightCap=%d", s.gen, qDrops, iDrops))
	}
}

func sortStrings(items []string) {
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && items[j] < items[j-1]; j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
}

func isFatalWinDivertErr(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case syscall.Errno(6), // ERROR_INVALID_HANDLE
		syscall.Errno(433),  // ERROR_NO_SUCH_DEVICE
		syscall.Errno(1200), // ERROR_BAD_DEVICE
		syscall.Errno(1617): // ERROR_DEVICE_REMOVED
		return true
	default:
		return false
	}
}

func isTransientRouteErr(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case syscall.Errno(1231), // ERROR_NETWORK_UNREACHABLE
		syscall.Errno(1232), // ERROR_HOST_UNREACHABLE
		syscall.Errno(1256): // ERROR_HOST_DOWN
		return true
	default:
		return false
	}
}

func (s *bridgeSession) packetLoop(handle syscall.Handle) {
	defer s.loopWG.Done()
	pkt := make([]byte, 65535)
	var addr WinDivertAddress
	recvFailStreak := 0

	for {
		if s.ctx.Err() != nil || s.shuttingDown.Load() {
			return
		}
		recvLen, callErr := s.bridge.ops.recv(handle, pkt, &addr)
		if callErr != nil || recvLen == 0 {
			if s.ctx.Err() != nil || s.shuttingDown.Load() {
				return
			}
			recvFailStreak++
			if recvFailStreak == 1 && s.cfg.LogFunc != nil {
				s.cfg.LogFunc(3, fmt.Sprintf("[winbridge] session #%d WinDivertRecv error: %v", s.gen, callErr))
			}
			if isFatalWinDivertErr(callErr) || recvFailStreak >= 8 {
				s.triggerFatal(fmt.Sprintf("WinDivertRecv failed %d times: %v", recvFailStreak, callErr))
				return
			}
			backoff := time.Duration(recvFailStreak) * 25 * time.Millisecond
			if backoff > 200*time.Millisecond {
				backoff = 200 * time.Millisecond
			}
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(backoff):
			}
			continue
		}
		recvFailStreak = 0
		s.handleOutboundPacket(pkt[:recvLen], &addr)
	}
}

func (s *bridgeSession) reinject(pkt []byte, addr *WinDivertAddress, recalcChecksums bool) {
	if s.shuttingDown.Load() || s.ctx.Err() != nil {
		return
	}
	if recalcChecksums {
		addr.Flags &^= (addrFlagIPChecksum | addrFlagTCPChecksum | addrFlagUDPChecksum)
		if s.bridge.ops != nil && s.bridge.ops.calcChecksums != nil {
			s.bridge.ops.calcChecksums(pkt, addr)
		}
	}
	s.handleMu.Lock()
	if s.handleClosed || s.handle == 0 || s.handle == syscall.InvalidHandle {
		s.handleMu.Unlock()
		return
	}
	h := s.handle
	_, callErr := s.bridge.ops.send(h, pkt, addr)
	s.handleMu.Unlock()
	if callErr == nil {
		s.sendFailStreak.Store(0)
		return
	}
	if s.shuttingDown.Load() || s.ctx.Err() != nil {
		return
	}
	s.recordReinjectErr(callErr)
	if isFatalWinDivertErr(callErr) {
		s.triggerFatal(fmt.Sprintf("WinDivertSend fatal error: %v", callErr))
		return
	}
	if !isTransientRouteErr(callErr) {
		if streak := s.sendFailStreak.Add(1); streak >= 32 {
			s.triggerFatal(fmt.Sprintf("WinDivertSend failed %d consecutive times: %v", streak, callErr))
		}
	}
}

func (s *bridgeSession) handleOutboundPacket(pkt []byte, addr *WinDivertAddress) {
	if len(pkt) < 20 {
		s.reinject(pkt, addr, false)
		return
	}
	ver := pkt[0] >> 4
	var (
		isV6   bool
		proto  uint8
		hdrLen int
		srcIP  netip.Addr
		dstIP  netip.Addr
	)
	if ver == 4 {
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl {
			s.reinject(pkt, addr, false)
			return
		}
		hdrLen = ihl
		proto = pkt[9]
		srcIP = netip.AddrFrom4([4]byte{pkt[12], pkt[13], pkt[14], pkt[15]})
		dstIP = netip.AddrFrom4([4]byte{pkt[16], pkt[17], pkt[18], pkt[19]})
	} else if ver == 6 {
		if len(pkt) < 40 {
			s.reinject(pkt, addr, false)
			return
		}
		isV6 = true
		hdrLen = 40
		proto = pkt[6]
		var s6, d6 [16]byte
		copy(s6[:], pkt[8:24])
		copy(d6[:], pkt[24:40])
		srcIP = netip.AddrFrom16(s6)
		dstIP = netip.AddrFrom16(d6)
	} else {
		s.reinject(pkt, addr, false)
		return
	}

	if proto == 6 { // TCP
		if len(pkt) < hdrLen+20 {
			s.reinject(pkt, addr, false)
			return
		}
		srcPort := binary.BigEndian.Uint16(pkt[hdrLen : hdrLen+2])
		dstPort := binary.BigEndian.Uint16(pkt[hdrLen+2 : hdrLen+4])
		tcpFlags := pkt[hdrLen+13]

		// 1. Reply packet emitted by our local TCP relay back to the intercepted App
		if srcPort == s.relayPort {
			key := natKey{remoteIP: dstIP, clientPort: dstPort}
			s.natMu.RLock()
			entry := s.tcpNat[key]
			s.natMu.RUnlock()
			if entry == nil {
				return // drop stale relay packet
			}
			entry.lastSeen.Store(time.Now().Unix())
			swapIPAddrs(pkt, isV6)
			binary.BigEndian.PutUint16(pkt[hdrLen:hdrLen+2], entry.origDstPort)
			addr.Flags &^= addrFlagOutbound
			s.reinject(pkt, addr, true)
			return
		}

		// 2. Always bypass LAN / private / loopback / multicast destinations
		if isBypassDestination(dstIP) {
			s.reinject(pkt, addr, false)
			return
		}

		// 3. Fast path for already-tracked TCP flow
		key := natKey{remoteIP: dstIP, clientPort: srcPort}
		s.natMu.RLock()
		existing := s.tcpNat[key]
		s.natMu.RUnlock()
		if existing != nil {
			existing.lastSeen.Store(time.Now().Unix())
			swapIPAddrs(pkt, isV6)
			binary.BigEndian.PutUint16(pkt[hdrLen+2:hdrLen+4], s.relayPort)
			addr.Flags &^= addrFlagOutbound
			s.reinject(pkt, addr, true)
			return
		}

		// 4. Only inspect process ownership on fresh SYN packets
		isSyn := (tcpFlags&0x02) != 0 && (tcpFlags&0x10) == 0
		if !isSyn {
			s.reinject(pkt, addr, false)
			return
		}

		pid := findTCPOwnerPID(isV6, srcIP, srcPort)
		if pid == 0 || pid == s.bridge.selfPID {
			s.reinject(pkt, addr, false)
			return
		}
		execPath := s.bridge.resolvePIDPath(pid)
		if m := s.matcher.Load(); isProtectedBridgePeer(execPath) || m == nil || !m.shouldIntercept(execPath) {
			s.reinject(pkt, addr, false)
			return
		}

		natEnt := &tcpNatEntry{
			origDstPort: dstPort,
			pid:         pid,
			execPath:    execPath,
		}
		natEnt.lastSeen.Store(time.Now().Unix())
		s.natMu.Lock()
		s.tcpNat[key] = natEnt
		s.natMu.Unlock()

		swapIPAddrs(pkt, isV6)
		binary.BigEndian.PutUint16(pkt[hdrLen+2:hdrLen+4], s.relayPort)
		addr.Flags &^= addrFlagOutbound
		s.reinject(pkt, addr, true)
		return
	}

	if proto == 17 { // UDP
		if len(pkt) < hdrLen+8 {
			s.reinject(pkt, addr, false)
			return
		}
		if isBypassDestination(dstIP) {
			s.reinject(pkt, addr, false)
			return
		}
		srcPort := binary.BigEndian.Uint16(pkt[hdrLen : hdrLen+2])
		dstPort := binary.BigEndian.Uint16(pkt[hdrLen+2 : hdrLen+4])
		payload := pkt[hdrLen+8:]

		// Fast path for already-established or in-flight intercepted UDP flow
		ukey := udpKey{srcIP: srcIP, srcPort: srcPort}
		s.udpMu.Lock()
		hasUDP := s.udpSesses[ukey] != nil || s.udpInflight[ukey] != nil
		s.udpMu.Unlock()

		if !hasUDP {
			pid := findUDPOwnerPID(isV6, srcIP, srcPort)
			if pid == 0 || pid == s.bridge.selfPID {
				s.reinject(pkt, addr, false)
				return
			}
			execPath := s.bridge.resolvePIDPath(pid)
			if m := s.matcher.Load(); isProtectedBridgePeer(execPath) || m == nil || !m.shouldIntercept(execPath) {
				s.reinject(pkt, addr, false)
				return
			}
		}

		// Drop QUIC (UDP 443) for intercepted apps so Chromium/Electron/gRPC immediately fall back
		// to TCP 443, where our TLS SNI sniffer overrides GFW-poisoned / IPv6 destinations cleanly.
		if dstPort == 443 {
			return
		}

		// Divert remaining UDP datagrams directly through sing-box proxy outbound.
		// Enqueue synchronously in packetLoop arrival order (non-blocking) so steady-state
		// UDP flows avoid per-packet goroutine allocation and preserve per-flow FIFO order.
		if s.cfg.ProxyDialer != nil {
			payloadCopy := append([]byte(nil), payload...)
			ifIdx := addr.ifIdx()
			subIdx := binary.LittleEndian.Uint32(addr.Data[4:8])
			s.dispatchUDP(isV6, srcIP, srcPort, dstIP, dstPort, ifIdx, subIdx, payloadCopy)
			return
		}
	}

	s.reinject(pkt, addr, false)
}

func (s *bridgeSession) acceptLoop() {
	defer s.loopWG.Done()
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			if s.ctx.Err() != nil || s.shuttingDown.Load() {
				return
			}
			continue
		}
		go s.handleTCPConn(conn)
	}
}

func (s *bridgeSession) handleTCPConn(clientConn net.Conn) {
	defer clientConn.Close()
	if s.ctx.Err() != nil || s.shuttingDown.Load() {
		return
	}
	if tc, ok := clientConn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	stopClientClose := context.AfterFunc(s.ctx, func() {
		_ = clientConn.Close()
	})
	defer stopClientClose()

	ra, ok := clientConn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	remoteIP, ok := netip.AddrFromSlice(ra.IP)
	if !ok {
		return
	}
	remoteIP = remoteIP.Unmap()
	key := natKey{remoteIP: remoteIP, clientPort: uint16(ra.Port)}

	s.natMu.RLock()
	entry := s.tcpNat[key]
	s.natMu.RUnlock()
	if entry == nil {
		return
	}
	entry.activeConns.Add(1)
	defer func() {
		entry.lastSeen.Store(time.Now().Unix())
		entry.activeConns.Add(-1)
	}()

	// Peek initial TLS ClientHello SNI or HTTP Host header (SendDomainToProxy parity with ProxyBridge)
	// so GFW-poisoned local DNS IPs and IPv6 addresses on IPv4-only VPSes are bypassed cleanly.
	// 500ms accommodates multi-segment TLS ClientHello records (e.g. Go 1.24+ ML-KEM768 hybrid key shares).
	sniffedHost, initialData := peekClientDomain(clientConn, 500*time.Millisecond)
	targetHost := remoteIP.String()
	if sniffedHost != "" {
		targetHost = sniffedHost
	}

	targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(int(entry.origDstPort)))
	upstream, err := dialSOCKS5(s.ctx, fmt.Sprintf("127.0.0.1:%d", s.cfg.MixedPort), targetAddr)
	if err != nil {
		return
	}
	defer upstream.Close()
	if tc, ok := upstream.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	stopUpstreamClose := context.AfterFunc(s.ctx, func() {
		_ = upstream.Close()
	})
	defer stopUpstreamClose()

	if len(initialData) > 0 {
		if _, err := upstream.Write(initialData); err != nil {
			return
		}
	}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, clientConn)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upstream)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func (sess *udpSession) enqueueAsync(s *bridgeSession, pkts ...udpQueuedPacket) {
	if len(pkts) == 0 || sess.conn == nil || s.ctx.Err() != nil || s.shuttingDown.Load() {
		return
	}
	sess.writeMu.Lock()
	for _, qp := range pkts {
		if len(sess.writeQ) >= maxUDPQueuedPerKey {
			s.udpQueueDrops.Add(1)
			continue
		}
		sess.writeQ = append(sess.writeQ, qp)
	}
	startDrainer := !sess.writing && len(sess.writeQ) > 0
	if startDrainer {
		sess.writing = true
	}
	sess.writeMu.Unlock()

	if startDrainer {
		go sess.drainWriteQueue(s)
	}
}

func (sess *udpSession) enqueueAndDrain(s *bridgeSession, pkts ...udpQueuedPacket) {
	if len(pkts) == 0 || sess.conn == nil {
		return
	}
	sess.writeMu.Lock()
	for _, qp := range pkts {
		if len(sess.writeQ) >= maxUDPQueuedPerKey {
			s.udpQueueDrops.Add(1)
			continue
		}
		sess.writeQ = append(sess.writeQ, qp)
	}
	if sess.writing {
		sess.writeMu.Unlock()
		return
	}
	sess.writing = true
	sess.writeMu.Unlock()

	sess.drainWriteQueue(s)
}

func (sess *udpSession) drainWriteQueue(s *bridgeSession) {
	for {
		sess.writeMu.Lock()
		if len(sess.writeQ) == 0 || s.ctx.Err() != nil || s.shuttingDown.Load() {
			sess.writeQ = nil
			sess.writing = false
			sess.writeMu.Unlock()
			return
		}
		qp := sess.writeQ[0]
		sess.writeQ[0] = udpQueuedPacket{}
		sess.writeQ = sess.writeQ[1:]
		if len(sess.writeQ) == 0 {
			sess.writeQ = nil
		}
		conn := sess.conn
		sess.writeMu.Unlock()

		if conn != nil {
			_, _ = conn.WriteTo(qp.payload, &net.UDPAddr{IP: qp.dstIP.AsSlice(), Port: int(qp.dstPort)})
		}
	}
}

// dispatchUDP enqueues a UDP datagram without blocking packetLoop, preserving per-flow
// arrival order while spawning at most one goroutine per new flow or idle drainer.
func (s *bridgeSession) dispatchUDP(
	isV6 bool,
	srcIP netip.Addr,
	srcPort uint16,
	dstIP netip.Addr,
	dstPort uint16,
	ifIdx uint32,
	subIdx uint32,
	payload []byte,
) {
	if s.ctx.Err() != nil || s.shuttingDown.Load() {
		return
	}
	ukey := udpKey{srcIP: srcIP, srcPort: srcPort}
	qp := udpQueuedPacket{dstIP: dstIP, dstPort: dstPort, payload: payload}

	s.udpMu.Lock()
	if sess := s.udpSesses[ukey]; sess != nil {
		sess.lastActive.Store(time.Now().Unix())
		s.udpMu.Unlock()
		sess.enqueueAsync(s, qp)
		return
	}
	if s.udpInflight == nil {
		s.udpInflight = make(map[udpKey]*udpPendingCreate)
	}
	if pend := s.udpInflight[ukey]; pend != nil {
		if len(pend.queued) < maxUDPQueuedPerKey {
			pend.queued = append(pend.queued, qp)
		} else {
			s.udpQueueDrops.Add(1)
		}
		s.udpMu.Unlock()
		return
	}
	if len(s.udpInflight) >= maxUDPInflightCreates {
		s.udpInflightDrops.Add(1)
		s.udpMu.Unlock()
		return
	}
	pend := &udpPendingCreate{queued: []udpQueuedPacket{qp}}
	s.udpInflight[ukey] = pend
	s.udpMu.Unlock()

	go s.createAndDrainUDP(ukey, pend, isV6, dstIP, dstPort, ifIdx, subIdx)
}

func (s *bridgeSession) createAndDrainUDP(
	ukey udpKey,
	pend *udpPendingCreate,
	isV6 bool,
	dstIP netip.Addr,
	dstPort uint16,
	ifIdx uint32,
	subIdx uint32,
) {
	sCtx, sCancel := context.WithCancel(s.ctx)
	dstAddr := M.SocksaddrFrom(dstIP, dstPort)
	pConn, err := s.cfg.ProxyDialer.ListenPacket(sCtx, dstAddr)

	s.udpMu.Lock()
	if curPend, ok := s.udpInflight[ukey]; ok && curPend == pend {
		delete(s.udpInflight, ukey)
	}
	queued := pend.queued
	pend.queued = nil

	if err != nil || s.ctx.Err() != nil || s.shuttingDown.Load() {
		s.udpMu.Unlock()
		sCancel()
		if pConn != nil {
			_ = pConn.Close()
		}
		return
	}

	var (
		targetSess     *udpSession
		drainNewlyMade bool
	)
	if existing := s.udpSesses[ukey]; existing != nil {
		existing.lastActive.Store(time.Now().Unix())
		targetSess = existing
		s.udpMu.Unlock()
		sCancel()
		_ = pConn.Close()
	} else {
		// Seed writeQ with initial packets and mark writing=true BEFORE publishing sess into
		// s.udpSesses so newly arriving packets append strictly behind queued packets (FIFO).
		sess := &udpSession{
			key:        ukey,
			origIfIdx:  ifIdx,
			origSubIdx: subIdx,
			isV6:       isV6,
			conn:       pConn,
			cancel:     sCancel,
			writeQ:     queued,
			writing:    len(queued) > 0,
		}
		sess.lastActive.Store(time.Now().Unix())
		s.udpSesses[ukey] = sess
		targetSess = sess
		drainNewlyMade = len(queued) > 0
		s.udpMu.Unlock()
		go s.udpReadLoop(sCtx, sess)
	}

	if drainNewlyMade {
		targetSess.drainWriteQueue(s)
	} else if targetSess != nil {
		targetSess.enqueueAndDrain(s, queued...)
	}
}

func (s *bridgeSession) forwardUDP(
	isV6 bool,
	srcIP netip.Addr,
	srcPort uint16,
	dstIP netip.Addr,
	dstPort uint16,
	ifIdx uint32,
	subIdx uint32,
	payload []byte,
) {
	if s.ctx.Err() != nil || s.shuttingDown.Load() {
		return
	}
	ukey := udpKey{srcIP: srcIP, srcPort: srcPort}
	qp := udpQueuedPacket{dstIP: dstIP, dstPort: dstPort, payload: payload}

	s.udpMu.Lock()
	if sess := s.udpSesses[ukey]; sess != nil {
		sess.lastActive.Store(time.Now().Unix())
		s.udpMu.Unlock()
		if s.ctx.Err() == nil && !s.shuttingDown.Load() {
			sess.enqueueAndDrain(s, qp)
		}
		return
	}
	if s.udpInflight == nil {
		s.udpInflight = make(map[udpKey]*udpPendingCreate)
	}
	if pend := s.udpInflight[ukey]; pend != nil {
		if len(pend.queued) < maxUDPQueuedPerKey {
			pend.queued = append(pend.queued, qp)
		} else {
			s.udpQueueDrops.Add(1)
		}
		s.udpMu.Unlock()
		return
	}
	if len(s.udpInflight) >= maxUDPInflightCreates {
		s.udpInflightDrops.Add(1)
		s.udpMu.Unlock()
		return
	}
	pend := &udpPendingCreate{queued: []udpQueuedPacket{qp}}
	s.udpInflight[ukey] = pend
	s.udpMu.Unlock()

	s.createAndDrainUDP(ukey, pend, isV6, dstIP, dstPort, ifIdx, subIdx)
}

func (s *bridgeSession) udpReadLoop(ctx context.Context, sess *udpSession) {
	buf := make([]byte, 65535)
	for {
		_ = sess.conn.SetReadDeadline(time.Now().Add(45 * time.Second))
		n, from, err := sess.conn.ReadFrom(buf)
		if err != nil {
			break
		}
		if ctx.Err() != nil || s.shuttingDown.Load() || n == 0 {
			break
		}
		sess.lastActive.Store(time.Now().Unix())
		fromAddr := M.SocksaddrFromNet(from)
		if !fromAddr.IsValid() || !fromAddr.Addr.IsValid() {
			continue
		}
		fromIP := fromAddr.Addr.Unmap()
		if fromIP.Is6() != sess.isV6 {
			continue
		}
		pkt := buildUDPPacket(sess.isV6, fromIP, fromAddr.Port, sess.key.srcIP, sess.key.srcPort, buf[:n])
		if len(pkt) == 0 {
			continue
		}
		var addr WinDivertAddress
		if sess.isV6 {
			addr.Flags |= addrFlagIPv6
		}
		binary.LittleEndian.PutUint32(addr.Data[0:4], sess.origIfIdx)
		binary.LittleEndian.PutUint32(addr.Data[4:8], sess.origSubIdx)
		s.reinject(pkt, &addr, true)
	}

	s.udpMu.Lock()
	if cur := s.udpSesses[sess.key]; cur == sess {
		delete(s.udpSesses, sess.key)
	}
	s.udpMu.Unlock()
	if sess.cancel != nil {
		sess.cancel()
	}
	_ = sess.conn.Close()
}

func (s *bridgeSession) cleanupLoop() {
	defer s.loopWG.Done()
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.flushReinjectErrs(false)
			now := time.Now().Unix()
			s.natMu.Lock()
			for k, e := range s.tcpNat {
				if e.activeConns.Load() <= 0 && now-e.lastSeen.Load() > 120 {
					delete(s.tcpNat, k)
				}
			}
			s.natMu.Unlock()

			s.udpMu.Lock()
			for k, u := range s.udpSesses {
				if now-u.lastActive.Load() > 60 {
					if u.cancel != nil {
						u.cancel()
					}
					if u.conn != nil {
						_ = u.conn.Close()
					}
					delete(s.udpSesses, k)
				}
			}
			s.udpMu.Unlock()

			s.bridge.pidMu.Lock()
			for pid, item := range s.bridge.pidCache {
				if now > item.expireAt {
					delete(s.bridge.pidCache, pid)
				}
			}
			s.bridge.pidMu.Unlock()
		}
	}
}

func (b *Bridge) resolvePIDPath(pid uint32) string {
	now := time.Now().Unix()
	b.pidMu.RLock()
	if item, ok := b.pidCache[pid]; ok && now < item.expireAt {
		b.pidMu.RUnlock()
		return item.execPath
	}
	b.pidMu.RUnlock()

	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	sz := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &sz); err != nil {
		return ""
	}
	p := windows.UTF16ToString(buf[:sz])
	b.pidMu.Lock()
	b.pidCache[pid] = pidCacheItem{execPath: p, expireAt: now + 30}
	b.pidMu.Unlock()
	return p
}

func swapIPAddrs(pkt []byte, isV6 bool) {
	if !isV6 {
		var tmp [4]byte
		copy(tmp[:], pkt[12:16])
		copy(pkt[12:16], pkt[16:20])
		copy(pkt[16:20], tmp[:])
	} else {
		var tmp [16]byte
		copy(tmp[:], pkt[8:24])
		copy(pkt[8:24], pkt[24:40])
		copy(pkt[24:40], tmp[:])
	}
}

func buildUDPPacket(isV6 bool, srcIP netip.Addr, srcPort uint16, dstIP netip.Addr, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	if !isV6 {
		if !srcIP.Is4() || !dstIP.Is4() {
			return nil
		}
		totalLen := 20 + udpLen
		if totalLen > 65535 {
			return nil
		}
		pkt := make([]byte, totalLen)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
		pkt[8] = 64 // TTL
		pkt[9] = 17 // UDP
		s4 := srcIP.As4()
		d4 := dstIP.As4()
		copy(pkt[12:16], s4[:])
		copy(pkt[16:20], d4[:])
		binary.BigEndian.PutUint16(pkt[20:22], srcPort)
		binary.BigEndian.PutUint16(pkt[22:24], dstPort)
		binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
		copy(pkt[28:], payload)
		return pkt
	}
	if !srcIP.Is6() || !dstIP.Is6() {
		return nil
	}
	totalLen := 40 + udpLen
	if totalLen > 65535 {
		return nil
	}
	pkt := make([]byte, totalLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(udpLen))
	pkt[6] = 17 // UDP
	pkt[7] = 64 // HopLimit
	s16 := srcIP.As16()
	d16 := dstIP.As16()
	copy(pkt[8:24], s16[:])
	copy(pkt[24:40], d16[:])
	binary.BigEndian.PutUint16(pkt[40:42], srcPort)
	binary.BigEndian.PutUint16(pkt[42:44], dstPort)
	binary.BigEndian.PutUint16(pkt[44:46], uint16(udpLen))
	copy(pkt[48:], payload)
	return pkt
}

func isBypassDestination(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip.Is4() {
		b := ip.As4()
		if b[0] == 255 || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) {
			return true
		}
	}
	return false
}

// RFC 1928 minimal SOCKS5 TCP CONNECT client to sing-box local mixed inbound.
func dialSOCKS5(ctx context.Context, socksAddr, targetAddr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Method negotiation: VER=5, NMETHODS=1, NO AUTH(0)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var mResp [2]byte
	if _, err := io.ReadFull(conn, mResp[:]); err != nil || mResp[0] != 0x05 || mResp[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 auth failed")
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	req := make([]byte, 0, 22)
	req = append(req, 0x05, 0x01, 0x00) // VER, CMD=CONNECT, RSV
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			a4 := ip.As4()
			req = append(req, 0x01)
			req = append(req, a4[:]...)
		} else {
			a16 := ip.As16()
			req = append(req, 0x04)
			req = append(req, a16[:]...)
		}
	} else {
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(portNum>>8), byte(portNum&0xff))

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect rejected (rep=%d)", hdr[1])
	}
	var skipLen int
	switch hdr[3] {
	case 0x01:
		skipLen = 4 + 2
	case 0x04:
		skipLen = 16 + 2
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		skipLen = int(lb[0]) + 2
	}
	if skipLen > 0 {
		discard := make([]byte, skipLen)
		if _, err := io.ReadFull(conn, discard); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// Synchronous Windows IP Helper API PID lookups (zero race condition on first SYN / UDP packet).
func findTCPOwnerPID(isV6 bool, localIP netip.Addr, localPort uint16) uint32 {
	family := uintptr(afInet)
	if isV6 {
		family = uintptr(afInet6)
	}
	var size uint32
	_, _, _ = procGetExtTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, family, tcpTableOwnerPIDAll, 0)
	if size == 0 {
		return 0
	}
	buf := make([]byte, size+256)
	size = uint32(len(buf))
	ret, _, _ := procGetExtTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, tcpTableOwnerPIDAll, 0)
	if ret != 0 || size < 4 {
		return 0
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	if !isV6 {
		// MIB_TCPROW_OWNER_PID: State(4), LocalAddr(4), LocalPort(4, net-order in low 16), RemoteAddr(4), RemotePort(4), OwningPid(4) = 24 bytes
		const rowSize = 24
		l4 := localIP.As4()
		for i := 0; i < count; i++ {
			off := 4 + i*rowSize
			if off+rowSize > len(buf) {
				break
			}
			port := binary.BigEndian.Uint16(buf[off+8 : off+10])
			if port != localPort {
				continue
			}
			if buf[off+4] == l4[0] && buf[off+5] == l4[1] && buf[off+6] == l4[2] && buf[off+7] == l4[3] {
				return binary.LittleEndian.Uint32(buf[off+20 : off+24])
			}
		}
		// Fallback match by port alone if bound on 0.0.0.0
		for i := 0; i < count; i++ {
			off := 4 + i*rowSize
			if off+rowSize > len(buf) {
				break
			}
			if binary.BigEndian.Uint16(buf[off+8:off+10]) == localPort {
				return binary.LittleEndian.Uint32(buf[off+20 : off+24])
			}
		}
		return 0
	}
	// MIB_TCP6ROW_OWNER_PID: LocalAddr(16), LocalScope(4), LocalPort(4), RemoteAddr(16), RemoteScope(4), RemotePort(4), State(4), OwningPid(4) = 56 bytes
	const row6Size = 56
	l16 := localIP.As16()
	var fallback6 uint32
	for i := 0; i < count; i++ {
		off := 4 + i*row6Size
		if off+row6Size > len(buf) {
			break
		}
		if binary.BigEndian.Uint16(buf[off+20:off+22]) != localPort {
			continue
		}
		pid := binary.LittleEndian.Uint32(buf[off+52 : off+56])
		match := true
		for k := 0; k < 16; k++ {
			if buf[off+k] != l16[k] {
				match = false
				break
			}
		}
		if match {
			return pid
		}
		if fallback6 == 0 {
			fallback6 = pid
		}
	}
	return fallback6
}

func isProtectedBridgePeer(execPath string) bool {
	if execPath == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(execPath))
	return base == "proxybridgesvc.exe" || base == "proxybridge.exe"
}

// peekClientDomain reads the initial TLS ClientHello (including multi-segment post-quantum ML-KEM hellos)
// or HTTP/1.x request from clientConn to extract the target domain name before dialing SOCKS5.
func peekClientDomain(conn net.Conn, timeout time.Duration) (string, []byte) {
	if timeout <= 0 {
		timeout = 150 * time.Millisecond
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if n <= 0 {
		return "", nil
	}
	data := make([]byte, n)
	copy(data, buf[:n])

	// If this looks like a TLS Handshake record (0x16, version 0x03 0x00..0x04), ensure we read
	// the complete ClientHello record (post-quantum X25519MLKEM768 ClientHellos often span 2 TCP segments).
	if len(data) >= 5 && data[0] == 0x16 && data[1] == 0x03 && data[2] <= 0x04 {
		recLen := 5 + int(binary.BigEndian.Uint16(data[3:5]))
		if recLen > len(data) && recLen <= 16384 && err == nil {
			full := make([]byte, recLen)
			copy(full, data)
			got := len(data)
			for got < recLen {
				m, rerr := conn.Read(full[got:])
				if m > 0 {
					got += m
				}
				if rerr != nil {
					break
				}
			}
			data = full[:got]
		}
		if sni := extractTLSSNI(data); isValidDomainName(sni) {
			return sni, data
		}
		return "", data
	}

	if host := extractHTTPHost(data); isValidDomainName(host) {
		return host, data
	}
	return "", data
}

// extractTLSSNI parses RFC 5246 / RFC 8446 TLS ClientHello Server Name Indication (extension 0x0000).
func extractTLSSNI(data []byte) string {
	// TLS record header (5) + Handshake header (4) + Version (2) + Random (32) = 43 bytes minimum
	if len(data) < 44 || data[0] != 0x16 || data[5] != 0x01 {
		return ""
	}
	recEnd := 5 + int(binary.BigEndian.Uint16(data[3:5]))
	if recEnd > len(data) {
		recEnd = len(data)
	}
	pos := 5 + 4 + 2 + 32 // skip record hdr, handshake hdr, client_version, random
	if pos >= recEnd {
		return ""
	}
	// Session ID
	sessLen := int(data[pos])
	pos += 1 + sessLen
	if pos+2 > recEnd {
		return ""
	}
	// Cipher Suites
	csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > recEnd {
		return ""
	}
	// Compression Methods
	compLen := int(data[pos])
	pos += 1 + compLen
	if pos+2 > recEnd {
		return ""
	}
	// Extensions
	extTotalLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > recEnd {
		extEnd = recEnd
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 { // server_name
			if extLen < 5 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			sPos := pos + 2
			sEnd := sPos + listLen
			if sEnd > pos+extLen {
				sEnd = pos + extLen
			}
			for sPos+3 <= sEnd {
				nameType := data[sPos]
				nameLen := int(binary.BigEndian.Uint16(data[sPos+1 : sPos+3]))
				sPos += 3
				if sPos+nameLen > sEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 {
					return strings.TrimSpace(string(data[sPos : sPos+nameLen]))
				}
				sPos += nameLen
			}
			return ""
		}
		pos += extLen
	}
	return ""
}

func extractHTTPHost(data []byte) string {
	s := string(data)
	// Fast prefix check for standard HTTP methods
	isHTTP := false
	for _, m := range []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "} {
		if strings.HasPrefix(s, m) {
			isHTTP = true
			break
		}
	}
	if !isHTTP {
		return ""
	}
	for _, line := range strings.Split(s, "\r\n") {
		if line == "" {
			break
		}
		if len(line) > 5 && strings.EqualFold(line[:5], "host:") {
			val := strings.TrimSpace(line[5:])
			if h, _, err := net.SplitHostPort(val); err == nil {
				return h
			}
			return strings.Trim(val, "[]")
		}
	}
	return ""
}

func isValidDomainName(host string) bool {
	h := strings.TrimSpace(host)
	if len(h) == 0 || len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func findUDPOwnerPID(isV6 bool, localIP netip.Addr, localPort uint16) uint32 {
	family := uintptr(afInet)
	if isV6 {
		family = uintptr(afInet6)
	}
	var size uint32
	_, _, _ = procGetExtUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, family, udpTableOwnerPID, 0)
	if size == 0 {
		return 0
	}
	buf := make([]byte, size+256)
	size = uint32(len(buf))
	ret, _, _ := procGetExtUdpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, udpTableOwnerPID, 0)
	if ret != 0 || size < 4 {
		return 0
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	if !isV6 {
		// MIB_UDPROW_OWNER_PID: LocalAddr(4), LocalPort(4), OwningPid(4) = 12 bytes
		const rowSize = 12
		var fallback uint32
		l4 := localIP.As4()
		for i := 0; i < count; i++ {
			off := 4 + i*rowSize
			if off+rowSize > len(buf) {
				break
			}
			if binary.BigEndian.Uint16(buf[off+4:off+6]) != localPort {
				continue
			}
			pid := binary.LittleEndian.Uint32(buf[off+8 : off+12])
			if buf[off] == l4[0] && buf[off+1] == l4[1] && buf[off+2] == l4[2] && buf[off+3] == l4[3] {
				return pid
			}
			if fallback == 0 {
				fallback = pid
			}
		}
		return fallback
	}
	// MIB_UDP6ROW_OWNER_PID: LocalAddr(16), LocalScope(4), LocalPort(4), OwningPid(4) = 28 bytes
	const row6Size = 28
	for i := 0; i < count; i++ {
		off := 4 + i*row6Size
		if off+row6Size > len(buf) {
			break
		}
		if binary.BigEndian.Uint16(buf[off+20:off+22]) == localPort {
			return binary.LittleEndian.Uint32(buf[off+24 : off+28])
		}
	}
	return 0
}

func ensureInboundFirewallRule(coreExecPath string) {
	firewallRuleEnsured.Do(func() {
		if coreExecPath == "" {
			if exe, err := os.Executable(); err == nil {
				coreExecPath = exe
			}
		}
		if coreExecPath == "" {
			return
		}
		// Ensure Windows Defender Firewall permits reflected inbound TCP packets to our local WinDivert relay socket
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name=HacBox WinDivert Relay").Run()
		cmd := exec.Command(
			"netsh", "advfirewall", "firewall", "add", "rule",
			"name=HacBox WinDivert Relay",
			"dir=in",
			"action=allow",
			"program="+coreExecPath,
			"enable=yes",
			"profile=any",
		)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		_ = cmd.Run()
	})
}
