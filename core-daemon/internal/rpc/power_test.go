package rpc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"github.com/sagernet/sing-box/log"
)

func init() {
	// Isolate all rpc unit tests from real OS system proxy mutations (WinINet / networksetup / gsettings)
	// so running `go test ./...` on a developer workstation can never disable active internet proxy settings.
	defaultSysProxyDriver = sysProxyDriver{
		isActive: func() bool { return false },
		enable:   func(string, int, []string, string) error { return nil },
		disable:  func(string) error { return nil },
		syncUser: func(context.Context, string, []string, bool) error { return nil },
	}
}

func TestPowerResumeGateDebouncesAndAllowsFreshSuspend(t *testing.T) {
	var g powerResumeGate
	t0 := time.Unix(1700000000, 0)

	if !g.tryBeginResume(t0) {
		t.Fatal("first resume should be accepted")
	}
	// Concurrent duplicate resume (e.g., PBT_APMRESUMESUSPEND + Electron resume) must collapse.
	if g.tryBeginResume(t0.Add(200 * time.Millisecond)) {
		t.Fatal("concurrent resume while recovering must be rejected")
	}
	g.finishResume(t0.Add(2 * time.Second))

	// Another resume within cooldown without an intervening suspend is suppressed.
	if g.tryBeginResume(t0.Add(5 * time.Second)) {
		t.Fatal("resume within cooldown without fresh suspend must be rejected")
	}

	// An intervening suspend immediately permits the next resume even inside cooldown.
	g.markSuspended(t0.Add(6 * time.Second))
	if !g.tryBeginResume(t0.Add(7 * time.Second)) {
		t.Fatal("resume after fresh suspend should be accepted")
	}
	g.finishResume(t0.Add(8 * time.Second))

	// After cooldown expires, a wall-clock sleep-gap resume is accepted cleanly.
	if !g.tryBeginResume(t0.Add(8*time.Second + resumeRecoveryMinGap)) {
		t.Fatal("resume after cooldown window should be accepted")
	}
}

func TestShouldTreatAsSleepGap(t *testing.T) {
	if shouldTreatAsSleepGap(-30 * time.Second) {
		t.Fatal("backward NTP jump must not trigger sleep recovery")
	}
	if shouldTreatAsSleepGap(5 * time.Second) {
		t.Fatal("short jitter must not trigger sleep recovery")
	}
	if !shouldTreatAsSleepGap(sleepWallGapThreshold) {
		t.Fatal("gap at threshold should trigger sleep recovery")
	}
	if !shouldTreatAsSleepGap(4 * time.Hour) {
		t.Fatal("multi-hour hibernation should trigger sleep recovery")
	}
}

func TestLogStreamGateConcurrentHandoff(t *testing.T) {
	eng := engine.New(t.TempDir(), t.TempDir())
	var delivered atomic.Int32
	eng.LogHub().SetListener(func(model.CoreLogEntry) {
		delivered.Add(1)
	})

	s := &Server{
		engine:  eng,
		clients: make(map[*clientConn]struct{}),
	}
	a := &clientConn{authed: true}
	b := &clientConn{authed: true}
	s.addClient(a)
	s.addClient(b)

	for i := 0; i < 200; i++ {
		s.setClientLogStream(a, true)
		s.setClientLogStream(b, false)

		var start sync.WaitGroup
		var done sync.WaitGroup
		start.Add(1)
		done.Add(2)
		go func() {
			defer done.Done()
			start.Wait()
			s.setClientLogStream(a, false)
		}()
		go func() {
			defer done.Done()
			start.Wait()
			s.setClientLogStream(b, true)
		}()
		start.Done()
		done.Wait()

		before := delivered.Load()
		eng.LogHub().WriteMessage(log.LevelInfo, "handoff-check")
		if delivered.Load() != before+1 {
			t.Fatalf("iter %d: client B is subscribed, but global log stream gate was disabled", i)
		}
	}

	s.setClientLogStream(b, false)
	before := delivered.Load()
	eng.LogHub().WriteMessage(log.LevelInfo, "idle-check")
	if delivered.Load() != before {
		t.Fatal("expected global log stream gate disabled after all clients unsubscribed")
	}
}

func newTestPowerServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	eng := engine.New(dir, dir)
	// Keep logs in memory since recovery can log after publishing its final status.
	return &Server{
		dataDir:          dir,
		engine:           eng,
		diagLog:          engine.NewDiagnosticLog(""),
		state:            model.StateRunning,
		activeWinBridge:  true,
		connectedSinceMs: 1700000000000,
		runtimeGen:       1,
		clients:          make(map[*clientConn]struct{}),
		stopCh:           make(chan struct{}),
		powerTimings: powerTimingOverrides{
			settleDelay:        10 * time.Millisecond,
			networkWaitMax:     60 * time.Millisecond,
			networkPollStep:    10 * time.Millisecond,
			pendingFastStep:    15 * time.Millisecond,
			pendingSlowStep:    30 * time.Millisecond,
			pendingFastWindow:  50 * time.Millisecond,
			stuckPauseStep:     10 * time.Millisecond,
			stuckPauseCooldown: 200 * time.Millisecond,
			bridgeHealDelay:    15 * time.Millisecond,
			healMinGap:         10 * time.Second,
			healBudgetWindow:   5 * time.Minute,
			attempt2Backoff:    15 * time.Millisecond,
		},
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestDiagnosticLogRotationAndMemoryRing(t *testing.T) {
	dir := t.TempDir()
	// Small cap (1024 bytes) ensures file rotation and 128-entry ring wraparound are both exercised.
	dl := engine.NewDiagnosticLogWithMaxBytes(dir, 1024)
	for i := 0; i < 160; i++ {
		dl.Append(4, "[power] lifecycle event #"+strings.Repeat("x", 48))
	}
	recent := dl.Recent()
	if len(recent) != 128 {
		t.Fatalf("recent len after wraparound = %d, want 128", len(recent))
	}
	info, err := os.Stat(dl.Path())
	if err != nil {
		t.Fatalf("stat diagnostic.log: %v", err)
	}
	if info.Size() > 1024 {
		t.Fatalf("diagnostic.log exceeded maxBytes: %d > 1024", info.Size())
	}
	backupInfo, err := os.Stat(dl.Path() + ".1")
	if err != nil {
		t.Fatalf("expected rotated diagnostic.log.1 backup file: %v", err)
	}
	if backupInfo.Size() == 0 {
		t.Fatal("rotated diagnostic.log.1 must be non-empty")
	}
}

func TestDelayedPendingRecoveryAfterWakeTimeout(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var (
		bridgeActive atomic.Bool
		ipv4Ready    atomic.Bool
		recoverCalls atomic.Int32
	)
	bridgeActive.Store(true)

	s.winBridgeActiveFn = func() bool { return bridgeActive.Load() }
	s.stopWinBridgeFn = func() { bridgeActive.Store(false) }
	s.networkProbeFn = func() networkReadiness {
		if ipv4Ready.Load() {
			return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
		}
		return networkReadiness{}
	}
	s.recoverCoreLockedFn = func() error {
		s.runtimeGen++
		recoverCalls.Add(1)
		bridgeActive.Store(true)
		s.state = model.StateRunning
		return nil
	}

	// Trigger wake while network is completely down -> must NOT blindly reopen after timeout.
	s.HandlePowerEvent("resume", "test-wake")

	waitForCondition(t, 2*time.Second, "pending recovery entered", func() bool {
		s.opMu.Lock()
		defer s.opMu.Unlock()
		return s.pendingResume.active && !s.isPowerRecovering()
	})

	if recoverCalls.Load() != 0 {
		t.Fatalf("core recovery must not run while offline; calls=%d", recoverCalls.Load())
	}
	if bridgeActive.Load() {
		t.Fatal("WinBridge must stay stopped while waiting for network")
	}
	s.opMu.Lock()
	st := s.currentStatus()
	s.opMu.Unlock()
	if st.WinBridgeState != model.WinBridgeStateWaitingNetwork || st.WinBridgeActive {
		t.Fatalf("expected WAITING_NETWORK/inactive status while pending, got state=%s active=%v", st.WinBridgeState, st.WinBridgeActive)
	}

	// Simulate +38s and +120s delayed ticks while still offline: still 0 recoveries.
	now := time.Now().Round(0)
	s.tickRecoveryWatchdog(now.Add(38 * time.Second))
	s.tickRecoveryWatchdog(now.Add(90 * time.Second))
	if recoverCalls.Load() != 0 {
		t.Fatalf("expected 0 recoveries while offline at +38s/+90s, got %d", recoverCalls.Load())
	}

	// Simulate IPv4 coming back at +120s -> monitorLoop watchdog completes recovery cleanly.
	ipv4Ready.Store(true)
	s.tickRecoveryWatchdog(now.Add(120 * time.Second))

	waitForCondition(t, 2*time.Second, "delayed recovery completion", func() bool {
		return recoverCalls.Load() == 1 && bridgeActive.Load()
	})

	s.opMu.Lock()
	st = s.currentStatus()
	pendingStillActive := s.pendingResume.active
	s.opMu.Unlock()
	if pendingStillActive {
		t.Fatal("pendingResume must be cleared after delayed recovery completes")
	}
	if st.WinBridgeState != model.WinBridgeStateActive || !st.WinBridgeActive {
		t.Fatalf("expected ACTIVE status after delayed recovery, got state=%s active=%v", st.WinBridgeState, st.WinBridgeActive)
	}
}

func TestIPv6OnlyDoesNotPrematurelyRecoverOrThrash(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("IPv4-first Windows sing-tun alignment check applies to Windows")
	}
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var (
		bridgeActive atomic.Bool
		ipv4Ready    atomic.Bool
		recoverCalls atomic.Int32
	)
	bridgeActive.Store(true)

	s.winBridgeActiveFn = func() bool { return bridgeActive.Load() }
	s.stopWinBridgeFn = func() { bridgeActive.Store(false) }
	s.corePauseStateFn = func() (bool, bool) { return !ipv4Ready.Load(), false }
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{
			HasIPv4DefaultRoute: ipv4Ready.Load(),
			IPv4Interface:       "WLAN",
			HasIPv6DefaultRoute: true,
			IPv6Interface:       "WLAN",
		}
	}
	s.recoverCoreLockedFn = func() error {
		s.runtimeGen++
		recoverCalls.Add(1)
		bridgeActive.Store(true)
		s.state = model.StateRunning
		return nil
	}

	// Reproduce exact 17:43:07 scenario: IPv6 immediately Internet, IPv4 absent & sing-box paused.
	s.HandlePowerEvent("resume", "test-ipv6-first")
	waitForCondition(t, 2*time.Second, "pending entered under IPv6-only", func() bool {
		s.opMu.Lock()
		defer s.opMu.Unlock()
		return s.pendingResume.active && !s.isPowerRecovering()
	})

	// Multiple ticks across 2 minutes of IPv6-only must NOT thrash or restart core.
	base := time.Now().Round(0)
	for sec := 5; sec <= 120; sec += 10 {
		s.tickRecoveryWatchdog(base.Add(time.Duration(sec) * time.Second))
	}
	if recoverCalls.Load() != 0 {
		t.Fatalf("IPv6-only period triggered %d premature recoveries, want 0", recoverCalls.Load())
	}

	// Once IPv4 finally arrives, exactly one recovery runs.
	ipv4Ready.Store(true)
	s.tickRecoveryWatchdog(base.Add(130 * time.Second))
	waitForCondition(t, 2*time.Second, "recovery after IPv4 arrival", func() bool {
		return recoverCalls.Load() == 1
	})
}

func TestPendingCancelledByManualStopReloadOrModeSwitch(t *testing.T) {
	scenarios := []struct {
		name   string
		mutate func(s *Server)
	}{
		{
			name: "manual stop during pending",
			mutate: func(s *Server) {
				s.opMu.Lock()
				s.stopGen++
				s.runtimeGen++
				s.pendingResume = pendingResumeState{}
				s.winBridgeWaiting = false
				s.state = model.StateStopped
				s.opMu.Unlock()
			},
		},
		{
			name: "manual node switch / reload during pending (runtimeGen bumps, stopGen unchanged)",
			mutate: func(s *Server) {
				s.opMu.Lock()
				s.runtimeGen++
				s.pendingResume = pendingResumeState{}
				s.winBridgeWaiting = false
				s.state = model.StateRunning
				s.opMu.Unlock()
			},
		},
		{
			name: "manual switch to DIRECT/TUN mode during pending",
			mutate: func(s *Server) {
				s.opMu.Lock()
				s.runtimeGen++
				s.pendingResume = pendingResumeState{}
				s.activeWinBridge = false
				s.winBridgeWaiting = false
				s.state = model.StateRunning
				s.opMu.Unlock()
			},
		},
	}

	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			s := newTestPowerServer(t)
			defer close(s.stopCh)

			var (
				bridgeActive atomic.Bool
				ipv4Ready    atomic.Bool
				recoverCalls atomic.Int32
			)
			bridgeActive.Store(true)
			s.winBridgeActiveFn = func() bool { return bridgeActive.Load() }
			s.stopWinBridgeFn = func() { bridgeActive.Store(false) }
			s.networkProbeFn = func() networkReadiness {
				return networkReadiness{HasIPv4DefaultRoute: ipv4Ready.Load(), IPv4Interface: "WLAN"}
			}
			s.recoverCoreLockedFn = func() error {
				s.runtimeGen++
				recoverCalls.Add(1)
				return nil
			}

			s.HandlePowerEvent("resume", "test-cancel")
			waitForCondition(t, 2*time.Second, "pending entered", func() bool {
				s.opMu.Lock()
				defer s.opMu.Unlock()
				return s.pendingResume.active && !s.isPowerRecovering()
			})

			// User performs manual action while pending.
			sc.mutate(s)

			// Network comes back afterwards: stale pending recovery must NOT fire.
			ipv4Ready.Store(true)
			s.tickRecoveryWatchdog(time.Now().Add(10 * time.Second))
			time.Sleep(40 * time.Millisecond)

			if recoverCalls.Load() != 0 {
				t.Fatalf("stale pending recovery fired %d time(s) after %s", recoverCalls.Load(), sc.name)
			}
		})
	}
}

func TestConsecutiveSuspendResumeAndDuplicateNotifications(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var recoverCalls atomic.Int32
	s.winBridgeActiveFn = func() bool { return true }
	s.stopWinBridgeFn = func() {}
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		s.runtimeGen++
		recoverCalls.Add(1)
		return nil
	}

	// Burst duplicate resumes from SCM + Electron + clock-gap must collapse to 1 recovery.
	s.HandlePowerEvent("suspend", "scm")
	s.HandlePowerEvent("resume", "scm")
	s.HandlePowerEvent("resume", "electron")
	s.HandlePowerEvent("resume", "clock-gap-45s")

	waitForCondition(t, 2*time.Second, "first recovery done", func() bool {
		return recoverCalls.Load() == 1 && !s.isPowerRecovering()
	})
	time.Sleep(30 * time.Millisecond)
	if recoverCalls.Load() != 1 {
		t.Fatalf("duplicate resumes triggered %d recoveries, want 1", recoverCalls.Load())
	}

	// Fresh suspend immediately unlocks the next resume cleanly.
	s.HandlePowerEvent("suspend", "electron")
	s.HandlePowerEvent("resume", "electron")
	waitForCondition(t, 2*time.Second, "second recovery after fresh suspend", func() bool {
		return recoverCalls.Load() == 2 && !s.isPowerRecovering()
	})
}

func TestBridgeAutoRecoveryExhaustedShowsFailedState(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var bridgeActive atomic.Bool
	bridgeActive.Store(false) // handle already closed by teardownFatalSession
	s.winBridgeActiveFn = func() bool { return bridgeActive.Load() }
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		return errors.New("simulated open error")
	}

	// Exhaust retry budget within sliding window.
	now := time.Now().Round(0)
	s.nowFn = func() time.Time { return now }
	s.powerMu.Lock()
	s.bridgeHealHistory = []time.Time{now.Add(-3 * time.Minute), now.Add(-2 * time.Minute), now.Add(-1 * time.Minute)}
	s.powerMu.Unlock()

	s.handleWinBridgeStateChangeForGen(1, false, "WinDivertRecv failed 8 times")
	s.scheduleBridgeRecoveryForGen(1, "WinDivertRecv failed 8 times")

	s.opMu.Lock()
	st := s.currentStatus()
	s.opMu.Unlock()
	if st.WinBridgeActive {
		t.Fatal("WinBridgeActive must be false when handle is closed")
	}
	if st.WinBridgeState != model.WinBridgeStateFailed {
		t.Fatalf("WinBridgeState = %s, want FAILED", st.WinBridgeState)
	}
	if !strings.Contains(st.WinBridgeMessage, "auto-recovery exhausted") {
		t.Fatalf("expected failure diagnostic message, got %q", st.WinBridgeMessage)
	}
}

func TestLateFatalCallbackDoesNotReloadHealthySuccessor(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var (
		bridgeActive atomic.Bool
		recoverCalls atomic.Int32
	)
	bridgeActive.Store(true)
	s.winBridgeActiveFn = func() bool { return bridgeActive.Load() }
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		s.runtimeGen++
		recoverCalls.Add(1)
		return nil
	}

	// Simulate manual node switch / reload advancing runtimeGen from 1 -> 2 before gen 1's late callback runs.
	s.opMu.Lock()
	oldGen := s.runtimeGen // 1
	s.runtimeGen = 2
	s.opMu.Unlock()

	s.handleWinBridgeStateChangeForGen(oldGen, false, "stale gen 1 failure")
	s.scheduleBridgeRecoveryForGen(oldGen, "stale gen 1 failure")
	time.Sleep(50 * time.Millisecond)

	s.opMu.Lock()
	curGen := s.runtimeGen
	st := s.currentStatus()
	s.opMu.Unlock()
	if recoverCalls.Load() != 0 {
		t.Fatalf("stale gen 1 fatal callback reloaded healthy gen 2: calls=%d gen=%d", recoverCalls.Load(), curGen)
	}
	if curGen != 2 || st.WinBridgeState != model.WinBridgeStateActive {
		t.Fatalf("healthy gen 2 corrupted by stale callback: gen=%d state=%s", curGen, st.WinBridgeState)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestStaleActiveBroadcastNeverOverwritesNewFailure(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	out := &lockedBuffer{}
	cc := &clientConn{authed: true, writer: out}
	s.addClient(cc)

	var (
		bridgeActive atomic.Bool
		injectedFail atomic.Bool
	)
	bridgeActive.Store(true)
	s.winBridgeActiveFn = func() bool { return bridgeActive.Load() }
	s.stopWinBridgeFn = func() { bridgeActive.Store(false) }
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		s.runtimeGen++
		bridgeActive.Store(true)
		s.state = model.StateRunning
		return nil
	}

	// Hook LogHub listener to inject an immediate fatal failure on the newly recovered generation
	// RIGHT AFTER executeControlledRecovery releases opMu and BEFORE it calls broadcastStatus(ACTIVE).
	s.engine.LogHub().SetStreamEnabled(true)
	s.engine.LogHub().SetListener(func(entry model.CoreLogEntry) {
		if strings.Contains(entry.Message, "[power] recovery complete") && injectedFail.CompareAndSwap(false, true) {
			s.opMu.Lock()
			newGen := s.runtimeGen
			s.opMu.Unlock()
			bridgeActive.Store(false)
			s.handleWinBridgeStateChangeForGen(newGen, false, "immediate post-recovery fatal")
		}
	})

	s.HandlePowerEvent("resume", "test-race")
	waitForCondition(t, 2*time.Second, "recovery finished and failure injected", func() bool {
		return injectedFail.Load() && !s.isPowerRecovering()
	})
	time.Sleep(30 * time.Millisecond)

	var states []model.WinBridgeState
	var revisions []uint64
	var sawNetworkResumed bool
	scanner := bufio.NewScanner(strings.NewReader(out.String()))
	for scanner.Scan() {
		var env struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &env); err != nil {
			continue
		}
		if env.Method == "event/coreState" {
			var st model.CoreStatus
			if err := json.Unmarshal(env.Params, &st); err == nil {
				states = append(states, st.WinBridgeState)
				revisions = append(revisions, st.StatusRevision)
			}
		} else if env.Method == "event/networkResumed" {
			sawNetworkResumed = true
		}
	}

	if len(states) == 0 {
		t.Fatal("expected event/coreState broadcasts")
	}
	for i := 1; i < len(revisions); i++ {
		if revisions[i] <= revisions[i-1] {
			t.Fatalf("non-monotonic statusRevision sequence: %v (states=%v)", revisions, states)
		}
	}
	if last := states[len(states)-1]; last != model.WinBridgeStateFailed {
		t.Fatalf("final emitted WinBridgeState = %s, want FAILED (sequence=%v, revs=%v)", last, states, revisions)
	}
	if sawNetworkResumed {
		t.Fatal("event/networkResumed must NOT be emitted when newly recovered bridge already failed")
	}
}

func TestPendingAndInflightRecoveryCancelledByFreshSuspend(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var (
		bridgeActive atomic.Bool
		ipv4Ready    atomic.Bool
		devPaused    atomic.Bool
		recoverCalls atomic.Int32
	)
	bridgeActive.Store(true)
	s.winBridgeActiveFn = func() bool { return bridgeActive.Load() }
	s.stopWinBridgeFn = func() { bridgeActive.Store(false) }
	s.corePauseStateFn = func() (bool, bool) { return false, devPaused.Load() }
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: ipv4Ready.Load(), IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		s.runtimeGen++
		recoverCalls.Add(1)
		bridgeActive.Store(true)
		return nil
	}

	// 1st wake enters pending because IPv4 is absent.
	s.HandlePowerEvent("resume", "wake-1")
	waitForCondition(t, 2*time.Second, "pending entered", func() bool {
		s.opMu.Lock()
		defer s.opMu.Unlock()
		return s.pendingResume.active && !s.isPowerRecovering()
	})

	// User closes lid again (fresh suspend): pending recovery MUST be cancelled/frozen.
	devPaused.Store(true)
	s.HandlePowerEvent("suspend", "lid-2")

	// Transient IPv4 route appears during sleep -> old pending MUST NOT restart core!
	ipv4Ready.Store(true)
	s.tickRecoveryWatchdog(time.Now().Add(30 * time.Second))
	time.Sleep(40 * time.Millisecond)
	if recoverCalls.Load() != 0 {
		t.Fatalf("old recovery restarted core during fresh suspend: calls=%d", recoverCalls.Load())
	}

	// Next genuine wake recovers cleanly.
	devPaused.Store(false)
	s.HandlePowerEvent("resume", "wake-2")
	waitForCondition(t, 2*time.Second, "recovery on wake-2", func() bool {
		return recoverCalls.Load() == 1 && !s.isPowerRecovering()
	})
}

func TestRoutePauseDesyncAbortsIfCoreSelfWakesMidProbe(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var (
		netPaused    atomic.Bool
		probeCount   atomic.Int32
		recoverCalls atomic.Int32
	)
	netPaused.Store(true)
	s.winBridgeActiveFn = func() bool { return true }
	s.corePauseStateFn = func() (bool, bool) { return netPaused.Load(), false }
	s.networkProbeFn = func() networkReadiness {
		if probeCount.Add(1) == 3 {
			// sing-box wakes itself up right during the 3rd probe!
			netPaused.Store(false)
		}
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		s.runtimeGen++
		recoverCalls.Add(1)
		return nil
	}

	now := time.Now().Round(0)
	s.tickRecoveryWatchdog(now)
	s.tickRecoveryWatchdog(now.Add(20 * time.Millisecond))
	s.tickRecoveryWatchdog(now.Add(40 * time.Millisecond))
	time.Sleep(40 * time.Millisecond)

	if recoverCalls.Load() != 0 {
		t.Fatalf("desync watchdog reloaded core after NetworkPause already cleared: calls=%d", recoverCalls.Load())
	}
}

func TestBridgeHealCooldownDeferredRetryAndSlidingWindowBudget(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var (
		clockMu      sync.Mutex
		curNow       = time.Unix(1700000000, 0)
		bridgeActive atomic.Bool
		recoverCalls atomic.Int32
	)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	advance := func(d time.Duration) time.Time {
		clockMu.Lock()
		curNow = curNow.Add(d)
		tNow := curNow
		clockMu.Unlock()
		return tNow
	}

	bridgeActive.Store(true)
	s.nowFn = getNow
	s.winBridgeActiveFn = func() bool { return bridgeActive.Load() }
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		s.runtimeGen++
		recoverCalls.Add(1)
		bridgeActive.Store(true)
		return nil
	}

	// Failure #1 at t=0 -> heals immediately (budget 1/3).
	bridgeActive.Store(false)
	s.scheduleBridgeRecoveryForGen(1, "fatal-1")
	waitForCondition(t, 2*time.Second, "heal #1", func() bool { return recoverCalls.Load() == 1 })

	// Failure #2 at t=+2s (inside 10s cooldown) -> deferred into pendingHeal, NOT dropped!
	advance(2 * time.Second)
	bridgeActive.Store(false)
	s.scheduleBridgeRecoveryForGen(2, "fatal-2-in-cooldown")
	s.opMu.Lock()
	hasPendingHeal := s.pendingHeal.active
	s.opMu.Unlock()
	if !hasPendingHeal {
		t.Fatal("expected cooldown failure to register deferred pendingHeal retry")
	}

	// Advancing past 10s cooldown triggers heal #2 (budget 2/3).
	s.tickRecoveryWatchdog(advance(9 * time.Second))
	waitForCondition(t, 2*time.Second, "deferred heal #2", func() bool { return recoverCalls.Load() == 2 })

	// Failure #3 at t=+30s (past cooldown, within 5m budget window) -> heals (budget 3/3).
	advance(20 * time.Second)
	bridgeActive.Store(false)
	s.scheduleBridgeRecoveryForGen(3, "fatal-3")
	waitForCondition(t, 2*time.Second, "heal #3", func() bool { return recoverCalls.Load() == 3 })

	// Failure #4 at t=+50s (past cooldown, STILL inside 5m budget window!) -> MUST be rejected (budget exhausted)!
	advance(20 * time.Second)
	bridgeActive.Store(false)
	s.scheduleBridgeRecoveryForGen(4, "fatal-4-over-budget")
	time.Sleep(50 * time.Millisecond)

	if got := recoverCalls.Load(); got != 3 {
		t.Fatalf("sliding-window heal budget failed: executed %d heals within 5m, want cap 3", got)
	}
	s.opMu.Lock()
	st := s.currentStatus()
	s.opMu.Unlock()
	if st.WinBridgeState != model.WinBridgeStateFailed || !strings.Contains(st.WinBridgeMessage, "auto-recovery exhausted") {
		t.Fatalf("expected FAILED/exhausted state after 4th failure in window, got state=%s msg=%q", st.WinBridgeState, st.WinBridgeMessage)
	}
}

func TestRoutePauseDesyncControlledRecovery(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var (
		netPaused    atomic.Bool
		recoverCalls atomic.Int32
	)
	netPaused.Store(true)
	s.winBridgeActiveFn = func() bool { return true }
	s.corePauseStateFn = func() (bool, bool) { return netPaused.Load(), false }
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		s.runtimeGen++
		recoverCalls.Add(1)
		netPaused.Store(false)
		return nil
	}

	now := time.Now().Round(0)
	// First 2 probes (< streak 3) must not fire yet.
	s.tickRecoveryWatchdog(now)
	s.tickRecoveryWatchdog(now.Add(20 * time.Millisecond))
	if recoverCalls.Load() != 0 {
		t.Fatalf("desync recovery fired too early: %d", recoverCalls.Load())
	}

	// 3rd consecutive probe triggers controlled recovery.
	s.tickRecoveryWatchdog(now.Add(40 * time.Millisecond))
	waitForCondition(t, 2*time.Second, "route-pause desync recovery", func() bool {
		return recoverCalls.Load() == 1
	})
}

func TestCancelledWakeDoesNotDropNextGenuineResumeWithinDebounce(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var active atomic.Bool
	active.Store(true)
	s.winBridgeActiveFn = active.Load
	s.stopWinBridgeFn = func() { active.Store(false) }

	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var probes, recovers atomic.Int32
	s.networkProbeFn = func() networkReadiness {
		if probes.Add(1) == 1 {
			close(entered)
			<-release
		}
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		s.runtimeGen++
		recovers.Add(1)
		active.Store(true)
		s.state = model.StateRunning
		return nil
	}

	s.powerEpoch = 1
	cancel, ok := s.powerGate.tryBeginResumeEpoch(s.now(), 1)
	if !ok {
		t.Fatal("initial wake rejected")
	}
	go func() {
		s.recoverAfterResume("micro-wake", 1, cancel)
		close(done)
	}()

	<-entered
	s.HandlePowerEvent("suspend", "second-sleep")
	close(release)
	<-done

	// Genuine wake immediately after cancelled micro-wake MUST NOT be dropped by debounce.
	s.HandlePowerEvent("resume", "actual-lid-open")
	waitForCondition(t, 2*time.Second, "actual wake recovery", func() bool {
		return recovers.Load() == 1 && !s.isPowerRecovering()
	})
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.deviceSuspended {
		t.Fatalf("deviceSuspended remained true after genuine wake")
	}
	if !active.Load() {
		t.Fatalf("WinBridge was not restored after genuine wake")
	}
}

func TestRoutePauseDesyncRetryAfterTeardownError(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	paused := true
	s.corePauseStateFn = func() (bool, bool) { return paused, false }
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	calls := 0
	s.recoverCoreLockedFn = func() error {
		calls++
		s.runtimeGen++
		if calls == 1 {
			s.state = model.StateStopped
			paused = false
			return errors.New("transient start error after engine.Stop")
		}
		s.state = model.StateRunning
		return nil
	}

	s.executeControlledRecovery(s.runtimeGen, s.powerEpoch, 0, "route-pause-desync", nil, true)
	if calls != 2 || s.state != model.StateRunning {
		t.Fatalf("route-pause-desync failed to retry after teardown error: calls=%d state=%s", calls, s.state)
	}
}

func TestFailedRestartSuspendResumesRunningIntentAndManualStopCancelsIt(t *testing.T) {
	t.Run("suspend during backoff preserves running intent across long sleep", func(t *testing.T) {
		s := newTestPowerServer(t)
		defer close(s.stopCh)
		s.powerTimings.attempt2Backoff = 2 * time.Second

		base := time.Now().Round(0)
		var secs atomic.Int64
		s.nowFn = func() time.Time { return base.Add(time.Duration(secs.Load()) * time.Second) }

		var calls atomic.Int32
		s.networkProbeFn = func() networkReadiness {
			return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
		}
		s.recoverCoreLockedFn = func() error {
			s.runtimeGen++
			if calls.Add(1) == 1 {
				s.state = model.StateStopped
				return errors.New("start failed after teardown")
			}
			s.state = model.StateRunning
			return nil
		}

		s.powerEpoch = 1
		ch, ok := s.powerGate.tryBeginResumeEpoch(s.now(), 1)
		if !ok {
			t.Fatal("initial wake rejected")
		}
		done := make(chan struct{})
		go func() {
			s.recoverAfterResume("first", 1, ch)
			close(done)
		}()

		waitForCondition(t, 2*time.Second, "attempt 1 failed", func() bool {
			return strings.Contains(strings.Join(s.diagLog.Recent(), "|"), "attempt 1 failed")
		})
		secs.Store(1)
		s.HandlePowerEvent("suspend", "backoff-sleep")
		<-done

		secs.Store(120)
		s.HandlePowerEvent("resume", "after-long-sleep")
		waitForCondition(t, 2*time.Second, "resumed after long sleep", func() bool {
			return calls.Load() == 2 && !s.isPowerRecovering()
		})
		s.opMu.Lock()
		defer s.opMu.Unlock()
		if s.state != model.StateRunning || s.wantRunningAfterRecovery {
			t.Fatalf("unexpected state after recovery: state=%s wantRunning=%v", s.state, s.wantRunningAfterRecovery)
		}
	})

	t.Run("manual stopCore clears recovery intent so next wake stays stopped", func(t *testing.T) {
		s := newTestPowerServer(t)
		defer close(s.stopCh)
		s.powerTimings.attempt2Backoff = 2 * time.Second

		var calls atomic.Int32
		s.networkProbeFn = func() networkReadiness {
			return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
		}
		s.recoverCoreLockedFn = func() error {
			s.runtimeGen++
			calls.Add(1)
			s.state = model.StateStopped
			return errors.New("start failed")
		}

		s.HandlePowerEvent("resume", "wake-1")
		waitForCondition(t, 2*time.Second, "attempt 1 failed", func() bool {
			return calls.Load() == 1
		})

		if err := s.stopCore(); err != nil {
			t.Fatalf("stopCore: %v", err)
		}

		s.HandlePowerEvent("suspend", "sleep-after-manual-stop")
		s.HandlePowerEvent("resume", "wake-after-manual-stop")
		waitForCondition(t, 2*time.Second, "wake-2 finished", func() bool {
			return !s.isPowerRecovering()
		})
		time.Sleep(40 * time.Millisecond)

		if calls.Load() != 1 {
			t.Fatalf("manual stopCore must prevent subsequent wake auto-restart: calls=%d", calls.Load())
		}
	})
}

func TestTransientDevicePauseDuringPendingHandoffRequeuesCleanly(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	s.pendingResume = pendingResumeState{active: true, expectedGen: s.runtimeGen, source: "late"}
	var checks, calls atomic.Int32
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.corePauseStateFn = func() (bool, bool) {
		return false, checks.Add(1) == 2
	}
	s.recoverCoreLockedFn = func() error {
		calls.Add(1)
		s.runtimeGen++
		s.state = model.StateRunning
		return nil
	}

	s.tickRecoveryWatchdog(time.Now())
	waitForCondition(t, 2*time.Second, "transient device pause requeued", func() bool {
		return strings.Contains(strings.Join(s.diagLog.Recent(), "|"), "aborted before attempt")
	})

	for i := 1; i <= 10; i++ {
		s.tickRecoveryWatchdog(time.Now().Add(time.Duration(i) * time.Second))
		if calls.Load() > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	waitForCondition(t, 2*time.Second, "requeued recovery completes", func() bool {
		return calls.Load() == 1
	})
}

func TestPreSuspendHealAtPowerEpochZeroCannotPierceNextWake(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	s.powerTimings.settleDelay = 2 * time.Second
	s.powerTimings.bridgeHealDelay = 10 * time.Millisecond

	entered, release := make(chan struct{}), make(chan struct{})
	var probes, calls atomic.Int32
	s.networkProbeFn = func() networkReadiness {
		if probes.Add(1) == 1 {
			close(entered)
			<-release
		}
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		calls.Add(1)
		s.runtimeGen++
		return nil
	}

	s.scheduleBridgeRecoveryForGen(1, "pre-sleep-heal")
	<-entered
	s.HandlePowerEvent("suspend", "first")
	s.HandlePowerEvent("resume", "first")
	waitForCondition(t, 2*time.Second, "next wake settling", func() bool {
		s.opMu.Lock()
		defer s.opMu.Unlock()
		return s.winBridgeWaiting
	})

	close(release)
	time.Sleep(100 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatalf("epoch-0 heal pierced through new wake settle window: calls=%d", calls.Load())
	}
}

func TestRetryAttempt2DefersToPendingWhenRouteLostDuringBackoff(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var ipv4Up atomic.Bool
	ipv4Up.Store(true)
	var calls atomic.Int32
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: ipv4Up.Load(), IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		s.runtimeGen++
		if calls.Add(1) == 1 {
			s.state = model.StateStopped
			ipv4Up.Store(false)
			return errors.New("start failed as route dropped")
		}
		s.state = model.StateRunning
		return nil
	}

	s.HandlePowerEvent("resume", "route-loss")
	waitForCondition(t, 2*time.Second, "resume worker parked in pending", func() bool {
		return !s.isPowerRecovering()
	})
	if calls.Load() != 1 {
		t.Fatalf("expected attempt 2 to defer instead of retrying offline: calls=%d", calls.Load())
	}

	s.opMu.Lock()
	hasPending := s.pendingResume.active
	wantRunning := s.wantRunningAfterRecovery
	s.opMu.Unlock()
	if !hasPending || !wantRunning {
		t.Fatalf("expected parked pendingResume with wantRunningAfterRecovery=true, got pending=%v wantRunning=%v", hasPending, wantRunning)
	}

	// Once IPv4 returns, watchdog recovers the stopped core automatically.
	ipv4Up.Store(true)
	s.tickRecoveryWatchdog(time.Now().Add(time.Minute))
	waitForCondition(t, 2*time.Second, "deferred recovery completes after route returns", func() bool {
		return calls.Load() == 2
	})
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.state != model.StateRunning {
		t.Fatalf("state = %s, want RUNNING", s.state)
	}
}

type blockingClientWriter struct {
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (w *blockingClientWriter) Write(p []byte) (int, error) {
	if w.calls.Add(1) == 1 {
		close(w.entered)
		<-w.release
	}
	return len(p), nil
}

func TestStalledClientDoesNotBlockRecoveryOrFastClient(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var calls, probes atomic.Int32
	s.networkProbeFn = func() networkReadiness {
		probes.Add(1)
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		calls.Add(1)
		s.runtimeGen++
		s.state = model.StateRunning
		return nil
	}

	stalled := &blockingClientWriter{entered: make(chan struct{}), release: make(chan struct{})}
	fastBuf := &lockedBuffer{}
	s.addClient(&clientConn{writer: stalled, authed: true})
	s.addClient(&clientConn{writer: fastBuf, authed: true})

	s.HandlePowerEvent("resume", "slow-consumer")
	<-stalled.entered

	waitForCondition(t, 2*time.Second, "recovery completes while slow client is still blocked", func() bool {
		return calls.Load() == 1 && probes.Load() >= 1 && !s.isPowerRecovering()
	})
	if !strings.Contains(fastBuf.String(), "event/coreState") {
		t.Fatal("fast client did not receive event/coreState while slow client was stalled")
	}

	close(stalled.release)
}

func TestSnapshotRevisionMonotonicAcrossStoreMutations(t *testing.T) {
	dir := t.TempDir()
	srv, err := NewServer(dir, dir, "")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Shutdown()

	snap1 := srv.stateSnapshot()
	if snap1.SnapshotRevision == 0 || snap1.Status.StatusRevision == 0 {
		t.Fatalf("initial snapshot must carry non-zero revision: snapRev=%d statusRev=%d", snap1.SnapshotRevision, snap1.Status.StatusRevision)
	}
	if snap1.ServerInstanceId == "" || snap1.Status.ServerInstanceId != snap1.ServerInstanceId {
		t.Fatalf("expected non-empty matching serverInstanceId, got snap=%q status=%q", snap1.ServerInstanceId, snap1.Status.ServerInstanceId)
	}

	if _, err := srv.store.UpdateSettings(func(st *model.AppSettings) {
		st.OutboundMode = "GLOBAL"
	}); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	snap2 := srv.stateSnapshot()
	if snap2.SnapshotRevision <= snap1.SnapshotRevision || snap2.Status.StatusRevision <= snap1.Status.StatusRevision {
		t.Fatalf("expected settings mutation to bump snapshot/status revision: before=(%d,%d) after=(%d,%d)",
			snap1.SnapshotRevision, snap1.Status.StatusRevision, snap2.SnapshotRevision, snap2.Status.StatusRevision)
	}
}

func TestSnapshotRevisionNeverCollidesUnderConcurrentStoreUpdate(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	db, err := store.Open(s.dataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	s.store = db
	s.instanceID = "test-inst"
	s.statusRev = 1
	s.stateRev.Store(1)
	db.SetOnMutate(func() { s.stateRev.Add(1) })

	// Use an editable boolean on the local-only Mac build.
	field := func(st *model.AppSettings) *bool {
		if runtime.GOOS == "darwin" {
			return &st.AutoConnect
		}
		return &st.SystemProxyEnabled
	}
	if _, err := db.UpdateSettings(func(st *model.AppSettings) { *field(st) = false }); err != nil {
		t.Fatalf("init UpdateSettings: %v", err)
	}

	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	s.winBridgeActiveFn = func() bool {
		once.Do(func() {
			close(entered)
			<-release
		})
		return false
	}

	readCh := make(chan model.StateSnapshot, 1)
	// Test the first capture. stateSnapshot retries a pending capture,
	// which is tested separately by TestReviewSnapshotGenerationAndBoundedRetry.
	go func() {
		readCh <- s.captureSnapshot(func() ([]model.OutboundGroupSnapshot, model.TailscaleStatusSnapshot) {
			return nil, model.TailscaleStatusSnapshot{}
		})
	}()

	<-entered
	if _, err := db.UpdateSettings(func(st *model.AppSettings) { *field(st) = true }); err != nil {
		close(release)
		t.Fatalf("concurrent UpdateSettings: %v", err)
	}
	close(release)

	earlier := <-readCh
	later := s.stateSnapshot()
	if !earlier.RuntimePending || later.RuntimePending {
		t.Fatal("missed change during first capture")
	}
	if *field(&earlier.Settings) || !*field(&later.Settings) {
		t.Fatalf("unexpected settings pair: earlier=%v later=%v", *field(&earlier.Settings), *field(&later.Settings))
	}
	if earlier.SnapshotRevision >= later.SnapshotRevision {
		t.Fatalf("conflicting snapshots collided or inverted revisions: earlier(false)=%d later(true)=%d", earlier.SnapshotRevision, later.SnapshotRevision)
	}
}

// Block atomic publication on all platforms, including writers using a
// private random temporary file. Restore the original state before reopening.
func blockStateWrites(t *testing.T, dir string) func() {
	t.Helper()
	path := filepath.Join(dir, "hacbox-state.json")
	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".original", path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStoreUpdateSettingsRollsBackOnSaveFailure(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	db, err := store.Open(s.dataDir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	s.store = db
	s.stateRev.Store(1)
	db.SetOnMutate(func() { s.stateRev.Add(1) })

	before := s.stateSnapshot()
	unblock := blockStateWrites(t, s.dataDir)
	defer unblock()
	if _, err := db.UpdateSettings(func(st *model.AppSettings) { st.SystemProxyEnabled = !st.SystemProxyEnabled }); err == nil {
		t.Fatal("expected save failure when state path is a directory")
	}
	after := s.stateSnapshot()
	if before.Settings.SystemProxyEnabled != after.Settings.SystemProxyEnabled || before.SnapshotRevision != after.SnapshotRevision {
		t.Fatalf("failed save leaked into memory: before=(%v@%d) after=(%v@%d)",
			before.Settings.SystemProxyEnabled, before.SnapshotRevision, after.Settings.SystemProxyEnabled, after.SnapshotRevision)
	}
}

func TestStoppedManualStopBumpsRevisionWhenCancellingPending(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	s.state = model.StateStopped
	s.wantRunningAfterRecovery = true
	s.recoveryWantBridge = true
	s.winBridgeWaiting = true
	s.pendingResume = pendingResumeState{active: true, expectedGen: 1}

	before := s.stateSnapshot()
	if err := s.stopCore(); err != nil {
		t.Fatalf("stopCore: %v", err)
	}
	after := s.stateSnapshot()
	if before.Status.WinBridgeState != model.WinBridgeStateWaitingNetwork || after.Status.WinBridgeState != model.WinBridgeStateOff {
		t.Fatalf("expected WAITING_NETWORK -> OFF, got %s -> %s", before.Status.WinBridgeState, after.Status.WinBridgeState)
	}
	if after.SnapshotRevision <= before.SnapshotRevision {
		t.Fatalf("manual stop cancellation reused revision: before=%d after=%d", before.SnapshotRevision, after.SnapshotRevision)
	}
}

func TestRoutePauseDesyncRequeuePreservesPausedCheck(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var checks, calls atomic.Int32
	var paused atomic.Bool
	paused.Store(true)
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.corePauseStateFn = func() (bool, bool) {
		return paused.Load(), checks.Add(1) == 10
	}
	s.recoverCoreLockedFn = func() error {
		calls.Add(1)
		s.runtimeGen++
		return nil
	}

	start := time.Now()
	for i := 0; i < 3; i++ {
		s.tickRecoveryWatchdog(start.Add(time.Duration(i) * time.Second))
	}
	waitForCondition(t, 2*time.Second, "requeued with requireStillPaused", func() bool {
		s.opMu.Lock()
		defer s.opMu.Unlock()
		return s.pendingResume.active && s.pendingResume.requireStillPaused
	})

	// Core clears NetworkPause on its own before the next watchdog tick.
	paused.Store(false)
	s.tickRecoveryWatchdog(start.Add(10 * time.Second))
	waitForCondition(t, 2*time.Second, "pending cleared without restart", func() bool {
		s.opMu.Lock()
		defer s.opMu.Unlock()
		return !s.pendingResume.active && !s.winBridgeRecovering
	})
	if calls.Load() != 0 {
		t.Fatalf("requeued route-pause-desync restarted self-recovered core: calls=%d", calls.Load())
	}
}

func TestDoubleFailureSchedulesBoundedDelayedRetryAndClearsIntentOnExhaustion(t *testing.T) {
	t.Run("transient double failure recovers on bounded delayed retry", func(t *testing.T) {
		s := newTestPowerServer(t)
		defer close(s.stopCh)

		var calls atomic.Int32
		s.networkProbeFn = func() networkReadiness {
			return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
		}
		s.recoverCoreLockedFn = func() error {
			s.runtimeGen++
			if calls.Add(1) <= 2 {
				s.state = model.StateStopped
				return errors.New("temporarily busy")
			}
			s.state = model.StateRunning
			return nil
		}

		s.HandlePowerEvent("resume", "initial")
		waitForCondition(t, 2*time.Second, "initial 2 attempts failed", func() bool {
			return calls.Load() == 2 && !s.isPowerRecovering()
		})

		base := time.Now().Round(0)
		for i := 1; i <= 60; i++ {
			s.tickRecoveryWatchdog(base.Add(time.Duration(i) * time.Second))
			if calls.Load() >= 3 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		waitForCondition(t, 2*time.Second, "delayed retry succeeded", func() bool {
			return calls.Load() == 3
		})
		s.opMu.Lock()
		defer s.opMu.Unlock()
		if s.state != model.StateRunning || s.wantRunningAfterRecovery {
			t.Fatalf("unexpected state after delayed retry: state=%s wantRunning=%v", s.state, s.wantRunningAfterRecovery)
		}
	})

	t.Run("permanent failure exhausts bounded retry budget and clears running intent", func(t *testing.T) {
		s := newTestPowerServer(t)
		defer close(s.stopCh)
		s.powerTimings.delayedRetryBackoff = 5 * time.Second

		var calls atomic.Int32
		s.networkProbeFn = func() networkReadiness {
			return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
		}
		s.recoverCoreLockedFn = func() error {
			s.runtimeGen++
			calls.Add(1)
			s.state = model.StateStopped
			return errors.New("permanent start failure")
		}

		s.HandlePowerEvent("resume", "initial")
		waitForCondition(t, 2*time.Second, "first burst done", func() bool {
			return calls.Load() == 2 && !s.isPowerRecovering()
		})

		base := time.Now().Round(0)
		for i := 1; i <= 120; i++ {
			s.tickRecoveryWatchdog(base.Add(time.Duration(i) * time.Second))
			time.Sleep(5 * time.Millisecond)
			s.opMu.Lock()
			exhausted := !s.wantRunningAfterRecovery && !s.pendingResume.active && s.winBridgeFailed
			s.opMu.Unlock()
			if exhausted {
				break
			}
		}

		waitForCondition(t, 2*time.Second, "retry budget exhausted", func() bool {
			s.opMu.Lock()
			defer s.opMu.Unlock()
			return !s.wantRunningAfterRecovery && !s.pendingResume.active && s.winBridgeFailed
		})
		maxExpected := int32((1 + recoveryDelayedRetryMax) * 2)
		if got := calls.Load(); got != maxExpected {
			t.Fatalf("expected bounded %d total attempts across 1+%d bursts, got %d", maxExpected, recoveryDelayedRetryMax, got)
		}
	})
}

func TestRPCPartialFrameFailClosedSeversConnection(t *testing.T) {
	w, r := net.Pipe()
	defer w.Close()
	defer r.Close()

	c := &clientConn{writer: w, closer: w, authed: true}
	finished := make(chan error, 1)
	go func() {
		finished <- c.send(map[string]any{"id": 1, "result": "long snapshot"})
	}()

	prefix := make([]byte, 9)
	_ = r.SetReadDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.ReadFull(r, prefix); err != nil {
		t.Fatalf("ReadFull prefix: %v", err)
	}

	select {
	case err := <-finished:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected write deadline error, got %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for write deadline")
	}

	if err := c.send(map[string]any{"id": 2, "result": "ok"}); err == nil {
		t.Fatal("second send on broken/desynchronized connection must fail closed")
	}
}

func TestEnginePauseWakeEpochOwnership(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	s.opMu.Lock()
	s.powerEpoch = 2
	s.deviceSuspended = true
	s.opMu.Unlock()

	if s.applyEngineDeviceWake(1) {
		t.Fatal("stale epoch 1 must not be allowed to invoke DeviceWake during epoch 2 suspend")
	}
	if s.applyEngineDevicePause(1) {
		t.Fatal("stale epoch 1 must not be allowed to invoke DevicePause during epoch 2")
	}

	s.opMu.Lock()
	s.powerEpoch = 3
	s.deviceSuspended = false
	s.opMu.Unlock()

	if s.applyEngineDevicePause(2) {
		t.Fatal("stale epoch 2 suspend must not be allowed to pause epoch 3 wake")
	}
	if !s.applyEngineDeviceWake(3) {
		t.Fatal("current non-suspended epoch 3 should be allowed to invoke DeviceWake")
	}
}

func TestSysProxyDriverInjectionIsolatesUnitTests(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var disableCalls atomic.Int32
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		enable:   func(string, int, []string, string) error { return nil },
		disable:  func(string) error { disableCalls.Add(1); return nil },
	}
	s.state = model.StateStopped
	if err := s.stopCore(); err != nil {
		t.Fatalf("stopCore: %v", err)
	}
	if s.manageSysProxyInCore() && disableCalls.Load() != 1 {
		t.Fatalf("expected injected sysProxy driver to intercept Disable once, got %d", disableCalls.Load())
	}
}

func TestRetryBudgetCappedAcrossRouteFlaps(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)
	s.powerTimings.attempt2Backoff = 5 * time.Millisecond
	s.powerTimings.delayedRetryBackoff = 5 * time.Millisecond

	var ipv4Up atomic.Bool
	ipv4Up.Store(true)
	var starts atomic.Int32
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: ipv4Up.Load(), IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		s.runtimeGen++
		starts.Add(1)
		s.state = model.StateStopped
		// Drop IPv4 immediately after every attempt 1 so attempt 2 defers instead of finishing the burst.
		ipv4Up.Store(false)
		return errors.New("start failed as route flapped away")
	}

	s.HandlePowerEvent("resume", "flap-wake")
	waitForCondition(t, 2*time.Second, "first flap attempt parked", func() bool {
		return starts.Load() == 1 && !s.isPowerRecovering()
	})

	base := time.Now().Round(0)
	for i := 1; i <= 40; i++ {
		ipv4Up.Store(true)
		s.tickRecoveryWatchdog(base.Add(time.Duration(i) * time.Minute))
		waitForCondition(t, 2*time.Second, "dispatch settles", func() bool {
			s.opMu.Lock()
			defer s.opMu.Unlock()
			return !s.pendingResume.dispatching && !s.winBridgeRecovering
		})
		s.opMu.Lock()
		done := !s.pendingResume.active && !s.wantRunningAfterRecovery && s.winBridgeFailed
		src := s.pendingResume.source
		s.opMu.Unlock()
		if strings.Contains(src, "-delayed-delayed") {
			t.Fatalf("pendingResume.source grew unboundedly: %q", src)
		}
		if done {
			break
		}
	}

	if got := int(starts.Load()); got != recoveryMaxTotalAttempts {
		t.Fatalf("route flaps bypassed recovery budget: starts=%d, want %d", got, recoveryMaxTotalAttempts)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.wantRunningAfterRecovery || s.pendingResume.active || !s.winBridgeFailed {
		t.Fatalf("expected clean exhaustion after %d starts: wantRunning=%v pending=%v failed=%v",
			recoveryMaxTotalAttempts, s.wantRunningAfterRecovery, s.pendingResume.active, s.winBridgeFailed)
	}
}

func TestWakeAcceptedWhileStoppedDoesNotClaimLaterManualStart(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	s.opMu.Lock()
	s.state = model.StateStopped
	s.wantRunningAfterRecovery = false
	s.opMu.Unlock()

	var stopBridgeCalls, recoverCalls atomic.Int32
	s.stopWinBridgeFn = func() { stopBridgeCalls.Add(1) }
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		recoverCalls.Add(1)
		s.runtimeGen++
		return nil
	}

	// Hold powerEngineMu so HandlePowerEvent("resume") pauses before recoverAfterResumeTarget runs.
	s.powerEngineMu.Lock()
	s.HandlePowerEvent("resume", "wake-while-stopped")

	// Simulate user manually starting the core before the wake goroutine proceeds.
	s.opMu.Lock()
	s.state = model.StateRunning
	s.runtimeGen++
	s.activeWinBridge = true
	s.opMu.Unlock()

	s.powerEngineMu.Unlock()
	waitForCondition(t, 2*time.Second, "stale wake finishes", func() bool {
		return !s.isPowerRecovering()
	})
	time.Sleep(30 * time.Millisecond)

	if stopBridgeCalls.Load() != 0 || recoverCalls.Load() != 0 {
		t.Fatalf("wake accepted while STOPPED interfered with later manual start: stopBridge=%d recover=%d",
			stopBridgeCalls.Load(), recoverCalls.Load())
	}
}

func TestStoreSaveProfileAndRuleRollbackOnWriteFailure(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}

	var mutCount atomic.Int32
	st.SetOnMutate(func() { mutCount.Add(1) })
	origProfiles := len(st.Profiles())
	origRules := len(st.Rules())

	unblock := blockStateWrites(t, dir)

	if _, err := st.SaveProfile(model.ProxyProfile{
		Name:     "should-rollback-node",
		Protocol: model.ProtocolVLESS,
		Config:   model.DefaultProxyConfig(),
	}); err == nil {
		t.Fatal("expected SaveProfile to fail while state path is a directory")
	}
	if _, err := st.SaveRule(model.RoutingRule{
		Name:     "should-rollback-rule",
		Enabled:  true,
		Domains:  "example.invalid",
		Outbound: "direct",
	}); err == nil {
		t.Fatal("expected SaveRule to fail while state path is a directory")
	}

	if got := len(st.Profiles()); got != origProfiles {
		t.Fatalf("failed SaveProfile leaked into memory: got %d profiles, want %d", got, origProfiles)
	}
	if got := len(st.Rules()); got != origRules {
		t.Fatalf("failed SaveRule leaked into memory: got %d rules, want %d", got, origRules)
	}
	if got := mutCount.Load(); got != 0 {
		t.Fatalf("failed mutations must not invoke onMutate: got %d", got)
	}

	// Unblock disk writes and persist an unrelated setting; rejected items must NOT appear on disk.
	unblock()
	if _, err := st.UpdateSettings(func(cfg *model.AppSettings) {
		cfg.SystemProxyEnabled = !cfg.SystemProxyEnabled
	}); err != nil {
		t.Fatalf("UpdateSettings after unblocking: %v", err)
	}

	reloaded, err := store.Open(dir)
	if err != nil {
		t.Fatalf("reload store: %v", err)
	}
	if got := len(reloaded.Profiles()); got != origProfiles {
		t.Fatalf("rejected profile was persisted on later save: got %d, want %d", got, origProfiles)
	}
	if got := len(reloaded.Rules()); got != origRules {
		t.Fatalf("rejected rule was persisted on later save: got %d, want %d", got, origRules)
	}
}

func TestStoreChainRemapDoesNotMutateHeldSnapshotOrRollbackCopy(t *testing.T) {
	hop0 := func(t *testing.T, profiles []model.ProxyProfile, id int64) string {
		t.Helper()
		for _, p := range profiles {
			if p.ID == id && len(p.Config.ChainHops) > 0 {
				return p.Config.ChainHops[0]
			}
		}
		t.Fatalf("chain profile %d not found", id)
		return ""
	}

	for _, failWrite := range []bool{false, true} {
		t.Run(fmt.Sprintf("failWrite=%v", failWrite), func(t *testing.T) {
			dir := t.TempDir()
			st, err := store.Open(dir)
			if err != nil {
				t.Fatalf("store.Open: %v", err)
			}
			grp, err := st.CreateGroup(model.ProxyGroup{Name: "sub", Type: model.GroupSubscription})
			if err != nil {
				t.Fatalf("CreateGroup: %v", err)
			}
			cfgA := model.DefaultProxyConfig()
			cfgA.Protocol = model.ProtocolShadowsocks
			cfgA.Server = "a.example.invalid"
			cfgA.ServerPort = 8388
			cfgB := cfgA
			cfgB.Server = "b.example.invalid"

			pA, err := st.SaveProfile(model.ProxyProfile{GroupID: grp.ID, Name: "sub-A", Protocol: cfgA.Protocol, Config: cfgA})
			if err != nil {
				t.Fatalf("SaveProfile A: %v", err)
			}
			pB, err := st.SaveProfile(model.ProxyProfile{GroupID: 1, Name: "manual-B", Protocol: cfgB.Protocol, Config: cfgB})
			if err != nil {
				t.Fatalf("SaveProfile B: %v", err)
			}
			origHop := fmt.Sprintf("node:%d", pA.ID)
			chainCfg := model.DefaultProxyConfig()
			chainCfg.Protocol = model.ProtocolChain
			chainCfg.ChainHops = []string{origHop, fmt.Sprintf("node:%d", pB.ID)}
			chain, err := st.SaveProfile(model.ProxyProfile{GroupID: 1, Name: "chain", Protocol: model.ProtocolChain, Config: chainCfg})
			if err != nil {
				t.Fatalf("SaveProfile chain: %v", err)
			}

			heldBefore := st.Snapshot()
			var unblock func()
			if failWrite {
				unblock = blockStateWrites(t, dir)
			}

			added, err := st.ReplaceGroupProfiles(grp.ID, []model.ProxyProfile{{Name: pA.Name, Protocol: pA.Protocol, Config: cfgA}})
			if (err != nil) != failWrite {
				t.Fatalf("ReplaceGroupProfiles err=%v, wantErr=%v", err, failWrite)
			}
			if failWrite {
				unblock()
			}
			if _, err := st.UpdateSettings(func(s *model.AppSettings) { s.CloseToTray = !s.CloseToTray }); err != nil {
				t.Fatalf("unrelated UpdateSettings: %v", err)
			}
			reopened, err := store.Open(dir)
			if err != nil {
				t.Fatalf("reopen store: %v", err)
			}

			wantHop := origHop
			if !failWrite {
				wantHop = fmt.Sprintf("node:%d", added[0].ID)
			}
			if got := hop0(t, heldBefore.Profiles, chain.ID); got != origHop {
				t.Fatalf("held snapshot was mutated in-place: got %s, want %s", got, origHop)
			}
			if got := hop0(t, st.Profiles(), chain.ID); got != wantHop {
				t.Fatalf("in-memory chain hop = %s, want %s", got, wantHop)
			}
			if got := hop0(t, reopened.Profiles(), chain.ID); got != wantHop {
				t.Fatalf("persisted chain hop after unrelated save = %s, want %s", got, wantHop)
			}
		})
	}
}

func TestStoreAddProfileTrafficRollsBackOnWriteFailure(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	p, err := st.SaveProfile(model.ProxyProfile{Name: "traffic-node", Protocol: model.ProtocolVLESS, Config: model.DefaultProxyConfig()})
	if err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}
	unblock := blockStateWrites(t, dir)
	st.AddProfileTraffic(p.ID, 123, 456)
	unblock()

	got, ok := st.GetProfile(p.ID)
	if !ok {
		t.Fatal("profile missing")
	}
	if got.TxBytes != 0 || got.RxBytes != 0 {
		t.Fatalf("failed AddProfileTraffic leaked into memory: tx=%d rx=%d, want 0/0", got.TxBytes, got.RxBytes)
	}
}

func TestLateSecondaryResumeNotificationCoalescesIntoActivePendingBudget(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var attempts atomic.Int32
	var seconds atomic.Int64
	base := time.Now().Round(0)
	s.nowFn = func() time.Time { return base.Add(time.Duration(seconds.Load()) * time.Second) }
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		attempts.Add(1)
		s.state = model.StateStopped
		s.runtimeGen++
		return errors.New("temporary start failure")
	}

	s.HandlePowerEvent("suspend", "windows-service")
	s.HandlePowerEvent("resume", "windows-service")
	waitForCondition(t, 2*time.Second, "first two attempts", func() bool { return !s.isPowerRecovering() })
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 initial attempts, got %d", attempts.Load())
	}

	// Simulate Electron powerMonitor delivering a late duplicate resume 11s later with NO new suspend.
	seconds.Store(11)
	s.HandlePowerEvent("resume", "electron")
	waitForCondition(t, 2*time.Second, "late resume settled", func() bool { return !s.isPowerRecovering() })
	if attempts.Load() != 2 {
		t.Fatalf("late duplicate resume bypassed notBefore backoff: attempts=%d, want 2", attempts.Load())
	}

	for i := 0; i < 4; i++ {
		s.opMu.Lock()
		pend := s.pendingResume
		s.opMu.Unlock()
		if !pend.active {
			break
		}
		seconds.Store(int64(pend.notBefore.Sub(base)/time.Second) + 1)
		prior := attempts.Load()
		s.tickRecoveryWatchdog(s.now())
		waitForCondition(t, 2*time.Second, "delayed retry completed", func() bool {
			s.opMu.Lock()
			defer s.opMu.Unlock()
			return attempts.Load() > prior && (!s.wantRunningAfterRecovery || (s.pendingResume.active && !s.pendingResume.dispatching))
		})
	}
	if got := int(attempts.Load()); got > recoveryMaxTotalAttempts {
		t.Fatalf("late secondary resume exceeded budget: attempts=%d, want <= %d", got, recoveryMaxTotalAttempts)
	}
}

func TestPostRecoveryUserActivityWakeDoesNotRestartHealthyCore(t *testing.T) {
	for _, delaySec := range []int64{1, 28} {
		t.Run(fmt.Sprintf("delay=%ds", delaySec), func(t *testing.T) {
			s := newTestPowerServer(t)
			defer close(s.stopCh)

			var count atomic.Int32
			var sec atomic.Int64
			base := time.Now().Round(0)
			s.nowFn = func() time.Time { return base.Add(time.Duration(sec.Load()) * time.Second) }
			s.networkProbeFn = func() networkReadiness {
				return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
			}
			s.recoverCoreLockedFn = func() error {
				count.Add(1)
				s.runtimeGen++
				s.state = model.StateRunning
				return nil
			}

			s.HandlePowerEvent("suspend", "windows-powernotify")
			s.HandlePowerEvent("resume-auto", "windows-powernotify")
			waitForCondition(t, 2*time.Second, "first recovery completed", func() bool {
				return count.Load() == 1 && !s.isPowerRecovering()
			})

			sec.Store(delaySec)
			s.HandlePowerEvent("resume-user", "windows-powernotify")
			waitForCondition(t, 2*time.Second, "post-recovery wake settled", func() bool {
				return !s.isPowerRecovering()
			})
			if got := count.Load(); got != 1 {
				t.Fatalf("follow-up resume-user after %ds restarted already healthy core: count=%d, want 1", delaySec, got)
			}

			// A genuine second suspend followed by standalone resume-user MUST still recover.
			sec.Store(delaySec + 5)
			s.HandlePowerEvent("suspend", "windows-powernotify")
			sec.Store(delaySec + 6)
			s.HandlePowerEvent("resume-user", "windows-powernotify")
			waitForCondition(t, 2*time.Second, "second real sleep cycle recovered", func() bool {
				return count.Load() == 2 && !s.isPowerRecovering()
			})
		})
	}
}

func TestDuplicateWakeDuringDelayedWorkerBackoffRespectsBudget(t *testing.T) {
	for _, extraSource := range []string{"windows-powernotify", "electron"} {
		t.Run("extra="+extraSource, func(t *testing.T) {
			s := newTestPowerServer(t)
			defer close(s.stopCh)
			s.powerTimings.attempt2Backoff = 120 * time.Millisecond

			var count atomic.Int32
			var sec atomic.Int64
			base := time.Now().Round(0)
			s.nowFn = func() time.Time { return base.Add(time.Duration(sec.Load()) * time.Second) }
			s.networkProbeFn = func() networkReadiness {
				return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
			}
			s.recoverCoreLockedFn = func() error {
				count.Add(1)
				s.runtimeGen++
				s.state = model.StateStopped
				return errors.New("simulated failure")
			}

			s.HandlePowerEvent("suspend", "windows-powernotify")
			s.HandlePowerEvent("resume-auto", "windows-powernotify")
			waitForCondition(t, 2*time.Second, "initial 2 attempts done", func() bool {
				return count.Load() == 2 && !s.isPowerRecovering()
			})

			sec.Store(16)
			s.tickRecoveryWatchdog(s.now())
			waitForCondition(t, 2*time.Second, "in attempt-3 backoff", func() bool {
				s.opMu.Lock()
				defer s.opMu.Unlock()
				return count.Load() == 3 && s.winBridgeRecovering && !s.pendingResume.active
			})

			s.opMu.Lock()
			epochBefore := s.powerEpoch
			s.opMu.Unlock()

			if extraSource == "windows-powernotify" {
				s.HandlePowerEvent("resume-user", extraSource)
			} else {
				s.HandlePowerEvent("resume", extraSource)
			}

			finish := func() {
				waitForCondition(t, 2*time.Second, "delayed burst settled", func() bool {
					s.opMu.Lock()
					defer s.opMu.Unlock()
					return !s.isPowerRecovering() && (!s.wantRunningAfterRecovery || (s.pendingResume.active && !s.pendingResume.dispatching))
				})
			}
			finish()

			s.opMu.Lock()
			epochAfter := s.powerEpoch
			s.opMu.Unlock()
			if epochAfter != epochBefore {
				t.Fatalf("duplicate wake during delayed worker bumped powerEpoch %d -> %d", epochBefore, epochAfter)
			}

			for i := 0; i < 4; i++ {
				s.opMu.Lock()
				p := s.pendingResume
				s.opMu.Unlock()
				if !p.active {
					break
				}
				sec.Store(int64(p.notBefore.Sub(base)/time.Second) + 1)
				s.tickRecoveryWatchdog(s.now())
				finish()
			}
			if got := int(count.Load()); got > recoveryMaxTotalAttempts {
				t.Fatalf("attempt cap exceeded during delayed worker (%s): attempts=%d, want <= %d", extraSource, got, recoveryMaxTotalAttempts)
			}
		})
	}
}

func TestMacRustDesktopPowerRPC(t *testing.T) {
	// Exercise the actual JSON envelope used by Rust. A clock gap after VM
	// suspension may arrive before or after the NSWorkspace wake event.
	for _, first := range []string{"clock-gap-35s", "rust-desktop"} {
		t.Run(first, func(t *testing.T) {
			s := newTestPowerServer(t)
			defer close(s.stopCh)
			s.activeWinBridge = false
			var attempts atomic.Int32
			s.networkProbeFn = func() networkReadiness {
				return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "en0"}
			}
			s.recoverCoreLockedFn = func() error {
				s.runtimeGen++
				attempts.Add(1)
				return nil
			}
			notify := func(event string) {
				t.Helper()
				b, err := json.Marshal(map[string]string{"event": event, "source": "rust-desktop"})
				if err != nil {
					t.Fatal(err)
				}
				reply, err := s.dispatch("core/powerEvent", b)
				if err != nil || !reflect.DeepEqual(reply, map[string]any{"ok": true}) {
					t.Fatal("missing power acknowledgement", err)
				}
			}
			notify("suspend")
			if !s.deviceSuspended || attempts.Load() != 0 {
				t.Fatal("unexpected recovery before resume")
			}
			if first == "rust-desktop" {
				notify("resume")
				s.HandlePowerEvent("resume", "clock-gap-35s")
			} else {
				s.HandlePowerEvent("resume", "clock-gap-35s")
				notify("resume")
			}
			waitForCondition(t, 2*time.Second, "single recovery after wake", func() bool {
				return attempts.Load() == 1 && !s.isPowerRecovering()
			})
			notify("resume")
			s.opMu.Lock()
			active := !s.deviceSuspended && s.state == model.StateRunning && s.runtimeGen == 2
			s.opMu.Unlock()
			if !active || s.isPowerRecovering() || attempts.Load() != 1 {
				t.Fatal("duplicate wake caused a second restart or lost the running state")
			}
			events := strings.Join(s.diagLog.Recent(), "\n")
			for _, want := range []string{"ev=suspend, source=rust-desktop", "ev=resume, source=rust-desktop", "source=clock-gap-35s"} {
				if !strings.Contains(events, want) {
					t.Fatalf("missing notification %q", want)
				}
			}
		})
	}
}

func TestDiagnosticLogRecordsAllRawPowerNotificationSources(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var count atomic.Int32
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		count.Add(1)
		s.runtimeGen++
		s.state = model.StateRunning
		return nil
	}

	s.HandlePowerEvent("resume", "electron")
	waitForCondition(t, 2*time.Second, "initial recovery", func() bool {
		return count.Load() == 1 && !s.isPowerRecovering()
	})
	s.HandlePowerEvent("resume-auto", "windows-powernotify")
	s.HandlePowerEvent("resume-user", "windows-service")

	logs := strings.Join(s.diagLog.Recent(), "\n")
	if count.Load() != 1 {
		t.Fatalf("expected 1 recovery across 3 sources, got %d", count.Load())
	}
	for _, src := range []string{"electron", "windows-powernotify", "windows-service"} {
		if !strings.Contains(logs, src) {
			t.Fatalf("diagnostic log missing raw notification source %q:\n%s", src, logs)
		}
	}
}

func TestClockGapDuringActiveOrPendingRecoveryRespectsBudget(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)

	var attempts atomic.Int32
	var sec atomic.Int64
	base := time.Now().Round(0)
	s.nowFn = func() time.Time { return base.Add(time.Duration(sec.Load()) * time.Second) }
	s.networkProbeFn = func() networkReadiness {
		return networkReadiness{HasIPv4DefaultRoute: true, IPv4Interface: "WLAN"}
	}
	s.recoverCoreLockedFn = func() error {
		attempts.Add(1)
		s.runtimeGen++
		s.state = model.StateStopped
		return errors.New("simulated start error")
	}

	s.HandlePowerEvent("suspend", "electron")
	s.HandlePowerEvent("resume", "electron")
	waitForCondition(t, 2*time.Second, "first burst (2 attempts)", func() bool {
		return attempts.Load() == 2 && !s.isPowerRecovering()
	})

	// Advance to first delayed retry (attempts 3 & 4).
	sec.Store(16)
	s.tickRecoveryWatchdog(s.now())
	waitForCondition(t, 2*time.Second, "second burst (4 attempts)", func() bool {
		s.opMu.Lock()
		defer s.opMu.Unlock()
		return attempts.Load() == 4 && s.pendingResume.active && !s.pendingResume.dispatching
	})

	// Inject clock-gap-20s while pendingResume is waiting for retry #2 (notBefore ~46s).
	sec.Store(36)
	s.opMu.Lock()
	epochBefore := s.powerEpoch
	s.opMu.Unlock()
	s.HandlePowerEvent("resume", "clock-gap-20s")
	waitForCondition(t, 2*time.Second, "clock-gap coalesced", func() bool { return !s.isPowerRecovering() })

	s.opMu.Lock()
	epochAfter := s.powerEpoch
	s.opMu.Unlock()
	if epochAfter != epochBefore || attempts.Load() != 4 {
		t.Fatalf("clock-gap during pending recovery bypassed backoff/budget: epoch=%d->%d attempts=%d", epochBefore, epochAfter, attempts.Load())
	}

	// Finish remaining scheduled retry; total attempts must stay capped at 6.
	sec.Store(50)
	s.tickRecoveryWatchdog(s.now())
	waitForCondition(t, 2*time.Second, "budget exhausted at 6", func() bool {
		s.opMu.Lock()
		defer s.opMu.Unlock()
		return !s.wantRunningAfterRecovery && !s.pendingResume.active && s.winBridgeFailed
	})
	if got := int(attempts.Load()); got != recoveryMaxTotalAttempts {
		t.Fatalf("total attempts = %d, want %d", got, recoveryMaxTotalAttempts)
	}
}
