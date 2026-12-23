package rpc

import (
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

const (
	sleepWallGapThreshold     = 20 * time.Second
	resumeRecoveryMinGap      = 10 * time.Second
	resumeSettleDelay         = 1500 * time.Millisecond
	resumeNetworkWaitMax      = 12 * time.Second
	resumeNetworkPollInterval = 500 * time.Millisecond
	pendingPollFastInterval   = 2 * time.Second
	pendingPollSlowInterval   = 5 * time.Second
	pendingPollFastWindow     = 60 * time.Second
	pendingLogRepeatInterval  = 60 * time.Second
	stuckPausePollInterval    = 2 * time.Second
	stuckPauseTriggerStreak   = 3 // >= 6s continuous IPv4 route with core still NetworkPaused
	stuckPauseRecoverCooldown = 30 * time.Second
	bridgeHealMinGap          = 10 * time.Second
	bridgeHealMaxRetries      = 3
	bridgeHealBudgetWindow    = 5 * time.Minute
	bridgeHealDelay             = 1200 * time.Millisecond
	recoveryAttempt2Backoff     = 3 * time.Second
	recoveryDelayedRetryMax     = 2
	recoveryMaxTotalAttempts    = 2 * (1 + recoveryDelayedRetryMax)
	recoveryDelayedRetryBackoff = 15 * time.Second
)

type powerResumeGate struct {
	recovering         bool
	activeEpoch        uint64
	recoveringGen      uint64
	suspendSeq         uint64
	consumedSuspendSeq uint64
	suspendedAt        time.Time
	lastResumeAt       time.Time
	cancelCh           chan struct{}
}

func (g *powerResumeGate) markSuspended(now time.Time) {
	g.suspendedAt = now
	g.suspendSeq++
	g.recovering = false
	g.activeEpoch = 0
	g.recoveringGen = 0
	if g.cancelCh != nil {
		close(g.cancelCh)
		g.cancelCh = nil
	}
}

func (g *powerResumeGate) tryBeginResume(now time.Time) bool {
	_, ok := g.tryBeginResumeEpoch(now, g.activeEpoch+1)
	return ok
}

func (g *powerResumeGate) hasFreshSuspend() bool {
	return g.suspendSeq > g.consumedSuspendSeq ||
		(!g.suspendedAt.IsZero() && (g.lastResumeAt.IsZero() || g.suspendedAt.After(g.lastResumeAt)))
}

func (g *powerResumeGate) tryBeginResumeEpoch(now time.Time, epoch uint64) (chan struct{}, bool) {
	if g.recovering {
		return nil, false
	}
	freshSuspend := g.hasFreshSuspend()
	if !freshSuspend && !g.lastResumeAt.IsZero() && now.Sub(g.lastResumeAt) < resumeRecoveryMinGap {
		return nil, false
	}
	if g.cancelCh != nil {
		close(g.cancelCh)
	}
	ch := make(chan struct{})
	g.consumedSuspendSeq = g.suspendSeq
	g.recovering = true
	g.activeEpoch = epoch
	g.recoveringGen = 0
	g.cancelCh = ch
	return ch, true
}

func (g *powerResumeGate) setRecoveringGen(epoch, gen uint64) {
	if g.recovering && g.activeEpoch == epoch {
		g.recoveringGen = gen
	}
}

func (g *powerResumeGate) finishResume(now time.Time) {
	g.finishResumeEpoch(now, g.activeEpoch)
}

func (g *powerResumeGate) finishResumeEpoch(now time.Time, epoch uint64) {
	// Only an active, non-cancelled resume epoch may commit lastResumeAt; a wake cancelled
	// by a newer suspend must NEVER poison debounce for the next genuine wake.
	if !g.recovering || g.activeEpoch != epoch {
		return
	}
	g.recovering = false
	g.activeEpoch = 0
	g.recoveringGen = 0
	g.lastResumeAt = now
	if g.cancelCh != nil {
		close(g.cancelCh)
		g.cancelCh = nil
	}
}

func shouldTreatAsSleepGap(gap time.Duration) bool {
	return gap >= sleepWallGapThreshold
}

type networkReadiness struct {
	HasIPv4DefaultRoute bool
	HasIPv6DefaultRoute bool
	IPv4Interface       string
	IPv6Interface       string
	IPv4ProbeErr        string
	IPv6ProbeErr        string
	CoreNetworkPaused   bool
	CoreDevicePaused    bool
	ProbeErr            string
}

func (n networkReadiness) readyForRecovery() bool {
	if n.CoreDevicePaused {
		return false
	}
	if runtime.GOOS == "windows" {
		// On Windows, sing-tun's defaultInterfaceMonitor queries AF_INET only;
		// IPv6-only readiness must not prematurely trigger full recovery on dual-stack
		// Wi-Fi while IPv4 DHCP is still negotiating or retrying.
		if n.HasIPv4DefaultRoute {
			return true
		}
		if (n.IPv4ProbeErr != "" || n.ProbeErr != "") && !n.CoreNetworkPaused {
			return true
		}
		return false
	}
	if n.HasIPv4DefaultRoute || n.HasIPv6DefaultRoute {
		return true
	}
	if n.ProbeErr != "" && !n.CoreNetworkPaused {
		return true
	}
	return false
}

func (n networkReadiness) waitReason() string {
	if n.CoreDevicePaused {
		return "device suspended; recovery paused"
	}
	if n.HasIPv6DefaultRoute && !n.HasIPv4DefaultRoute {
		if n.IPv6Interface != "" {
			return fmt.Sprintf("IPv6 route active (%s); waiting for IPv4 default route (Windows sing-box requires IPv4)", n.IPv6Interface)
		}
		return "IPv6 route active; waiting for IPv4 default route (Windows sing-box requires IPv4)"
	}
	if n.IPv4ProbeErr != "" {
		return fmt.Sprintf("IPv4 route probe error (%s); waiting for network", n.IPv4ProbeErr)
	}
	return "waiting for network default route"
}

func (n networkReadiness) summary() string {
	v4 := "none"
	if n.HasIPv4DefaultRoute {
		v4 = n.IPv4Interface
		if v4 == "" {
			v4 = "up"
		}
	}
	v6 := "none"
	if n.HasIPv6DefaultRoute {
		v6 = n.IPv6Interface
		if v6 == "" {
			v6 = "up"
		}
	}
	if n.ProbeErr != "" {
		return fmt.Sprintf("ipv4=%s ipv6=%s coreNetPaused=%v coreDevPaused=%v err=%s", v4, v6, n.CoreNetworkPaused, n.CoreDevicePaused, n.ProbeErr)
	}
	return fmt.Sprintf("ipv4=%s ipv6=%s coreNetPaused=%v coreDevPaused=%v", v4, v6, n.CoreNetworkPaused, n.CoreDevicePaused)
}

type pendingResumeState struct {
	active             bool
	dispatching        bool
	expectedGen        uint64
	powerEpoch         uint64
	origSince          int64
	source             string
	requireStillPaused bool
	delayedRetryCount  int
	attemptsUsed       int
	notBefore          time.Time
	enteredAt          time.Time
	lastProbeAt        time.Time
	lastStatusLogAt    time.Time
	lastIPv6Only       bool
}

type pendingHealState struct {
	active      bool
	expectedGen uint64
	powerEpoch  uint64
	origSince   int64
	notBefore   time.Time
	reason      string
}

type powerTimingOverrides struct {
	settleDelay        time.Duration
	networkWaitMax     time.Duration
	networkPollStep    time.Duration
	pendingFastStep    time.Duration
	pendingSlowStep    time.Duration
	pendingFastWindow  time.Duration
	stuckPauseStep     time.Duration
	stuckPauseCooldown time.Duration
	bridgeHealDelay    time.Duration
	healMinGap         time.Duration
	healBudgetWindow    time.Duration
	attempt2Backoff     time.Duration
	delayedRetryBackoff time.Duration
}

func (s *Server) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn().Round(0)
	}
	return time.Now().Round(0)
}

func (s *Server) timingSettleDelay() time.Duration {
	if s.powerTimings.settleDelay > 0 {
		return s.powerTimings.settleDelay
	}
	return resumeSettleDelay
}

func (s *Server) timingNetworkWaitMax() time.Duration {
	if s.powerTimings.networkWaitMax > 0 {
		return s.powerTimings.networkWaitMax
	}
	return resumeNetworkWaitMax
}

func (s *Server) timingNetworkPollStep() time.Duration {
	if s.powerTimings.networkPollStep > 0 {
		return s.powerTimings.networkPollStep
	}
	return resumeNetworkPollInterval
}

func (s *Server) timingPendingFastStep() time.Duration {
	if s.powerTimings.pendingFastStep > 0 {
		return s.powerTimings.pendingFastStep
	}
	return pendingPollFastInterval
}

func (s *Server) timingPendingSlowStep() time.Duration {
	if s.powerTimings.pendingSlowStep > 0 {
		return s.powerTimings.pendingSlowStep
	}
	return pendingPollSlowInterval
}

func (s *Server) timingPendingFastWindow() time.Duration {
	if s.powerTimings.pendingFastWindow > 0 {
		return s.powerTimings.pendingFastWindow
	}
	return pendingPollFastWindow
}

func (s *Server) timingStuckPauseStep() time.Duration {
	if s.powerTimings.stuckPauseStep > 0 {
		return s.powerTimings.stuckPauseStep
	}
	return stuckPausePollInterval
}

func (s *Server) timingStuckPauseCooldown() time.Duration {
	if s.powerTimings.stuckPauseCooldown > 0 {
		return s.powerTimings.stuckPauseCooldown
	}
	return stuckPauseRecoverCooldown
}

func (s *Server) timingBridgeHealDelay() time.Duration {
	if s.powerTimings.bridgeHealDelay > 0 {
		return s.powerTimings.bridgeHealDelay
	}
	return bridgeHealDelay
}

func (s *Server) timingHealMinGap() time.Duration {
	if s.powerTimings.healMinGap > 0 {
		return s.powerTimings.healMinGap
	}
	return bridgeHealMinGap
}

func (s *Server) timingHealBudgetWindow() time.Duration {
	if s.powerTimings.healBudgetWindow > 0 {
		return s.powerTimings.healBudgetWindow
	}
	return bridgeHealBudgetWindow
}

func (s *Server) timingAttempt2Backoff() time.Duration {
	if s.powerTimings.attempt2Backoff > 0 {
		return s.powerTimings.attempt2Backoff
	}
	return recoveryAttempt2Backoff
}

func (s *Server) timingDelayedRetryBackoff() time.Duration {
	if s.powerTimings.delayedRetryBackoff > 0 {
		return s.powerTimings.delayedRetryBackoff
	}
	return recoveryDelayedRetryBackoff
}

// applyEngineDevicePause / applyEngineDeviceWake serialize Pause/Wake calls against
// powerEngineMu and verify powerEpoch ownership right before touching sing-box's pause manager
// so a delayed old wake can never unpause a newer suspend (and vice versa).
func (s *Server) applyEngineDevicePause(expectedEpoch uint64) bool {
	if s.engine == nil {
		return false
	}
	s.powerEngineMu.Lock()
	defer s.powerEngineMu.Unlock()
	s.opMu.Lock()
	stillValid := s.deviceSuspended && s.powerEpoch == expectedEpoch
	s.opMu.Unlock()
	if !stillValid || !s.engine.IsRunning() {
		return false
	}
	s.engine.DevicePause()
	return true
}

func (s *Server) applyEngineDeviceWake(expectedEpoch uint64) bool {
	if s.engine == nil {
		return true
	}
	s.powerEngineMu.Lock()
	defer s.powerEngineMu.Unlock()
	s.opMu.Lock()
	stillValid := !s.deviceSuspended && s.powerEpoch == expectedEpoch
	s.opMu.Unlock()
	if !stillValid {
		return false
	}
	s.engine.DeviceWake()
	return true
}

func (s *Server) corePauseState() (networkPaused, devicePaused bool) {
	if s.corePauseStateFn != nil {
		return s.corePauseStateFn()
	}
	if s.engine == nil {
		return false, false
	}
	return s.engine.IsNetworkPaused(), s.engine.IsDevicePaused()
}

func (s *Server) probeNetwork() networkReadiness {
	var res networkReadiness
	if s.networkProbeFn != nil {
		res = s.networkProbeFn()
	} else {
		res = probePlatformNetwork()
	}
	netPaused, devPaused := s.corePauseState()
	res.CoreNetworkPaused = netPaused
	res.CoreDevicePaused = devPaused
	return res
}

func (s *Server) isWinBridgeActive() bool {
	if s.winBridgeActiveFn != nil {
		return s.winBridgeActiveFn()
	}
	return s.winBridge != nil && s.winBridge.IsActive()
}

func (s *Server) isWinBridgeStandby() bool {
	if s.winBridgeStandbyFn != nil {
		return s.winBridgeStandbyFn()
	}
	return s.winBridge != nil && s.winBridge.IsStandby()
}

func (s *Server) stopWinBridgeNow() {
	if s.stopWinBridgeFn != nil {
		s.stopWinBridgeFn()
		return
	}
	if s.winBridge != nil && (s.winBridge.IsActive() || s.winBridge.IsStandby()) {
		s.winBridge.Stop()
	}
}

func (s *Server) recoverCoreLocked() error {
	if s.recoverCoreLockedFn != nil {
		return s.recoverCoreLockedFn()
	}
	// Keep the Windows proxy in place while the mixed listener is recycled.
	// The desktop or the detached core will check ownership once recovery succeeds.
	return s.startCoreWithOptionsLocked(nil, startCoreOptions{
		allowControllerFallback: true,
		preserveSystemProxy:     runtime.GOOS == "windows",
	})
}

// Exhaustion is the only automatic failure path that releases the proxy.
// Keep it installed through both the immediate and watchdog retry windows.
func (s *Server) exhaustRecoveryLocked(attempts int, message string) {
	s.wantRunningAfterRecovery = false
	s.recoveryOrigSince = 0
	s.recoveryWantBridge = false
	s.pendingResume = pendingResumeState{}
	s.recoveryCycleEpoch = s.powerEpoch
	s.recoveryCycleActive = false
	s.recoveryCycleRecovered = false
	s.recoveryCycleExhausted = true
	s.recoveryCycleAttempts = attempts
	s.winBridgeWaiting = false
	s.winBridgeRecovering = false
	s.winBridgeFailed = true
	s.winBridgeFailureMsg = message
	if runtime.GOOS == "windows" && s.state == model.StateStopped && s.activeSysProxy && s.store != nil {
		go s.restoreBackgroundProxy(s.runtimeGen, s.powerEpoch, true)
	}
}

func (s *Server) isRecoveryTargetLocked() bool {
	return s.coreCleanup == nil && !s.macStopDeferred && s.macStops.Load() == 0 &&
		(s.state == model.StateRunning || s.wantRunningAfterRecovery)
}

func (s *Server) isRecoveryEpochStillValid(expectedGen, expectedPowerEpoch uint64) bool {
	s.opMu.Lock()
	ok := s.isRecoveryTargetLocked() &&
		s.runtimeGen == expectedGen &&
		!s.deviceSuspended &&
		s.powerEpoch == expectedPowerEpoch
	s.opMu.Unlock()
	return ok
}

func (s *Server) isPowerRecovering() bool {
	s.powerMu.Lock()
	r := s.powerGate.recovering
	s.powerMu.Unlock()
	return r
}

func (s *Server) pruneHealHistoryLocked(now time.Time) {
	window := s.timingHealBudgetWindow()
	if len(s.bridgeHealHistory) == 0 {
		return
	}
	kept := s.bridgeHealHistory[:0]
	for _, ts := range s.bridgeHealHistory {
		if now.Sub(ts) < window {
			kept = append(kept, ts)
		}
	}
	s.bridgeHealHistory = kept
}

// LogDiagnostic writes a low-volume lifecycle diagnostic entry to both LogHub and diagnostic.log.
func (s *Server) LogDiagnostic(level int, msg string) {
	s.logDiagnostic(level, msg)
}

func (s *Server) logDiagnostic(level int, msg string) {
	if s.engine != nil && s.engine.LogHub() != nil {
		s.engine.LogHub().AppendSystem(level, msg)
	}
	if s.diagLog != nil {
		s.diagLog.Append(level, msg)
	}
}

func (s *Server) resetRecoveryCycleLocked() {
	s.recoveryCycleEpoch = 0
	s.recoveryCycleActive = false
	s.recoveryCycleRecovered = false
	s.recoveryCycleExhausted = false
	s.recoveryCycleAttempts = 0
}

// HandlePowerEvent processes OS suspend/resume notifications from Windows Service SCM,
// native PowerRegisterSuspendResumeNotification, Electron powerMonitor, or wall-clock sleep-gap detection.
func (s *Server) HandlePowerEvent(event, source string) {
	ev := strings.ToLower(strings.TrimSpace(event))
	if source == "" {
		source = "unknown"
	}
	now := s.now()
	switch ev {
	case "suspend", "sleep":
		// Strict lock order: opMu -> powerMu.
		s.opMu.Lock()
		s.cancelBackgroundProxy()
		s.powerEpoch++
		epoch := s.powerEpoch
		s.deviceSuspended = true
		hadPending := s.pendingResume.active || s.pendingHeal.active
		s.pendingResume = pendingResumeState{}
		s.pendingHeal = pendingHealState{}
		s.resetRecoveryCycleLocked()
		s.winBridgeRecovering = false
		s.stuckPauseStreak = 0
		s.powerMu.Lock()
		s.powerGate.markSuspended(now)
		s.powerMu.Unlock()
		s.opMu.Unlock()

		if s.applyEngineDevicePause(epoch) {
			s.logDiagnostic(4, fmt.Sprintf("[power] system suspended (ev=%s, source=%s, powerEpoch=%d, cancelledPending=%v); paused idle pools", ev, source, epoch, hadPending))
		} else if hadPending {
			s.logDiagnostic(4, fmt.Sprintf("[power] system suspended (ev=%s, source=%s, powerEpoch=%d); cancelled prior pending recovery", ev, source, epoch))
		} else {
			s.logDiagnostic(4, fmt.Sprintf("[power] system suspended (ev=%s, source=%s, powerEpoch=%d)", ev, source, epoch))
		}
	case "resume", "wake", "resume-auto", "resume-user":
		isClockGap := strings.HasPrefix(source, "clock-gap-")
		// Strict lock order: opMu -> powerMu.
		s.opMu.Lock()
		candidateEpoch := s.powerEpoch + 1
		s.powerMu.Lock()
		freshSuspend := s.powerGate.hasFreshSuspend()
		inFlight := s.powerGate.recovering
		s.powerMu.Unlock()

		sameCycle := !s.deviceSuspended && !freshSuspend &&
			(!isClockGap || s.pendingResume.active || s.recoveryCycleActive) &&
			s.recoveryCycleEpoch != 0 && s.recoveryCycleEpoch == s.powerEpoch
		if sameCycle && (s.pendingResume.active || s.recoveryCycleActive || s.recoveryCycleExhausted) {
			activeEpoch := s.powerEpoch
			usedAttempts := s.recoveryCycleAttempts
			if s.pendingResume.active && s.pendingResume.attemptsUsed > usedAttempts {
				usedAttempts = s.pendingResume.attemptsUsed
			}
			hasPending := s.pendingResume.active
			cycleAct := s.recoveryCycleActive
			cycleExh := s.recoveryCycleExhausted
			s.opMu.Unlock()
			s.logDiagnostic(4, fmt.Sprintf("[power] coalesced duplicate wake (ev=%s, source=%s, epoch=%d, pending=%v, active=%v, exhausted=%v, attempts=%d/%d)",
				ev, source, activeEpoch, hasPending, cycleAct, cycleExh, usedAttempts, recoveryMaxTotalAttempts))
			return
		}
		if sameCycle && s.recoveryCycleRecovered {
			// Verify live core/bridge health before ignoring a follow-up wake notification
			// (e.g. PBT_APMRESUMESUSPEND arriving >10s after PBT_APMRESUMEAUTOMATIC with no new suspend).
			netPaused, devPaused := s.corePauseState()
			bridgeHealthy := !s.activeWinBridge ||
				(s.winBridge == nil && s.winBridgeActiveFn == nil && s.winBridgeStandbyFn == nil) ||
				s.isWinBridgeActive() ||
				s.isWinBridgeStandby()
			if s.state == model.StateRunning &&
				!netPaused &&
				!devPaused &&
				!s.winBridgeFailed &&
				!s.winBridgeWaiting &&
				!s.winBridgeRecovering &&
				bridgeHealthy {
				activeEpoch := s.powerEpoch
				s.opMu.Unlock()
				s.logDiagnostic(4, fmt.Sprintf("[power] ignored post-recovery wake (ev=%s, source=%s, epoch=%d): core already healthy for this sleep cycle", ev, source, activeEpoch))
				return
			}
		}

		s.powerMu.Lock()
		cancelCh, accepted := s.powerGate.tryBeginResumeEpoch(now, candidateEpoch)
		s.powerMu.Unlock()
		if !accepted {
			activeEpoch := s.powerEpoch
			s.opMu.Unlock()
			reason := "debounce-window"
			if inFlight {
				reason = "recovery-in-flight"
			}
			s.logDiagnostic(4, fmt.Sprintf("[power] debounced wake (ev=%s, source=%s, epoch=%d, reason=%s)", ev, source, activeEpoch, reason))
			return
		}
		s.cancelBackgroundProxy()
		s.deviceSuspended = false
		s.powerEpoch = candidateEpoch
		// Capture whether a recovery target actually existed at wake acceptance time along with
		// its runtimeGen so a wake accepted while STOPPED can never hijack a subsequent manual start.
		capturedTarget := s.isRecoveryTargetLocked()
		capturedGen := s.runtimeGen
		s.recoveryCycleEpoch = candidateEpoch
		s.recoveryCycleActive = capturedTarget
		s.recoveryCycleRecovered = false
		s.recoveryCycleExhausted = false
		s.recoveryCycleAttempts = 0
		s.opMu.Unlock()

		s.logDiagnostic(4, fmt.Sprintf("[power] accepted wake (ev=%s, source=%s, epoch=%d, gen=%d, target=%v)", ev, source, candidateEpoch, capturedGen, capturedTarget))
		go s.recoverAfterResumeTarget(source, candidateEpoch, cancelCh, true, capturedTarget, capturedGen)
	}
}

func (s *Server) recoverAfterResume(source string, resumeEpoch uint64, cancelCh <-chan struct{}) {
	s.recoverAfterResumeTarget(source, resumeEpoch, cancelCh, false, false, 0)
}

func (s *Server) recoverAfterResumeTarget(
	source string,
	resumeEpoch uint64,
	cancelCh <-chan struct{},
	hasCapturedTarget bool,
	capturedTarget bool,
	capturedGen uint64,
) {
	handedOff := false
	defer func() {
		if !handedOff {
			s.opMu.Lock()
			if s.recoveryCycleEpoch == resumeEpoch && !s.pendingResume.active {
				s.recoveryCycleActive = false
			}
			s.opMu.Unlock()
		}
		s.powerMu.Lock()
		s.powerGate.finishResumeEpoch(s.now(), resumeEpoch)
		s.powerMu.Unlock()
	}()

	if !s.applyEngineDeviceWake(resumeEpoch) {
		return
	}
	if hasCapturedTarget && !capturedTarget {
		return
	}

	// Atomically inspect running state, record recoveringGen, take ownership of pending recovery,
	// and release WinDivert under opMu so we never stop a concurrently reloaded bridge instance.
	var (
		wasRunning      bool
		origSince       int64
		startGen        uint64
		wantBridge      bool
		broadcastStatus bool
		statusSnap      model.CoreStatus
	)
	s.opMu.Lock()
	genMatches := !hasCapturedTarget || s.runtimeGen == capturedGen
	if genMatches && s.isRecoveryTargetLocked() && !s.deviceSuspended && s.powerEpoch == resumeEpoch {
		wasRunning = true
		origSince = s.connectedSinceMs
		if origSince == 0 {
			origSince = s.recoveryOrigSince
		}
		startGen = s.runtimeGen
		wantBridge = s.activeWinBridge || s.recoveryWantBridge
		s.wantRunningAfterRecovery = true
		s.recoveryOrigSince = origSince
		s.recoveryWantBridge = wantBridge
		s.pendingResume = pendingResumeState{}
		s.pendingHeal = pendingHealState{}
		s.recoveryCycleEpoch = resumeEpoch
		s.recoveryCycleActive = true
		s.powerMu.Lock()
		s.powerGate.setRecoveringGen(resumeEpoch, startGen)
		s.powerMu.Unlock()
		if wantBridge && (s.isWinBridgeActive() || s.isWinBridgeStandby()) {
			s.stopWinBridgeNow()
		}
		if wantBridge {
			s.winBridgeWaiting = true
			s.winBridgeRecovering = false
			s.winBridgeFailed = false
			s.winBridgeFailureMsg = "waiting for network route after wake"
		}
		if wantBridge || (runtime.GOOS == "windows" && s.activeSysProxy) {
			statusSnap = s.commitStatusLocked()
			broadcastStatus = true
		}
	}
	s.opMu.Unlock()

	if broadcastStatus {
		s.broadcastStatus(statusSnap)
	}
	if !wasRunning {
		return
	}

	s.logDiagnostic(4, fmt.Sprintf("[power] system resumed (%s, gen=%d, powerEpoch=%d); recycling network stack", source, startGen, resumeEpoch))

	if !sleepWithCancel(s.stopCh, cancelCh, s.timingSettleDelay()) {
		return
	}
	if !s.isRecoveryEpochStillValid(startGen, resumeEpoch) {
		s.logDiagnostic(4, fmt.Sprintf("[power] resume recovery (%s, gen=%d, powerEpoch=%d) superseded before network wait", source, startGen, resumeEpoch))
		return
	}

	probe, ready, cancelled := s.waitForUsableNetwork(startGen, resumeEpoch, cancelCh, s.timingNetworkWaitMax())
	if cancelled {
		return
	}
	if !s.isRecoveryEpochStillValid(startGen, resumeEpoch) {
		s.logDiagnostic(4, fmt.Sprintf("[power] resume recovery (%s, gen=%d, powerEpoch=%d) superseded while waiting for network", source, startGen, resumeEpoch))
		return
	}

	if !ready {
		now := s.now()
		s.opMu.Lock()
		if s.isRecoveryTargetLocked() && s.runtimeGen == startGen && !s.deviceSuspended && s.powerEpoch == resumeEpoch {
			s.pendingResume = pendingResumeState{
				active:          true,
				expectedGen:     startGen,
				powerEpoch:      resumeEpoch,
				origSince:       origSince,
				source:          source,
				enteredAt:       now,
				lastProbeAt:     now,
				lastStatusLogAt: now,
				lastIPv6Only:    probe.HasIPv6DefaultRoute && !probe.HasIPv4DefaultRoute,
			}
			s.recoveryCycleEpoch = resumeEpoch
			s.recoveryCycleActive = false
			handedOff = true
			if s.activeWinBridge || s.recoveryWantBridge {
				s.winBridgeWaiting = true
				s.winBridgeRecovering = false
				s.winBridgeFailed = false
				s.winBridgeFailureMsg = probe.waitReason()
			}
			st := s.commitStatusLocked()
			s.opMu.Unlock()
			s.broadcastStatus(st)
			s.logDiagnostic(3, fmt.Sprintf("[power] network not ready after %v (%s; %s); entering pending recovery (gen=%d, powerEpoch=%d)", s.timingNetworkWaitMax(), source, probe.summary(), startGen, resumeEpoch))
		} else {
			s.opMu.Unlock()
		}
		return
	}

	s.logDiagnostic(4, fmt.Sprintf("[power] usable route detected (%s; %s); restoring core (gen=%d, powerEpoch=%d)", source, probe.summary(), startGen, resumeEpoch))
	handedOff = true
	s.executeControlledRecovery(startGen, resumeEpoch, origSince, source, cancelCh, false)
}

// finalizeAbortedRecovery guarantees that no early return from a recovery worker ever
// leaves winBridgeRecovering stranded as true, while strictly guarding against clobbering
// a newer runtimeGen or powerEpoch. When requeuePending is true and the epoch is still valid,
// the task is safely parked back into pendingResume so monitorLoop will retry it.
func (s *Server) finalizeAbortedRecovery(
	activeGen uint64,
	expectedPowerEpoch uint64,
	requeuePending bool,
	origSince int64,
	source string,
	waitMsg string,
	ipv6Only bool,
	requireStillPaused bool,
	delayedRetryCount int,
	attemptsUsed int,
) {
	now := s.now()
	var (
		shouldBroadcast bool
		status          model.CoreStatus
	)
	s.opMu.Lock()
	if s.runtimeGen == activeGen && s.powerEpoch == expectedPowerEpoch {
		if requeuePending && !s.deviceSuspended && s.isRecoveryTargetLocked() {
			if attemptsUsed >= recoveryMaxTotalAttempts {
				s.exhaustRecoveryLocked(attemptsUsed, waitMsg)
				status = s.commitStatusLocked()
				shouldBroadcast = true
			} else {
				s.winBridgeRecovering = false
				if s.recoveryCycleEpoch == expectedPowerEpoch {
					s.recoveryCycleActive = false
					s.recoveryCycleAttempts = attemptsUsed
				}
				s.pendingResume = pendingResumeState{
					active:             true,
					expectedGen:        activeGen,
					powerEpoch:         expectedPowerEpoch,
					origSince:          origSince,
					source:             source,
					requireStillPaused: requireStillPaused,
					delayedRetryCount:  delayedRetryCount,
					attemptsUsed:       attemptsUsed,
					enteredAt:          now,
					lastProbeAt:        now,
					lastStatusLogAt:    now,
					lastIPv6Only:       ipv6Only,
				}
				if s.activeWinBridge || s.recoveryWantBridge {
					s.winBridgeWaiting = true
					s.winBridgeFailed = false
					s.winBridgeFailureMsg = waitMsg
				}
				status = s.commitStatusLocked()
				shouldBroadcast = true
			}
		} else {
			if s.recoveryCycleEpoch == expectedPowerEpoch && !s.pendingResume.active {
				s.recoveryCycleActive = false
			}
			if s.winBridgeRecovering || s.pendingResume.dispatching {
				s.winBridgeRecovering = false
				if s.pendingResume.dispatching {
					s.pendingResume = pendingResumeState{}
				}
				if s.winBridgeFailureMsg == "recovering transparent proxy" || strings.HasPrefix(s.winBridgeFailureMsg, "retry after error:") {
					s.winBridgeFailureMsg = ""
				}
				status = s.commitStatusLocked()
				shouldBroadcast = true
			}
		}
	} else if s.recoveryCycleEpoch == expectedPowerEpoch && !s.pendingResume.active {
		s.recoveryCycleActive = false
	}
	s.opMu.Unlock()
	if shouldBroadcast {
		s.broadcastStatus(status)
	}
}

func (s *Server) executeControlledRecovery(
	expectedGen uint64,
	expectedPowerEpoch uint64,
	origSince int64,
	source string,
	cancelCh <-chan struct{},
	requireStillPaused bool,
) {
	s.executeControlledRecoveryWithBudget(expectedGen, expectedPowerEpoch, origSince, source, cancelCh, requireStillPaused, 0, 0)
}

func (s *Server) executeControlledRecoveryWithBudget(
	expectedGen uint64,
	expectedPowerEpoch uint64,
	origSince int64,
	source string,
	cancelCh <-chan struct{},
	requireStillPaused bool,
	delayedRetryCount int,
	attemptsUsed int,
) {
	var lastErr error
	activeGen := expectedGen

	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			if !sleepWithCancel(s.stopCh, cancelCh, s.timingAttempt2Backoff()) {
				s.finalizeAbortedRecovery(activeGen, expectedPowerEpoch, false, origSince, source, "", false, false, delayedRetryCount, attemptsUsed)
				return
			}
			// Re-probe live route & device pause state before retry attempt 2 so we never
			// blindly restart the core when IPv4 disappeared during backoff.
			probe := s.probeNetwork()
			if probe.CoreDevicePaused {
				s.finalizeAbortedRecovery(activeGen, expectedPowerEpoch, true, origSince, source, "device paused; waiting to retry recovery", false, false, delayedRetryCount, attemptsUsed)
				s.logDiagnostic(4, fmt.Sprintf("[power] recovery (%s) aborted before attempt %d: device paused", source, attempt+1))
				return
			}
			if !probe.readyForRecovery() {
				nextDelayed := delayedRetryCount
				if attemptsUsed > 0 {
					nextDelayed++
				}
				s.finalizeAbortedRecovery(activeGen, expectedPowerEpoch, true, origSince, source, probe.waitReason(), probe.HasIPv6DefaultRoute && !probe.HasIPv4DefaultRoute, false, nextDelayed, attemptsUsed)
				s.logDiagnostic(3, fmt.Sprintf("[power] recovery (%s) deferred before attempt %d: route lost (%s, attemptsUsed=%d/%d)", source, attempt+1, probe.summary(), attemptsUsed, recoveryMaxTotalAttempts))
				return
			}
		} else {
			// On attempt 1 (before tearing down the running engine), re-verify live pause state
			// right before acquiring opMu to avoid restarting a core that already self-woke or paused.
			netPaused, devPaused := s.corePauseState()
			if devPaused {
				s.finalizeAbortedRecovery(activeGen, expectedPowerEpoch, true, origSince, source, "device paused; waiting to retry recovery", false, requireStillPaused, delayedRetryCount, attemptsUsed)
				s.logDiagnostic(4, fmt.Sprintf("[power] recovery (%s) aborted before attempt %d: device paused", source, attempt+1))
				return
			}
			if requireStillPaused && !netPaused {
				s.opMu.Lock()
				if s.runtimeGen == activeGen && s.powerEpoch == expectedPowerEpoch {
					s.stuckPauseStreak = 0
					if s.recoveryCycleEpoch == expectedPowerEpoch {
						s.recoveryCycleActive = false
					}
					if s.pendingResume.dispatching {
						s.pendingResume = pendingResumeState{}
					}
					if s.winBridgeRecovering {
						s.winBridgeRecovering = false
						s.winBridgeFailureMsg = ""
						st := s.commitStatusLocked()
						s.opMu.Unlock()
						s.broadcastStatus(st)
					} else {
						s.opMu.Unlock()
					}
				} else {
					s.opMu.Unlock()
				}
				s.logDiagnostic(4, fmt.Sprintf("[power] route-pause recovery (%s) cancelled: core already cleared NetworkPause", source))
				return
			}
		}

		s.opMu.Lock()
		curGen := s.runtimeGen
		curEpoch := s.powerEpoch
		suspended := s.deviceSuspended
		if curGen != activeGen || suspended || curEpoch != expectedPowerEpoch || !s.isRecoveryTargetLocked() {
			s.opMu.Unlock()
			s.finalizeAbortedRecovery(activeGen, expectedPowerEpoch, false, origSince, source, "", false, false, delayedRetryCount, attemptsUsed)
			s.logDiagnostic(4, fmt.Sprintf("[power] recovery (%s) cancelled before attempt %d: gen=%d/%d epoch=%d/%d suspended=%v", source, attempt+1, curGen, activeGen, curEpoch, expectedPowerEpoch, suspended))
			return
		}

		s.wantRunningAfterRecovery = true
		if origSince > 0 {
			s.recoveryOrigSince = origSince
		} else if s.connectedSinceMs > 0 {
			origSince = s.connectedSinceMs
			s.recoveryOrigSince = origSince
		}
		wantBridge := s.activeWinBridge || s.recoveryWantBridge
		s.recoveryWantBridge = wantBridge

		alreadyRecovering := wantBridge && s.winBridgeRecovering && !s.winBridgeWaiting && !s.winBridgeFailed
		emitPre := wantBridge && !alreadyRecovering
		if emitPre {
			// Keep pendingResume intact (with dispatching=true if dispatched from watchdog)
			// across the preStatus broadcast so no observer can see winBridgeRecovering=true
			// with pendingResume.active=false before recoverCoreLocked actually runs.
			s.pendingHeal = pendingHealState{}
			s.winBridgeWaiting = false
			s.winBridgeRecovering = true
			s.winBridgeFailed = false
			s.winBridgeFailureMsg = "recovering transparent proxy"
			preStatus := s.commitStatusLocked()
			s.opMu.Unlock()

			s.broadcastStatus(preStatus)

			s.opMu.Lock()
			if s.runtimeGen != activeGen || s.deviceSuspended || s.powerEpoch != expectedPowerEpoch || !s.isRecoveryTargetLocked() {
				s.opMu.Unlock()
				s.finalizeAbortedRecovery(activeGen, expectedPowerEpoch, false, origSince, source, "", false, false, delayedRetryCount, attemptsUsed)
				return
			}
		} else {
			s.pendingHeal = pendingHealState{}
			s.winBridgeWaiting = false
			s.winBridgeRecovering = wantBridge
			s.winBridgeFailed = false
			if !alreadyRecovering {
				s.winBridgeFailureMsg = "recovering transparent proxy"
			}
		}
		// Only check requireStillPaused before tearing down the existing running engine (attempt == 0);
		// after attempt 0 failed, engine.Stop() already cleared pauseMgr so attempt 1 must NOT treat
		// !IsNetworkPaused() as self-recovery.
		if attempt == 0 && requireStillPaused {
			np, dp := s.corePauseState()
			if dp {
				s.opMu.Unlock()
				s.finalizeAbortedRecovery(activeGen, expectedPowerEpoch, true, origSince, source, "device paused; waiting to retry recovery", false, true, delayedRetryCount, attemptsUsed)
				s.logDiagnostic(4, fmt.Sprintf("[power] recovery (%s) aborted before attempt %d: device paused", source, attempt+1))
				return
			}
			if !np {
				s.stuckPauseStreak = 0
				s.wantRunningAfterRecovery = false
				s.recoveryOrigSince = 0
				s.recoveryWantBridge = false
				s.pendingResume = pendingResumeState{}
				if s.recoveryCycleEpoch == expectedPowerEpoch {
					s.recoveryCycleActive = false
				}
				s.winBridgeRecovering = false
				s.winBridgeFailureMsg = ""
				st := s.commitStatusLocked()
				s.opMu.Unlock()
				s.broadcastStatus(st)
				return
			}
		}

		s.pendingResume = pendingResumeState{}
		attemptsUsed++
		if s.powerEpoch == expectedPowerEpoch {
			if s.recoveryCycleEpoch == 0 || s.recoveryCycleEpoch == expectedPowerEpoch {
				s.recoveryCycleEpoch = expectedPowerEpoch
			}
			s.recoveryCycleActive = true
			s.recoveryCycleAttempts = attemptsUsed
		}
		lastErr = s.recoverCoreLocked()
		activeGen = s.runtimeGen
		if lastErr == nil {
			s.wantRunningAfterRecovery = false
			s.recoveryOrigSince = 0
			s.recoveryWantBridge = false
			if s.powerEpoch == expectedPowerEpoch {
				s.recoveryCycleEpoch = expectedPowerEpoch
				s.recoveryCycleActive = false
				s.recoveryCycleRecovered = true
				s.recoveryCycleExhausted = false
				s.recoveryCycleAttempts = 0
			}
			if origSince > 0 {
				s.connectedSinceMs = origSince
			}
			// Keep winBridgeFailed if the brand-new bridge already reported failure during startup.
			if !s.winBridgeFailed {
				s.winBridgeWaiting = false
				s.winBridgeRecovering = false
				s.winBridgeFailureMsg = ""
			}
			status := s.commitStatusLocked()
			s.opMu.Unlock()

			s.logDiagnostic(4, fmt.Sprintf("[power] recovery complete (%s, newGen=%d, bridgeState=%s, bridgeActive=%v)", source, activeGen, status.WinBridgeState, status.WinBridgeActive))
			s.broadcastStatus(status)

			// Only emit event/networkResumed if this recovered generation is still alive and healthy.
			s.opMu.Lock()
			restoreProxy := runtime.GOOS == "windows" && s.activeSysProxy && s.store != nil
			stillHealthy := s.state == model.StateRunning &&
				s.runtimeGen == activeGen &&
				!s.deviceSuspended &&
				!s.winBridgeFailed &&
				!s.winBridgeWaiting &&
				!s.winBridgeRecovering &&
				(!s.activeWinBridge || s.isWinBridgeActive() || s.isWinBridgeStandby())
			s.opMu.Unlock()
			if restoreProxy {
				go s.restoreBackgroundProxy(activeGen, expectedPowerEpoch, false)
			}
			if stillHealthy {
				s.broadcast("event/networkResumed", map[string]any{
					"source":      source,
					"timestampMs": model.NowMs(),
				})
			}
			return
		}

		// Never schedule an automatic restart over a detached listener.
		// Otherwise stop retrying at the hard cap, even after a route flap.
		if s.coreCleanup != nil || attemptsUsed >= recoveryMaxTotalAttempts {
			s.exhaustRecoveryLocked(attemptsUsed, lastErr.Error())
			status := s.commitStatusLocked()
			s.opMu.Unlock()

			s.broadcastStatus(status)
			s.logDiagnostic(2, fmt.Sprintf("[power] recovery exhausted after %d attempts (%s): %v", attemptsUsed, source, lastErr))
			return
		}

		if attempt == 1 {
			// After two consecutive failures, schedule a strictly bounded delayed watchdog retry
			// with backoff. Once the delayed retry budget is exhausted, clear running intent so
			// we never leave a zombie wantRunningAfterRecovery=true with no active pending task.
			if delayedRetryCount < recoveryDelayedRetryMax && !s.deviceSuspended && s.powerEpoch == expectedPowerEpoch {
				retryNow := s.now()
				nextDelay := s.timingDelayedRetryBackoff() * time.Duration(delayedRetryCount+1)
				s.wantRunningAfterRecovery = true
				s.recoveryCycleEpoch = expectedPowerEpoch
				s.recoveryCycleActive = false
				s.recoveryCycleAttempts = attemptsUsed
				s.pendingResume = pendingResumeState{
					active:            true,
					expectedGen:       activeGen,
					powerEpoch:        expectedPowerEpoch,
					origSince:         origSince,
					source:            source,
					delayedRetryCount: delayedRetryCount + 1,
					attemptsUsed:      attemptsUsed,
					notBefore:         retryNow.Add(nextDelay),
					enteredAt:         retryNow,
					lastProbeAt:       retryNow,
					lastStatusLogAt:   retryNow,
				}
				s.winBridgeWaiting = s.activeWinBridge || s.recoveryWantBridge
				s.winBridgeRecovering = false
				s.winBridgeFailed = false
				s.winBridgeFailureMsg = fmt.Sprintf("retry scheduled in %v after error: %v", nextDelay, lastErr)
			} else {
				s.exhaustRecoveryLocked(attemptsUsed, lastErr.Error())
			}
		} else {
			// Preserve wantRunningAfterRecovery across attempt-2 backoff and any intervening suspend.
			s.wantRunningAfterRecovery = true
			s.winBridgeWaiting = false
			s.winBridgeRecovering = true
			s.winBridgeFailureMsg = fmt.Sprintf("retry after error: %v", lastErr)
		}
		status := s.commitStatusLocked()
		s.opMu.Unlock()

		s.broadcastStatus(status)
		s.logDiagnostic(3, fmt.Sprintf("[power] recovery attempt %d failed (%s, total=%d/%d): %v", attempt+1, source, attemptsUsed, recoveryMaxTotalAttempts, lastErr))
	}
}

func (s *Server) handleWinBridgeStateChange(active bool, reason string) {
	s.opMu.Lock()
	curGen := s.runtimeGen
	s.opMu.Unlock()
	s.handleWinBridgeStateChangeForGen(curGen, active, reason)
}

func (s *Server) handleWinBridgeStateChangeForGen(ownerGen uint64, active bool, reason string) {
	if active {
		return
	}
	s.opMu.Lock()
	if s.runtimeGen != ownerGen {
		s.opMu.Unlock()
		return
	}
	if s.state == model.StateRunning && s.activeWinBridge && !s.winBridgeWaiting && !s.winBridgeRecovering {
		s.winBridgeFailed = true
		s.winBridgeFailureMsg = reason
		status := s.commitStatusLocked()
		s.opMu.Unlock()
		s.broadcastStatus(status)
		return
	}
	s.opMu.Unlock()
}

func (s *Server) scheduleBridgeRecovery(reason string) {
	s.opMu.Lock()
	curGen := s.runtimeGen
	s.opMu.Unlock()
	s.scheduleBridgeRecoveryForGenAt(curGen, reason, s.now())
}

func (s *Server) scheduleBridgeRecoveryForGen(ownerGen uint64, reason string) {
	s.scheduleBridgeRecoveryForGenAt(ownerGen, reason, s.now())
}

func (s *Server) scheduleBridgeRecoveryForGenAt(ownerGen uint64, reason string, now time.Time) {
	// Strict lock order: opMu -> powerMu.
	s.opMu.Lock()
	if s.state != model.StateRunning || !s.activeWinBridge || s.runtimeGen != ownerGen {
		s.opMu.Unlock()
		return
	}
	if s.deviceSuspended {
		s.winBridgeFailed = true
		s.winBridgeFailureMsg = fmt.Sprintf("paused during suspend (%s)", reason)
		st := s.commitStatusLocked()
		s.opMu.Unlock()
		s.broadcastStatus(st)
		return
	}
	origSince := s.connectedSinceMs
	curEpoch := s.powerEpoch

	s.powerMu.Lock()
	// Suppress only if an in-flight resume recovery is already handling THIS or a newer generation.
	// If a freshly started successor generation (ownerGen > recoveringGen) fails immediately,
	// we must NOT drop its failure!
	if s.powerGate.recovering && (s.powerGate.recoveringGen == 0 || ownerGen <= s.powerGate.recoveringGen) {
		s.powerMu.Unlock()
		s.opMu.Unlock()
		return
	}

	s.pruneHealHistoryLocked(now)
	if len(s.bridgeHealHistory) >= bridgeHealMaxRetries {
		window := s.timingHealBudgetWindow()
		s.powerMu.Unlock()
		s.pendingHeal = pendingHealState{}
		s.winBridgeWaiting = false
		s.winBridgeRecovering = false
		s.winBridgeFailed = true
		s.winBridgeFailureMsg = fmt.Sprintf("auto-recovery exhausted (%d attempts in %v: %s)", bridgeHealMaxRetries, window, reason)
		st := s.commitStatusLocked()
		s.opMu.Unlock()
		s.broadcastStatus(st)
		s.logDiagnostic(2, fmt.Sprintf("[winbridge] auto-recovery paused after %d retries within %v (%s); WinDivert handle closed safely", bridgeHealMaxRetries, window, reason))
		return
	}

	minGap := s.timingHealMinGap()
	if len(s.bridgeHealHistory) > 0 {
		lastHeal := s.bridgeHealHistory[len(s.bridgeHealHistory)-1]
		if now.Sub(lastHeal) < minGap {
			notBefore := lastHeal.Add(minGap)
			s.powerMu.Unlock()
			// Deduplicate and defer retry until cooldown expires instead of silently dropping the failure.
			s.pendingHeal = pendingHealState{
				active:      true,
				expectedGen: ownerGen,
				powerEpoch:  curEpoch,
				origSince:   origSince,
				notBefore:   notBefore,
				reason:      reason,
			}
			s.winBridgeWaiting = true
			s.winBridgeRecovering = false
			s.winBridgeFailed = false
			s.winBridgeFailureMsg = fmt.Sprintf("cooldown before retry (%s)", reason)
			st := s.commitStatusLocked()
			s.opMu.Unlock()
			s.broadcastStatus(st)
			s.logDiagnostic(3, fmt.Sprintf("[winbridge] fatal error during cooldown (%s, gen=%d); deferred retry until %s", reason, ownerGen, notBefore.Format(time.RFC3339)))
			return
		}
	}

	s.bridgeHealHistory = append(s.bridgeHealHistory, now)
	attempt := len(s.bridgeHealHistory)
	s.powerMu.Unlock()

	s.pendingHeal = pendingHealState{}
	s.winBridgeWaiting = false
	s.winBridgeRecovering = true
	s.winBridgeFailed = false
	s.winBridgeFailureMsg = fmt.Sprintf("auto-healing transparent proxy (#%d/%d)", attempt, bridgeHealMaxRetries)
	st := s.commitStatusLocked()
	s.opMu.Unlock()
	s.broadcastStatus(st)

	go func() {
		source := fmt.Sprintf("winbridge-heal-%d", attempt)
		s.logDiagnostic(3, fmt.Sprintf("[winbridge] scheduling auto-recovery #%d/%d (%s, gen=%d, powerEpoch=%d)", attempt, bridgeHealMaxRetries, reason, ownerGen, curEpoch))
		if !sleepWithStop(s.stopCh, s.timingBridgeHealDelay()) {
			s.finalizeAbortedRecovery(ownerGen, curEpoch, false, origSince, source, "", false, false, 0, 0)
			return
		}
		if !s.isRecoveryEpochStillValid(ownerGen, curEpoch) {
			s.finalizeAbortedRecovery(ownerGen, curEpoch, false, origSince, source, "", false, false, 0, 0)
			return
		}
		probe := s.probeNetwork()
		if !probe.readyForRecovery() {
			deferNow := s.now()
			s.opMu.Lock()
			if s.isRecoveryTargetLocked() && s.runtimeGen == ownerGen && !s.deviceSuspended && s.powerEpoch == curEpoch {
				s.wantRunningAfterRecovery = true
				s.recoveryOrigSince = origSince
				s.recoveryWantBridge = true
				s.pendingResume = pendingResumeState{
					active:          true,
					expectedGen:     ownerGen,
					powerEpoch:      curEpoch,
					origSince:       origSince,
					source:          source,
					enteredAt:       deferNow,
					lastProbeAt:     deferNow,
					lastStatusLogAt: deferNow,
					lastIPv6Only:    probe.HasIPv6DefaultRoute && !probe.HasIPv4DefaultRoute,
				}
				s.winBridgeWaiting = true
				s.winBridgeRecovering = false
				s.winBridgeFailed = false
				s.winBridgeFailureMsg = probe.waitReason()
				deferredSt := s.commitStatusLocked()
				s.opMu.Unlock()
				s.broadcastStatus(deferredSt)
				s.logDiagnostic(3, fmt.Sprintf("[winbridge] auto-recovery #%d deferred until route ready (%s)", attempt, probe.summary()))
			} else {
				s.opMu.Unlock()
				s.finalizeAbortedRecovery(ownerGen, curEpoch, false, origSince, source, "", false, false, 0, 0)
			}
			return
		}
		s.executeControlledRecovery(ownerGen, curEpoch, origSince, source, nil, false)
	}()
}

// tickRecoveryWatchdog runs on monitorLoop's 1s heartbeat to:
//  1. Fire cooldown-deferred WinBridge self-heal retries once cooldown expires.
//  2. Complete delayed resume recovery once a usable route appears (e.g. +38s / +120s after wake).
//  3. On Windows, detect route-vs-pause desync where IPv4 default route is active yet sing-box remains NetworkPaused.
func (s *Server) tickRecoveryWatchdog(now time.Time) {
	if s.isPowerRecovering() {
		return
	}

	s.opMu.Lock()
	if !s.isRecoveryTargetLocked() || s.deviceSuspended {
		if !s.isRecoveryTargetLocked() {
			if s.pendingResume.active {
				s.pendingResume = pendingResumeState{}
				s.winBridgeWaiting = false
			}
			s.pendingHeal = pendingHealState{}
		}
		s.stuckPauseStreak = 0
		s.opMu.Unlock()
		return
	}

	// 1. Cooldown-deferred bridge heal retry
	if s.pendingHeal.active {
		ph := s.pendingHeal
		if s.state != model.StateRunning || s.runtimeGen != ph.expectedGen || s.powerEpoch != ph.powerEpoch {
			s.pendingHeal = pendingHealState{}
		} else if !now.Before(ph.notBefore) {
			s.pendingHeal = pendingHealState{}
			s.opMu.Unlock()
			s.scheduleBridgeRecoveryForGenAt(ph.expectedGen, ph.reason, now)
			return
		}
	}

	// 2. Delayed network readiness recovery
	if s.pendingResume.active {
		p := s.pendingResume
		if s.runtimeGen != p.expectedGen || s.powerEpoch != p.powerEpoch {
			s.pendingResume = pendingResumeState{}
			s.winBridgeWaiting = false
			s.opMu.Unlock()
			return
		}
		if p.dispatching {
			s.opMu.Unlock()
			return
		}
		if !p.notBefore.IsZero() && now.Before(p.notBefore) {
			s.opMu.Unlock()
			return
		}
		step := s.timingPendingFastStep()
		if !p.enteredAt.IsZero() && now.Sub(p.enteredAt) >= s.timingPendingFastWindow() {
			step = s.timingPendingSlowStep()
		}
		if !p.lastProbeAt.IsZero() && now.Sub(p.lastProbeAt) < step {
			s.opMu.Unlock()
			return
		}
		s.pendingResume.lastProbeAt = now
		s.opMu.Unlock()

		probe := s.probeNetwork()
		// If this pending task originated from route-pause-desync before teardown and the
		// running core already cleared NetworkPause on its own, cancel without restarting.
		if p.requireStillPaused && !probe.CoreDevicePaused && !probe.CoreNetworkPaused {
			s.opMu.Lock()
			if s.pendingResume.active &&
				!s.pendingResume.dispatching &&
				s.pendingResume.expectedGen == p.expectedGen &&
				s.runtimeGen == p.expectedGen &&
				s.powerEpoch == p.powerEpoch &&
				!s.deviceSuspended {
				s.pendingResume = pendingResumeState{}
				s.stuckPauseStreak = 0
				s.winBridgeWaiting = false
				s.winBridgeRecovering = false
				s.winBridgeFailureMsg = ""
				st := s.commitStatusLocked()
				s.opMu.Unlock()
				s.broadcastStatus(st)
				s.logDiagnostic(4, fmt.Sprintf("[power] pending route-pause recovery (%s) cancelled: core already cleared NetworkPause", p.source))
				return
			}
			s.opMu.Unlock()
			return
		}
		if probe.readyForRecovery() {
			s.opMu.Lock()
			if !s.pendingResume.active ||
				s.pendingResume.dispatching ||
				s.pendingResume.expectedGen != p.expectedGen ||
				s.runtimeGen != p.expectedGen ||
				s.deviceSuspended ||
				s.powerEpoch != p.powerEpoch ||
				!s.isRecoveryTargetLocked() {
				s.opMu.Unlock()
				return
			}
			// Keep pendingResume.active=true with dispatching=true until executeControlledRecovery
			// takes ownership under opMu (or re-queues on transient DevicePaused) so the task can
			// never disappear in the handoff gap.
			s.pendingResume.dispatching = true
			if p.powerEpoch == s.powerEpoch {
				s.recoveryCycleEpoch = p.powerEpoch
				s.recoveryCycleActive = true
				s.recoveryCycleAttempts = p.attemptsUsed
			}
			s.winBridgeWaiting = false
			if s.activeWinBridge || s.recoveryWantBridge {
				s.winBridgeRecovering = true
				s.winBridgeFailed = false
				s.winBridgeFailureMsg = "network restored; restarting transparent proxy"
			}
			status := s.commitStatusLocked()
			s.opMu.Unlock()

			s.broadcastStatus(status)
			s.logDiagnostic(4, fmt.Sprintf("[power] pending recovery route ready after %v (%s; %s)", now.Sub(p.enteredAt).Round(time.Second), p.source, probe.summary()))
			delayedSrc := p.source
			if !strings.HasSuffix(delayedSrc, "-delayed") {
				delayedSrc += "-delayed"
			}
			go s.executeControlledRecoveryWithBudget(p.expectedGen, p.powerEpoch, p.origSince, delayedSrc, nil, p.requireStillPaused, p.delayedRetryCount, p.attemptsUsed)
			return
		}

		ipv6Only := probe.HasIPv6DefaultRoute && !probe.HasIPv4DefaultRoute
		shouldLog := false
		shouldBroadcast := false
		var status model.CoreStatus

		s.opMu.Lock()
		if s.pendingResume.active && s.pendingResume.expectedGen == p.expectedGen && s.runtimeGen == p.expectedGen && s.powerEpoch == p.powerEpoch && !s.deviceSuspended {
			if s.pendingResume.lastIPv6Only != ipv6Only {
				s.pendingResume.lastIPv6Only = ipv6Only
				shouldLog = true
				if s.activeWinBridge || s.recoveryWantBridge {
					s.winBridgeFailureMsg = probe.waitReason()
					status = s.commitStatusLocked()
					shouldBroadcast = true
				}
			}
			if s.pendingResume.lastStatusLogAt.IsZero() || now.Sub(s.pendingResume.lastStatusLogAt) >= pendingLogRepeatInterval {
				s.pendingResume.lastStatusLogAt = now
				shouldLog = true
			}
		}
		s.opMu.Unlock()

		if shouldBroadcast {
			s.broadcastStatus(status)
		}
		if shouldLog {
			s.logDiagnostic(4, fmt.Sprintf("[power] still waiting for usable route (%s; elapsed=%v; %s)", p.source, now.Sub(p.enteredAt).Round(time.Second), probe.summary()))
		}
		return
	}

	// 3. Route-vs-NetworkPause desync watchdog (Windows only unless test probe injected;
	// zero OS route syscalls during healthy operation).
	if s.state != model.StateRunning || (runtime.GOOS != "windows" && s.networkProbeFn == nil) {
		s.stuckPauseStreak = 0
		s.opMu.Unlock()
		return
	}
	if s.winBridgeRecovering || s.pendingHeal.active {
		s.opMu.Unlock()
		return
	}
	netPaused, devPaused := s.corePauseState()
	if !netPaused || devPaused {
		s.stuckPauseStreak = 0
		s.opMu.Unlock()
		return
	}
	if !s.lastStuckProbeAt.IsZero() && now.Sub(s.lastStuckProbeAt) < s.timingStuckPauseStep() {
		s.opMu.Unlock()
		return
	}
	s.lastStuckProbeAt = now
	curGen := s.runtimeGen
	curEpoch := s.powerEpoch
	origSince := s.connectedSinceMs
	s.opMu.Unlock()

	probe := s.probeNetwork()
	// Re-check live pause state AFTER probing routes: if sing-box cleared NetworkPause
	// during the probe (or device suspended), abort without touching the healthy core.
	if !probe.HasIPv4DefaultRoute || !probe.CoreNetworkPaused || probe.CoreDevicePaused {
		s.opMu.Lock()
		s.stuckPauseStreak = 0
		s.opMu.Unlock()
		return
	}

	s.opMu.Lock()
	if s.state != model.StateRunning ||
		s.runtimeGen != curGen ||
		s.deviceSuspended ||
		s.powerEpoch != curEpoch ||
		s.pendingResume.active ||
		s.pendingHeal.active ||
		s.winBridgeRecovering {
		s.opMu.Unlock()
		return
	}
	if np, dp := s.corePauseState(); !np || dp {
		s.stuckPauseStreak = 0
		s.opMu.Unlock()
		return
	}
	s.stuckPauseStreak++
	if s.stuckPauseStreak < stuckPauseTriggerStreak {
		s.opMu.Unlock()
		return
	}
	if !s.lastStuckRecoverAt.IsZero() && now.Sub(s.lastStuckRecoverAt) < s.timingStuckPauseCooldown() {
		s.opMu.Unlock()
		return
	}
	s.stuckPauseStreak = 0
	s.lastStuckRecoverAt = now
	if s.activeWinBridge {
		s.winBridgeRecovering = true
		s.winBridgeFailed = false
		s.winBridgeFailureMsg = "core network paused while route active; recovering"
	}
	status := s.commitStatusLocked()
	s.opMu.Unlock()

	s.broadcastStatus(status)
	s.logDiagnostic(3, fmt.Sprintf("[power] route-pause desync detected (%s); triggering controlled recovery (gen=%d)", probe.summary(), curGen))
	go s.executeControlledRecovery(curGen, curEpoch, origSince, "route-pause-desync", nil, true)
}

func sleepWithStop(stopCh <-chan struct{}, d time.Duration) bool {
	return sleepWithCancel(stopCh, nil, d)
}

func sleepWithCancel(stopCh <-chan struct{}, cancelCh <-chan struct{}, d time.Duration) bool {
	if d <= 0 {
		select {
		case <-stopCh:
			return false
		case <-cancelCh:
			return false
		default:
			return true
		}
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-stopCh:
		return false
	case <-cancelCh:
		return false
	case <-timer.C:
		return true
	}
}

// waitForUsableNetwork polls network readiness up to maxWait and returns (lastProbe, ready, cancelled).
// Unlike the legacy v0.2.3 helper, timeout returns ready=false so callers enter pending recovery
// rather than blindly reopening WinDivert while the network is still down.
func (s *Server) waitForUsableNetwork(
	expectedGen uint64,
	expectedPowerEpoch uint64,
	cancelCh <-chan struct{},
	maxWait time.Duration,
) (networkReadiness, bool, bool) {
	probe := s.probeNetwork()
	if probe.readyForRecovery() {
		return probe, true, false
	}
	deadline := time.Now().Add(maxWait)
	ticker := time.NewTicker(s.timingNetworkPollStep())
	defer ticker.Stop()

	for time.Now().Before(deadline) {
		select {
		case <-s.stopCh:
			return probe, false, true
		case <-cancelCh:
			return probe, false, true
		case <-ticker.C:
			if !s.isRecoveryEpochStillValid(expectedGen, expectedPowerEpoch) {
				return probe, false, true
			}
			probe = s.probeNetwork()
			if probe.readyForRecovery() {
				return probe, true, false
			}
		}
	}
	return probe, false, false
}
