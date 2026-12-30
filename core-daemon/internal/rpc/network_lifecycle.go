package rpc

import (
	"errors"
	"runtime"

	"github.com/hacrubin/hacbox/core-daemon/internal/elevate"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/controller"
)

func (s *Server) manageSysProxyInCore() bool {
	// On Windows, a LocalSystem Windows Service runs in Session 0 where WinINet
	// cannot update the logged-in user's Connections\DefaultConnectionSettings blob
	// or broadcast WM_SETTINGCHANGE to desktop browsers. Use the interactive session instead.
	return !(runtime.GOOS == "windows" && elevate.IsRunningAsService())
}

func (s *Server) stopCore() error {
	if runtime.GOOS == "darwin" {
		s.beginMacStop()
		return s.finishMacStop()
	}
	return s.stopEngine()
}

func (s *Server) stopEngine() error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	hadPendingRecovery := s.wantRunningAfterRecovery ||
		s.recoveryWantBridge ||
		s.pendingResume.active ||
		s.pendingHeal.active ||
		s.winBridgeWaiting ||
		s.winBridgeRecovering ||
		s.winBridgeFailed
	s.cancelBackgroundProxy()
	s.stopGen++
	s.clearPendingAppScanCatchup()
	s.activeWinBridgeEntries = nil
	s.wantRunningAfterRecovery = false
	s.recoveryOrigSince = 0
	s.recoveryWantBridge = false
	s.pendingResume = pendingResumeState{}
	s.pendingHeal = pendingHealState{}
	s.resetRecoveryCycleLocked()
	s.winBridgeWaiting = false
	s.winBridgeRecovering = false
	s.winBridgeFailed = false
	s.winBridgeFailureMsg = ""
	s.stuckPauseStreak = 0
	s.powerMu.Lock()
	s.bridgeHealHistory = nil
	s.powerMu.Unlock()
	if s.coreCleanup != nil {
		// The proxy was already restored. Do not run its restoration twice
		// or acknowledge a stop while the detached listener is closing.
		return engine.ErrStopTimeout
	}
	// Revoke permission to reconnect even if a failed network recovery
	// requires keeping the current listener reachable for another attempt.
	if model.IsMacRelease() && s.state != model.StateStopped {
		// restoreBeforeStopLocked publishes the failure snapshot itself. Mark
		// the original intent first so every retry button sees the same action.
		s.macStopDeferred = true
		if err := s.restoreBeforeStopLocked(); err != nil {
			return err
		}
	}
	s.macStopDeferred = false
	s.runtimeGen++
	if s.winBridge != nil {
		s.winBridge.Stop()
	}
	if s.state == model.StateStopped {
		s.activeSysProxy = false
		s.activeSysProxyTarget = ""
		var err error
		if s.manageSysProxyInCore() {
			err = s.disableProxy()
		}
		if hadPendingRecovery || model.IsMacRelease() {
			s.broadcastStatus(s.commitStatusLocked())
		}
		return err
	}
	s.state = model.StateStopping
	s.broadcastStatus(s.commitStatusLocked())

	var proxyErr error
	if !model.IsMacRelease() && s.manageSysProxyInCore() {
		proxyErr = s.disableProxy()
	}
	err := errors.Join(proxyErr, s.stopMeasured())
	s.publishEngineStoppedLocked(err, s.engine.PendingCleanup())
	return err
}

// Called under opMu. Detaching the engine ends its traffic session, but
// doesn't make the daemon idle until its listener and routes finish closing.
// All start failure, reload and stop paths must publish the same transition.
func (s *Server) publishEngineStoppedLocked(err error, done <-chan struct{}) {
	s.selectionRecovery = false
	s.state = model.StateStopped
	s.coreCleanup = done
	if done != nil {
		s.state = model.StateStopping
		warning := engine.ErrStopTimeout.Error()
		if s.tunActive {
			warning += " (TUN routes/DNS may still be active)"
		}
		s.lastError = warning
		s.engine.LogHub().AppendSystem(3, warning)
		go s.awaitEngineCleanup(done, warning)
	} else if err != nil && !errors.Is(err, engine.ErrStopTimeout) {
		s.lastError = err.Error()
	}
	s.activeProfileID = -1
	s.activeProfile = ""
	s.tunActive = false
	s.activeConfigJSON = ""
	s.activeBuilt = nil
	s.activeProfiles = controller.RuntimeProfiles{}
	s.activeController = controller.Settings{}
	s.activeNativeDashReady = false
	s.dashboardHandoff.Close()
	s.dashboardHandoff = nil
	s.activeWinBridge = false
	if runtime.GOOS != "windows" || !s.wantRunningAfterRecovery {
		s.activeSysProxy = false
		s.activeSysProxyTarget = ""
	}
	s.connectedSinceMs = 0
	s.activeWinBridgeEntries = nil
	s.broadcastStatus(s.commitStatusLocked())
}

func (s *Server) awaitEngineCleanup(done <-chan struct{}, warning string) {
	select {
	case <-s.stopCh:
		return
	case <-done:
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.coreCleanup != done {
		return
	}
	s.coreCleanup = nil
	s.finishDetachedTraffic()
	s.selectionRecovery = false
	s.state = model.StateStopped
	if s.lastError == warning {
		s.lastError = ""
	}
	s.broadcastStatus(s.commitStatusLocked())
}

func (s *Server) reloadCoreIfRunning() error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.coreCleanup != nil {
		return engine.ErrStopTimeout
	}
	if s.state != model.StateRunning {
		return nil
	}
	s.resetRecoveryCycleLocked()
	return s.startCoreLocked()
}

func (s *Server) stopRunningCoreOnlyLocked() error {
	s.macStopDeferred = false
	s.runtimeGen++
	s.clearPendingAppScanCatchup()
	if s.winBridge != nil {
		s.winBridge.Stop()
	}
	stopErr := s.stopMeasured()
	if !model.IsMacRelease() && s.manageSysProxyInCore() {
		if err := s.disableProxy(); err != nil {
			s.engine.LogHub().AppendSystem(3, "system proxy disable warning: "+err.Error())
		}
	}
	s.publishEngineStoppedLocked(stopErr, s.engine.PendingCleanup())
	return stopErr
}
