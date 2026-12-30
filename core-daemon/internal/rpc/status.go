package rpc

import (
	"runtime"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/elevate"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func (s *Server) commitStatusLocked() model.CoreStatus {
	if s.stateRev.Load() == 0 {
		s.stateRev.CompareAndSwap(0, 1)
	}
	s.statusRev = s.stateRev.Add(1)
	st := s.currentStatus()
	s.lastStatus.Store(&st)
	return st
}

func (s *Server) probeStatusSnapshot() map[string]any {
	if s.opMu.TryLock() {
		st := s.currentStatus()
		var sysProxyEnabled bool
		if s.store != nil {
			sysProxyEnabled = s.store.Settings().SystemProxyEnabled
		}
		sysProxyActive := s.activeSysProxy
		sysProxyTarget := s.activeSysProxyTarget
		if model.IsMacRelease() && !st.SystemProxyActive {
			sysProxyActive, sysProxyTarget = false, ""
		}
		s.opMu.Unlock()
		return map[string]any{
			"state":              string(st.State),
			"coreCleanupPending": st.CoreCleanupPending,
			"systemProxyEnabled": sysProxyEnabled,
			"systemProxyActive":  sysProxyActive,
			"systemProxyTarget":  sysProxyTarget,
			"systemProxyWaiting": st.SystemProxyWaiting,
			"opInProgress":       false,
		}
	}
	stateStr := string(model.StateStarting)
	waiting, cleaning := false, false
	if st := s.lastStatus.Load(); st != nil {
		stateStr = string(st.State)
		waiting = st.SystemProxyWaiting
		cleaning = st.CoreCleanupPending
	}
	return map[string]any{
		"state":              stateStr,
		"coreCleanupPending": cleaning,
		"systemProxyWaiting": waiting,
		"opInProgress":       true,
	}
}

type statusFlushWaiter struct {
	client  *clientConn
	flushed <-chan struct{}
}

func (s *Server) broadcastStatus(st model.CoreStatus) {
	var waiters []statusFlushWaiter

	s.statusEmitMu.Lock()
	if st.StatusRevision > 0 && st.StatusRevision <= s.lastEmittedStatusRev {
		s.statusEmitMu.Unlock()
		return
	}
	if st.StatusRevision > s.lastEmittedStatusRev {
		s.lastEmittedStatusRev = st.StatusRevision
	}
	raw, err := marshalNotificationFrame("event/coreState", st)
	if err == nil {
		s.clientsMu.RLock()
		for c := range s.clients {
			if !s.requireAuth || c.authed {
				if ch := c.enqueueNotification(raw, true, s.stopCh, true); ch != nil {
					waiters = append(waiters, statusFlushWaiter{client: c, flushed: ch})
				}
			}
		}
		s.clientsMu.RUnlock()
	}
	s.statusEmitMu.Unlock()

	if len(waiters) == 0 {
		return
	}
	timer := time.NewTimer(statusFlushGraceWindow)
	defer timer.Stop()
	for i, w := range waiters {
		select {
		case <-w.flushed:
		case <-s.stopCh:
			return
		case <-timer.C:
			w.client.stalled.Store(true)
			for _, rest := range waiters[i+1:] {
				select {
				case <-rest.flushed:
				default:
					rest.client.stalled.Store(true)
				}
			}
			return
		}
	}
}

func (s *Server) sysProxyOps() sysProxyDriver {
	if s.sysProxy != nil {
		return *s.sysProxy
	}
	return defaultSysProxyDriver
}

func (s *Server) currentStatus() model.CoreStatus {
	var settings model.AppSettings
	if s.store != nil {
		settings = s.store.Settings()
	}
	return s.currentStatusWithSettings(settings)
}

func (s *Server) currentStatusWithSettings(settings model.AppSettings) model.CoreStatus {
	return s.currentStatusWithSettingsAndRev(settings, s.stateRev.Load(), elevate.Status(s.execPath))
}

func (s *Server) currentStatusWithSettingsAndRev(settings model.AppSettings, rev uint64, priv model.PrivilegeStatus) model.CoreStatus {
	sysProxyActive := s.sysProxyOps().isActive()
	if !s.manageSysProxyInCore() {
		sysProxyActive = s.state == model.StateRunning && settings.SystemProxyEnabled
	}
	winBridgeActive := s.isWinBridgeActive()
	winBridgeStandby := s.isWinBridgeStandby()
	wantWinBridge := runtime.GOOS == "windows" && settings.WinBridgeEnabled && !settings.TunEnabled && !strings.EqualFold(settings.OutboundMode, "DIRECT")
	winBridgeState := model.WinBridgeStateOff
	winBridgeMsg := ""
	if s.state == model.StateRunning && (wantWinBridge || s.activeWinBridge) {
		switch {
		case winBridgeActive:
			winBridgeState = model.WinBridgeStateActive
		case winBridgeStandby:
			winBridgeState = model.WinBridgeStateStandby
			winBridgeMsg = "no apps selected"
		case s.winBridgeRecovering:
			winBridgeState = model.WinBridgeStateRecovering
			winBridgeMsg = s.winBridgeFailureMsg
		case s.winBridgeWaiting:
			winBridgeState = model.WinBridgeStateWaitingNetwork
			winBridgeMsg = s.winBridgeFailureMsg
		case s.winBridgeFailed:
			winBridgeState = model.WinBridgeStateFailed
			winBridgeMsg = s.winBridgeFailureMsg
		default:
			winBridgeState = model.WinBridgeStateFailed
			winBridgeMsg = s.winBridgeFailureMsg
		}
	} else if s.state == model.StateStarting && (wantWinBridge || s.recoveryWantBridge) && s.winBridgeRecovering {
		winBridgeState = model.WinBridgeStateRecovering
		winBridgeMsg = s.winBridgeFailureMsg
	} else if s.state == model.StateStopped && (wantWinBridge || s.recoveryWantBridge) {
		switch {
		case s.winBridgeRecovering:
			winBridgeState = model.WinBridgeStateRecovering
			winBridgeMsg = s.winBridgeFailureMsg
		case s.winBridgeWaiting:
			winBridgeState = model.WinBridgeStateWaitingNetwork
			winBridgeMsg = s.winBridgeFailureMsg
		case s.winBridgeFailed:
			winBridgeState = model.WinBridgeStateFailed
			winBridgeMsg = s.winBridgeFailureMsg
		}
	}
	if rev < s.statusRev {
		rev = s.statusRev
	}
	if rev == 0 {
		rev = 1
	}
	activeClashHost := ""
	activeClashPort := 0
	activeNativePort := 0
	nativeDashReady := false
	if s.state == model.StateRunning {
		if s.activeController.Enabled {
			activeClashHost = s.activeController.EffectiveHost()
			activeClashPort = s.activeController.Port
		}
		if s.activeController.Native.Enabled {
			activeNativePort = s.activeController.Native.Port
			nativeDashReady = s.activeNativeDashReady
		}
	}
	tunActive, lastError := s.tunActive, s.lastError
	proxyPending := s.proxyRecoveryPending.Load()
	change := ""
	if s.state == model.StateRunning && s.activeSysProxy && sysProxyActive && !proxyPending {
		change = s.proxyChange
	}
	if change != "" {
		sysProxyActive = false
	} else if model.IsMacRelease() && sysProxyActive && priv.Message == "mac_network_recovery_pending" {
		sysProxyActive, proxyPending = false, true
		if lastError == "" {
			lastError = priv.Message
		}
	}
	if model.IsMacRelease() && tunActive && (s.engine == nil || !s.engine.ManagedTunActive()) {
		tunActive = false
		if lastError == "" && s.state == model.StateRunning {
			lastError = "mac_network_disconnected"
		}
	}
	if model.IsMacRelease() && s.activeSysProxy && !sysProxyActive && change == "" && lastError == "" && s.state == model.StateRunning {
		lastError = "mac_network_disconnected"
	}
	return model.CoreStatus{
		MacNetwork:               model.DesktopNetwork(),
		ProxyRecoveryPending:     proxyPending,
		MacStopDeferred:          s.macStopDeferred,
		CoreCleanupPending:       s.coreCleanup != nil,
		State:                    s.state,
		StatusRevision:           rev,
		ServerInstanceId:         s.instanceID,
		SelectionRecoveryPending: s.selectionRecovery && s.state == model.StateRunning,
		ActiveProfileId:          s.activeProfileID,
		ActiveProfileName:        s.activeProfile,
		ConnectedSinceMs:         s.connectedSinceMs,
		SystemProxyActive:        sysProxyActive,
		SystemProxyChange:        change,
		SystemProxyWaiting:       runtime.GOOS == "windows" && settings.SystemProxyEnabled && (s.pendingResume.active || s.wantRunningAfterRecovery),
		TunActive:                tunActive,
		WinBridgeActive:          winBridgeActive,
		WinBridgeState:           winBridgeState,
		WinBridgeMessage:         winBridgeMsg,
		MixedPort:                settings.MixedPort,
		LastError:                lastError,
		CoreVersion:              engine.Version(),
		SingBoxVersion:           engine.SingBoxVersion(),
		RunningAsService:         elevate.IsRunningAsService(),
		PrivilegeAvailable:       priv.TunReady,
		ActiveClashHost:          activeClashHost,
		ActiveClashPort:          activeClashPort,
		ActiveNativePort:         activeNativePort,
		NativeDashboardReady:     nativeDashReady,
		ControllerEpoch:          s.controllerEpoch,
	}
}
