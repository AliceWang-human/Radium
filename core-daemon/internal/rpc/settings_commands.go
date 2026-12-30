package rpc

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/controller"
)

func (s *Server) updateSettingsRPC(rawParams json.RawMessage) (any, error) {
	var p settingsUpdate
	if err := json.Unmarshal(rawParams, &p); err != nil {
		return nil, err
	}
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()

	s.opMu.Lock()
	cleaning := s.coreCleanup != nil
	s.opMu.Unlock()
	if cleaning {
		return nil, engine.ErrStopTimeout
	}
	prev := s.store.Settings()
	// Older windows send a single-field proxy-off edit from the recovery
	// card or tray. Finish an outstanding full Stop before saving anything.
	// settingsMu prevents a fresh start between this check and stopCore.
	if model.IsMacRelease() && prev.SystemProxyEnabled && !p.Settings.SystemProxyEnabled &&
		len(p.Fields) == 1 && p.Fields[0] == "systemProxyEnabled" && len(p.TailscaleFields) == 0 {
		s.opMu.Lock()
		deferred := s.macStopDeferred
		s.opMu.Unlock()
		if deferred {
			if err := s.stopCore(); err != nil {
				return nil, err
			}
			return s.stateSnapshot(), nil
		}
	}

	plan, err := p.plan(prev, rawParams)
	if err != nil {
		return nil, err
	}
	if plan == nil {
		return s.stateSnapshot(), nil
	}
	if err = s.checkSettingsPlan(prev, *plan); err != nil {
		return nil, err
	}
	return s.commitSettingsPlan(prev, *plan)
}

func (s *Server) checkSettingsPlan(prev model.AppSettings, plan settingsPlan) error {
	candidate := plan.candidate
	if _, err := model.ParseIntranet(candidate.IntranetBypass); err != nil {
		return err
	}
	external := candidate.ExternalController
	if model.DesktopNetwork() != nil {
		if candidate.TunEnabled != prev.TunEnabled || candidate.SystemProxyEnabled != prev.SystemProxyEnabled {
			if err := s.authorizeMacMode(candidate); err != nil {
				return err
			}
		}
	}
	s.opMu.Lock()
	isRunning := s.engine.IsRunning()
	runningCfg := ""
	activeCtrl := controller.Settings{}
	if isRunning {
		runningCfg = s.activeConfigJSON
		activeCtrl = s.activeController
	}
	s.opMu.Unlock()

	if plan.runtimeChanged {
		built, hasNodeOrDirect, buildErr := s.buildCandidateRuntimeConfig(candidate, candidate.OverrideJson)
		if buildErr != nil {
			// Keep a healthy Direct session when no proxy profile exists.
			if hasNodeOrDirect || (model.IsMacRelease() && isRunning && prev.OutboundMode != candidate.OutboundMode) {
				return buildErr
			}
			if candidate.PolicyGroupsEnabled {
				if err := checkRawOverrideAgainstController(candidate.OverrideJson, external); err != nil {
					return err
				}
			}
		} else if err := s.validateProxyListener(built.ConfigJSON, candidate); err != nil {
			return err
		} else if err := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, external, candidate.TunEnabled); err != nil {
			return err
		}
	}

	if plan.controllerChanged || plan.overrideOrPolicyChanged || (isRunning && plan.reload && (external.Enabled || external.Native.Enabled)) {
		clashDegraded := isRunning && prev.ExternalController.Enabled && !activeCtrl.Enabled
		nativeDegraded := isRunning && prev.ExternalController.Native.Enabled && !activeCtrl.Native.Enabled
		type targetPort struct {
			kind     string
			isNative bool
			host     string
			port     int
			addr     string
			changed  bool
			degraded bool
		}
		var targets []targetPort
		if external.Enabled {
			targets = append(targets, targetPort{
				kind:     "clash",
				isNative: false,
				host:     external.EffectiveHost(),
				port:     external.Port,
				addr:     external.Address(),
				changed:  plan.clashChanged,
				degraded: clashDegraded,
			})
		}
		if external.Native.Enabled {
			targets = append(targets, targetPort{
				kind:     "native",
				isNative: true,
				host:     controller.DefaultHost,
				port:     external.Native.Port,
				addr:     external.Native.Address(),
				changed:  plan.nativeChanged,
				degraded: nativeDegraded,
			})
		}
		for _, t := range targets {
			if isRunning {
				if !t.changed && t.degraded {
					continue
				}
				if controller.IsTCPPortHeldByRunningCore(runningCfg, activeCtrl, t.host, t.port) {
					continue
				}
				if !t.changed && !plan.reload {
					continue
				}
			} else {
				// A stopped core owns zero sockets; never claim a saved port as held.
				if !t.changed && !plan.overrideOrPolicyChanged {
					continue
				}
			}
			listener, err := net.Listen(controller.ProbeNetwork(t.host), t.addr)
			if err != nil {
				if isAddrNotAvailableError(err) {
					return portProblem("controller_host_unavailable", t.kind, 0, err)
				}
				return portProblem("controller_port_busy", t.kind, t.port, err)
			}
			_ = listener.Close()
		}
	}

	if err := s.preflightLocalPort(prev, candidate); err != nil {
		return err
	}
	return nil
}

func (s *Server) commitSettingsPlan(prev model.AppSettings, plan settingsPlan) (any, error) {
	candidate := plan.candidate
	updated, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		applyAppSettingsDiff(st, prev, candidate)
	})
	if err != nil {
		return nil, err
	}
	// Serialize the running check and live switch with core shutdown.
	if !plan.reload && prev.SystemProxyEnabled != updated.SystemProxyEnabled {
		s.opMu.Lock()
		running := s.engine.IsRunning()
		if s.coreCleanup != nil {
			err = engine.ErrStopTimeout
		} else if s.macStopDeferred {
			// A full Stop failed while this edit was being prepared. Roll
			// back the preference and leave recovery to the Stop path.
			err = errMacProxyPending
		} else if running && s.manageSysProxyInCore() {
			if updated.SystemProxyEnabled {
				err = s.enableProxy(s.store, updated, s.activeConfigJSON)
			} else {
				err = s.disableProxy()
			}
		}
		if err != nil {
			if s.coreCleanup == nil {
				if model.IsMacRelease() && !updated.SystemProxyEnabled {
					err = fmt.Errorf("%s%w", macRestoreFailed, err)
				}
				s.lastError = err.Error()
			}
			_, rollbackErr := s.store.UpdateSettings(func(st *model.AppSettings) {
				st.SystemProxyEnabled = prev.SystemProxyEnabled
			})
			err = errors.Join(err, rollbackErr)
		} else if running {
			s.activeSysProxy = updated.SystemProxyEnabled
			if updated.SystemProxyEnabled && updated.MixedPort > 0 {
				s.activeSysProxyTarget = fmt.Sprintf("127.0.0.1:%d", updated.MixedPort)
			} else {
				s.activeSysProxyTarget = ""
			}
		}
		st := s.commitStatusLocked()
		s.opMu.Unlock()
		s.broadcastStatus(st)
		if err != nil {
			return s.stateSnapshot(), err
		}
	}
	if plan.reload && s.engine.IsRunning() {
		if err := s.reloadSettingsWithRollback(prev, candidate); err != nil {
			return s.stateSnapshot(), err
		}
	}
	if prev.MixedPort != updated.MixedPort {
		if runtime.GOOS == "darwin" {
			// settingsMu also serializes explicit tool binding. Never race a newer port.
			s.opMu.Lock()
			syncErr := s.resyncLocalToolsLocked(updated.MixedPort)
			s.opMu.Unlock()
			if syncErr != nil {
				s.logDiagnostic(3, "local tool sync skipped after port change")
				snap := s.stateSnapshot()
				snap.ToolSyncWarning = true
				return snap, nil
			}
		} else {
			go s.resyncLocalToolsLocked(updated.MixedPort)
		}
	}
	return s.stateSnapshot(), nil

}
