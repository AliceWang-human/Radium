package rpc

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"github.com/hacrubin/hacbox/core-shared/controller"
)

func (s *Server) reloadControllers(previous, next controller.Settings) error {
	cur := s.store.Settings()
	prevAll := cur
	prevAll.ExternalController = previous
	nextAll := cur
	nextAll.ExternalController = next
	return s.reloadSettingsWithRollback(prevAll, nextAll)
}

func (s *Server) reloadSettingsWithRollback(previous, next model.AppSettings) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.coreCleanup != nil {
		_, err := s.store.UpdateSettings(func(st *model.AppSettings) {
			rollbackAppSettingsFields(st, previous, next)
		})
		return errors.Join(engine.ErrStopTimeout, err)
	}
	if s.state != model.StateRunning {
		return nil
	}
	if s.switchMacModeLocked(previous, next) {
		return nil
	}
	clashChanged := next.ExternalController.Enabled != previous.ExternalController.Enabled ||
		next.ExternalController.EffectiveHost() != previous.ExternalController.EffectiveHost() ||
		next.ExternalController.Port != previous.ExternalController.Port ||
		next.ExternalController.Secret != previous.ExternalController.Secret ||
		next.ExternalController.PanelURL != previous.ExternalController.PanelURL
	nativeChanged := next.ExternalController.Native != previous.ExternalController.Native
	// Keep any untouched controller that is already degraded in this session degraded across
	// unrelated setting reloads (e.g. Sniff, DNS, or enabling the other API), while still
	// strictly validating and rolling back any controller the user actively edited.
	keepClashDegraded := !clashChanged && previous.ExternalController.Enabled && !s.activeController.Enabled
	keepNativeDegraded := !nativeChanged && previous.ExternalController.Native.Enabled && !s.activeController.Native.Enabled
	preservedWarning := ""
	if keepClashDegraded || keepNativeDegraded {
		preservedWarning = s.lastError
	}
	// Preflight: build + validate the candidate BEFORE startCore tears
	// down the live engine. A settings switch that cannot build (e.g.
	// GLOBAL+TUN -> RULE while a default rule's rule-set was never
	// downloaded, which only RULE mode validates) must fail with the
	// previous core still running and proxied, not after TUN routes and
	// the listener are already gone with a direct-traffic window while
	// rollback restarts. Validation only: the start below rebuilds, so
	// per-app installed-app resolution stays on its existing path.
	if built, _, buildErr := s.buildCandidateRuntimeConfig(next, next.OverrideJson); buildErr != nil {
		_, restoreStoreErr := s.store.UpdateSettings(func(st *model.AppSettings) {
			rollbackAppSettingsFields(st, previous, next)
		})
		return errors.Join(buildErr, restoreStoreErr)
	} else if checkErr := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, next.ExternalController, next.TunEnabled); checkErr != nil {
		_, restoreStoreErr := s.store.UpdateSettings(func(st *model.AppSettings) {
			rollbackAppSettingsFields(st, previous, next)
		})
		return errors.Join(checkErr, restoreStoreErr)
	}
	s.resetRecoveryCycleLocked()
	startErr := s.startCoreWithOptionsLocked(nil, startCoreOptions{
		allowControllerFallback: false,
		keepClashDegraded:       keepClashDegraded,
		keepNativeDegraded:      keepNativeDegraded,
		preservedWarning:        preservedWarning,
	})
	if startErr == nil && model.IsMacRelease() && next.SystemProxyEnabled && !s.activeSysProxy && s.proxyRecoveryPending.Load() {
		// Roll back the edit, but keep serving until Stop can restore macOS.
		startErr = fmt.Errorf("%s%w", macRestoreFailed, errMacProxyPending)
	}
	if startErr == nil {
		return nil
	}
	taggedErr := tagControllerBindError(startErr, next.ExternalController)
	_, restoreStoreErr := s.store.UpdateSettings(func(st *model.AppSettings) {
		rollbackAppSettingsFields(st, previous, next)
	})
	if restoreStoreErr != nil {
		return errors.Join(taggedErr, restoreStoreErr)
	}
	if model.IsMacRelease() && s.state == model.StateRunning && s.engine.IsRunning() {
		return taggedErr
	}
	return errors.Join(taggedErr, s.startCoreLocked())
}

func (s *Server) buildCandidateRuntimeConfig(settings model.AppSettings, overrideJson string) (*config.RuntimeBuildOutput, bool, error) {
	return s.buildCandidateFromStore(s.store, settings, overrideJson)
}

func (s *Server) buildCandidateFromStore(source *store.Store, settings model.AppSettings, overrideJson string) (*config.RuntimeBuildOutput, bool, error) {
	isDirect := strings.EqualFold(settings.OutboundMode, "DIRECT")
	activeID := int64(-1)
	if !isDirect {
		if prof, ok := source.GetProfile(settings.SelectedProfileId); ok {
			activeID = prof.ID
		} else if all := source.Profiles(); len(all) > 0 {
			activeID = all[0].ID
		} else {
			return nil, false, fmt.Errorf("no proxy node selected")
		}
	}
	eff := s.resolveTunPerApp(settings)
	if runtime.GOOS == "windows" && settings.WinBridgeEnabled && !settings.TunEnabled && !isDirect {
		eff.PerAppEnabled = false
	}
	built, err := s.buildRuntimeFromStore(source, activeID, eff, overrideJson)
	return built, true, err
}

func checkRawOverrideAgainstController(overrideJson string, external controller.Settings) error {
	trimmed := strings.TrimSpace(overrideJson)
	if trimmed == "" {
		return nil
	}
	var wrapper struct {
		Enabled        bool   `json:"enabled"`
		JSONMergePatch string `json:"jsonMergePatch"`
	}
	if err := json.Unmarshal([]byte(trimmed), &wrapper); err != nil {
		return fmt.Errorf("invalid override JSON: %w", err)
	}
	if !wrapper.Enabled || strings.TrimSpace(wrapper.JSONMergePatch) == "" {
		return nil
	}
	return controller.CheckEffectiveConflicts(wrapper.JSONMergePatch, external)
}

// reloadCoreIfRunningIfChanged rebuilds the effective runtime config without stopping the live core;
// if the compiled sing-box JSON and system/bridge modes are identical, active connections remain
// completely untouched. When the effective config did change, it validates the candidate config first
// so a broken candidate never tears down a healthy running core.
func (s *Server) reloadCoreIfRunningIfChanged() (bool, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.reloadCoreIfRunningIfChangedLocked()
}

func (s *Server) reloadCoreIfRunningIfChangedLocked() (bool, error) {
	if s.coreCleanup != nil {
		return false, engine.ErrStopTimeout
	}
	if s.state != model.StateRunning {
		return false, nil
	}

	settings := s.store.Settings()
	isDirect := strings.EqualFold(settings.OutboundMode, "DIRECT")
	var prof model.ProxyProfile
	var hasProf bool
	if !isDirect {
		prof, hasProf = s.store.GetProfile(settings.SelectedProfileId)
		if !hasProf {
			all := s.store.Profiles()
			if len(all) > 0 {
				prof = all[0]
				hasProf = true
				_, _ = s.store.UpdateSettings(func(st *model.AppSettings) {
					st.SelectedProfileId = prof.ID
					st.SelectedGroupId = prof.GroupID
				})
				settings = s.store.Settings()
			}
		}
		if !hasProf {
			return false, fmt.Errorf("no proxy node selected for running core")
		}
	}

	useWinBridge := runtime.GOOS == "windows" && settings.WinBridgeEnabled && !settings.TunEnabled && !isDirect
	coreSettings := s.resolveTunPerApp(settings)
	if useWinBridge {
		coreSettings.PerAppEnabled = false
	}
	activeID := int64(-1)
	if !isDirect {
		activeID = prof.ID
	}
	built, err := s.buildActiveRuntimeWithOverrides(activeID, coreSettings, settings.OverrideJson)
	if err != nil {
		return false, err
	}

	if s.activeConfigJSON != "" &&
		built.ConfigJSON == s.activeConfigJSON &&
		reflect.DeepEqual(runtimeProfiles(s.store, built, activeID, settings.ExternalController.Enabled), s.activeProfiles) &&
		settings.ExternalController == s.activeController &&
		useWinBridge == s.activeWinBridge &&
		settings.SystemProxyEnabled == s.activeSysProxy {
		s.engine.SetPrimaryTag(built.PrimaryTag)
		if len(built.DesiredSelections) > 0 {
			s.engine.ApplySelections(built.DesiredSelections)
		}
		if isDirect {
			s.activeProfileID = -1
			s.activeProfile = "Direct"
		} else {
			s.activeProfileID = prof.ID
			s.activeProfile = prof.Name
		}
		return false, nil
	}

	if err := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, settings.ExternalController, settings.TunEnabled); err != nil {
		return false, fmt.Errorf("updated config validation failed: %w", err)
	}
	if err := s.startCoreLocked(); err != nil {
		return false, err
	}
	return true, nil
}
