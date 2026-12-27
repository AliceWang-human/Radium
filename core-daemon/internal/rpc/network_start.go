package rpc

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/elevate"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/operation"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"github.com/hacrubin/hacbox/core-daemon/internal/winbridge"
	"github.com/hacrubin/hacbox/core-shared/controller"
)

func (s *Server) startCore() error {
	return s.startCoreAt(s.macStopEpoch.Load(), nil)
}

func (s *Server) startCoreAt(epoch uint64, params json.RawMessage) error {
	mode, err := macStartMode(params)
	if err != nil {
		return err
	}
	if runtime.GOOS == "darwin" {
		s.settingsMu.Lock()
		defer s.settingsMu.Unlock()
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if runtime.GOOS == "darwin" {
		if epoch != s.macStopEpoch.Load() || s.macStops.Load() != 0 {
			return errMacStartCancelled
		}
		if s.macStopDeferred {
			return errMacProxyPending
		}
	}
	if s.coreCleanup != nil {
		return engine.ErrStopTimeout
	}
	if runtime.GOOS == "darwin" && s.state == model.StateRunning && s.engine.IsRunning() {
		return nil
	}
	var rollback func() error
	if mode != "" {
		if s.state != model.StateStopped || s.engine.IsRunning() {
			return errMacServiceBusy
		}
		rollback, err = s.prepareMacStartLocked(mode)
		if err != nil {
			return err
		}
	}
	opts := startCoreOptions{allowControllerFallback: true}
	if runtime.GOOS == "darwin" && s.state == model.StateStopped && !s.engine.IsRunning() {
		opts.initialMacEpoch = &epoch
	}
	s.wantRunningAfterRecovery = false
	s.recoveryOrigSince = 0
	s.recoveryWantBridge = false
	s.resetRecoveryCycleLocked()
	s.powerMu.Lock()
	s.bridgeHealHistory = nil
	s.powerMu.Unlock()
	err = s.startCoreWithOptionsLocked(nil, opts)
	if err == nil && mode != "" && !s.activeSysProxy && s.proxyRecoveryPending.Load() {
		// Do not close a listener that macOS could still be using.
		err = fmt.Errorf("%s%w", macRestoreFailed, errMacProxyPending)
	}
	if err != nil {
		if rollback != nil {
			return errors.Join(err, rollback())
		}
		return err
	}
	if runtime.GOOS == "darwin" {
		if err := s.resyncLocalToolsLocked(s.store.Settings().MixedPort); err != nil {
			s.logDiagnostic(3, "local tool sync skipped after start")
		}
	}
	return nil
}

type startCoreOptions struct {
	initialMacEpoch          *uint64 // fresh explicit start only
	allowControllerFallback  bool
	preserveSystemProxy      bool
	keepClashDegraded        bool
	keepNativeDegraded       bool
	preservedWarning         string
	sourceStore              *store.Store
	fixedWinBridgeEntries    []model.PerAppEntry
	useFixedWinBridgeEntries bool
	skipLateAppScanCatchup   bool
	builtPathsSeq            uint64
	hasBuiltPathsSeq         bool
	builtAppsDegraded        bool
}

func (s *Server) startCoreLocked() error {
	return s.startCoreWithOptionsLocked(nil, startCoreOptions{allowControllerFallback: true})
}

func runtimeProfiles(source *store.Store, built *config.RuntimeBuildOutput, activeID int64, clashEnabled bool) controller.RuntimeProfiles {
	var result controller.RuntimeProfiles
	if !built.MultiGroupMode {
		result.ActiveID = activeID
	}
	if !clashEnabled {
		return result
	}
	// Build the lookup once. GetProfile scans the whole subscription per call.
	names := make(map[int64]string)
	for _, profile := range source.Profiles() {
		names[profile.ID] = profile.Name
	}
	result.Names = make(map[string]string, len(built.TagToProfileID))
	for tag, id := range built.TagToProfileID {
		result.Names[tag] = names[id]
	}
	if result.ActiveID > 0 {
		result.Names["proxy"] = names[result.ActiveID]
	}
	return result
}

func (s *Server) startCoreWithOptionsLocked(built *config.RuntimeBuildOutput, opts startCoreOptions) error {
	select {
	case <-s.stopCh:
		return operation.ErrCancelled
	default:
	}

	if s.cancelIdleEgress != nil {
		s.cancelIdleEgress()
	}
	if s.coreCleanup != nil {
		return engine.ErrStopTimeout
	}
	if s.macStopDeferred {
		return errMacProxyPending
	}
	if s.macStops.Load() != 0 {
		return errMacStartCancelled
	}
	srcStore := opts.sourceStore
	if srcStore == nil {
		srcStore = s.store
	}
	settings := srcStore.Settings()
	if model.IsMacRelease() {
		if err := s.authorizeMacMode(settings); err != nil {
			return err
		}
		// Restore the previous target before dropping a healthy listener.
		// Even a late reload may have changed bypass rules or the mixed port.
		opts.preserveSystemProxy = false
		if err := s.restoreBeforeStopLocked(); err != nil {
			return err
		}
		s.activeSysProxy, s.activeSysProxyTarget = false, ""
	}
	s.cancelBackgroundProxy()
	s.runtimeGen++
	ownerGen := s.runtimeGen
	s.deviceSuspended = false
	s.pendingResume = pendingResumeState{}
	s.pendingHeal = pendingHealState{}
	s.winBridgeWaiting = false
	s.winBridgeRecovering = false
	s.winBridgeFailed = false
	s.winBridgeFailureMsg = ""
	s.stuckPauseStreak = 0
	s.state = model.StateStarting
	s.lastError = ""
	s.broadcastStatus(s.commitStatusLocked())

	if s.winBridge != nil {
		s.winBridge.Stop()
	}
	stopErr := s.stopMeasured()
	if !model.IsMacRelease() && !opts.preserveSystemProxy && s.manageSysProxyInCore() {
		if err := s.disableProxy(); err != nil {
			s.engine.LogHub().AppendSystem(3, "system proxy disable warning: "+err.Error())
		}
	}
	if stopErr != nil {
		s.publishEngineStoppedLocked(stopErr, s.engine.PendingCleanup())
		return stopErr
	}
	s.tunActive = false

	isDirect := strings.EqualFold(settings.OutboundMode, "DIRECT")

	var prof model.ProxyProfile
	var hasProf bool
	if !isDirect {
		prof, hasProf = srcStore.GetProfile(settings.SelectedProfileId)
		if !hasProf {
			all := srcStore.Profiles()
			if len(all) > 0 {
				prof = all[0]
				hasProf = true
				_, _ = srcStore.UpdateSettings(func(st *model.AppSettings) {
					st.SelectedProfileId = prof.ID
					st.SelectedGroupId = prof.GroupID
				})
				settings = srcStore.Settings()
			}
		}
		if !hasProf {
			s.state = model.StateStopped
			s.lastError = "No proxy node selected. Please import a subscription or add a node first."
			s.broadcastStatus(s.commitStatusLocked())
			return fmt.Errorf("%s", s.lastError)
		}
	}

	useWinBridge := runtime.GOOS == "windows" && settings.WinBridgeEnabled && !settings.TunEnabled && !isDirect

	// The macOS release already verified the helper before touching a live
	// session. Its user core must never be elevated. The engine verifies the
	// helper once more at device creation.
	if (settings.TunEnabled || useWinBridge) && !model.IsMacRelease() && !elevate.IsElevated() {
		s.state = model.StateStopped
		if runtime.GOOS == "windows" {
			s.lastError = "Requires HacBoxCoreService (Administrator). Click 'Enable Service Mode' first."
		} else {
			s.lastError = errMacTunPermission.Error()
		}
		s.broadcastStatus(s.commitStatusLocked())
		return fmt.Errorf("%s", s.lastError)
	}

	// Wait until permissions, node selection and the previous teardown
	// are settled. Reloads, previews and recovery have no initialMacEpoch.
	if epoch := opts.initialMacEpoch; epoch != nil && !isDirect && settings.CampusBootstrapEnabled &&
		strings.EqualFold(strings.TrimSpace(settings.Ipv6Mode), "ENABLE") {
		ctx := s.macProbeContext()
		if *epoch == s.macStopEpoch.Load() && ctx.Err() == nil {
			config.ProbeHostIPv6Reachability(ctx, settings)
		}
		if *epoch != s.macStopEpoch.Load() || ctx.Err() != nil {
			s.publishEngineStoppedLocked(nil, nil)
			return errMacStartCancelled
		}
	}

	s.clearPendingAppScanCatchup()
	needTunBundles := settings.TunEnabled && settings.PerAppEnabled && !useWinBridge && len(settings.TunAppBundles) > 0
	needBridgeBundles := useWinBridge && !opts.useFixedWinBridgeEntries && len(settings.WinBridgeBundles) > 0
	var (
		coreInstalled    []model.InstalledAppInfo
		coreAppliedSeq   uint64
		coreAppsDegraded bool
	)
	if !opts.skipLateAppScanCatchup {
		if built != nil && opts.hasBuiltPathsSeq && needTunBundles {
			// Candidate TUN config was pre-compiled against opts.builtPathsSeq; post-start
			// reconciliation below compares this exact seq against the live cache after startup.
			coreAppliedSeq = opts.builtPathsSeq
			coreAppsDegraded = opts.builtAppsDegraded
		} else if needTunBundles || needBridgeBundles {
			coreInstalled, coreAppliedSeq, coreAppsDegraded = s.getInstalledAppsForCoreWithMeta()
		}
	}

	coreSettings := s.resolveTunPerAppWithInstalled(settings, coreInstalled)
	if useWinBridge {
		// WinDivert bridge handles per-app filtering in strict allowlist mode before forwarding to mixed-in;
		// keep sing-box per-app rules off so loopback connections from hacbox-core.exe aren't double-filtered.
		coreSettings.PerAppEnabled = false
	}

	activeID := int64(-1)
	if !isDirect {
		activeID = prof.ID
	}
	if !isDirect && built == nil && settings.PolicyGroupsEnabled && len(srcStore.Profiles()) > 0 {
		if err := s.repairDanglingSelectorsForGroup(srcStore, s.activeRoutingGroupIDFromStore(srcStore, settings), nil, true); err != nil {
			s.state = model.StateStopped
			s.lastError = err.Error()
			s.broadcastStatus(s.commitStatusLocked())
			return err
		}
		settings = srcStore.Settings()
		if updatedProf, ok := srcStore.GetProfile(settings.SelectedProfileId); ok {
			prof = updatedProf
			activeID = prof.ID
		}
		coreSettings = s.resolveTunPerAppWithInstalled(settings, coreInstalled)
		if useWinBridge {
			coreSettings.PerAppEnabled = false
		}
	}
	if built == nil {
		var err error
		built, err = s.buildRuntimeFromStore(srcStore, activeID, coreSettings, settings.OverrideJson)
		if err != nil {
			s.state = model.StateStopped
			s.lastError = err.Error()
			s.broadcastStatus(s.commitStatusLocked())
			return err
		}
	}

	effectiveController := settings.ExternalController
	if opts.keepClashDegraded && effectiveController.Enabled {
		effectiveController.Enabled = false
		effectiveController.SuppressCustom = true
	}
	if opts.keepNativeDegraded && effectiveController.Native.Enabled {
		effectiveController.Native.Enabled = false
		effectiveController.Native.SuppressCustom = true
	}
	nativeDashReady := false
	if effectiveController.Native.Enabled && effectiveController.Native.Dashboard {
		workDir := filepath.Join(s.dataDir, "runtime")
		if dashSrc := engine.ResolveBundledDashboardDir(s.rulesetDir, s.execPath); dashSrc != "" {
			nativeDashReady = engine.EnsureBundledDashboard(workDir, dashSrc)
		} else {
			nativeDashReady = engine.VerifyInstalledDashboardDir(workDir)
		}
		if !nativeDashReady {
			// Keep native gRPC API running without enabling an incomplete/missing offline dashboard.
			effectiveController.Native.Dashboard = false
			s.engine.LogHub().AppendSystem(3, "sing-box dashboard assets missing or incomplete; disabling built-in dashboard for this session")
		}
	}
	controllerWarning := ""
	switch {
	case opts.keepClashDegraded || opts.keepNativeDegraded:
		controllerWarning = opts.preservedWarning
	case effectiveController.SuppressCustom && effectiveController.Native.SuppressCustom:
		controllerWarning = "Both APIs disabled. Review the saved controller settings."
	case effectiveController.SuppressCustom:
		controllerWarning = "Clash API disabled. Review the saved controller settings."
	case effectiveController.Native.SuppressCustom:
		controllerWarning = "sing-box API disabled. Review the saved controller settings."
	}
	profiles := runtimeProfiles(srcStore, built, activeID, effectiveController.Enabled)
	modes := s.macModesForStart(srcStore, coreSettings, activeID, built)
	var startErr error
	if s.macStops.Load() != 0 {
		startErr = errMacStartCancelled
	} else if modes != nil {
		startErr = s.engine.StartMacModes(modes, settings.OutboundMode, effectiveController, profiles)
		if errors.Is(startErr, engine.ErrMacModesUnsupported) && s.macStops.Load() == 0 {
			// Fall back only when the configs cannot be combined. Retrying
			// after a bind failure could silently replace the next live session.
			startErr = s.engine.StartWithNetworkMode(built.ConfigJSON, effectiveController, profiles, settings.TunEnabled)
		}
	} else {
		startErr = s.engine.StartWithNetworkMode(built.ConfigJSON, effectiveController, profiles, settings.TunEnabled)
	}
	if startErr != nil && opts.allowControllerFallback && s.engine.PendingCleanup() == nil &&
		(effectiveController.Enabled || effectiveController.Native.Enabled) {
		firstMsg := startErr.Error()
		hadClash := effectiveController.Enabled
		hadNative := effectiveController.Native.Enabled
		for _, candidate := range controller.BuildFallbackPlan(effectiveController, firstMsg) {
			if s.macStops.Load() != 0 {
				break
			}
			s.engine.LogHub().AppendSystem(3, fmt.Sprintf(
				"external controller start failed (%s); retrying with clash=%t, native=%t",
				firstMsg, candidate.Enabled, candidate.Native.Enabled,
			))
			if retryErr := s.engine.StartWithNetworkMode(built.ConfigJSON, candidate, profiles, settings.TunEnabled); retryErr == nil {
				effectiveController = candidate
				if !candidate.Native.Enabled || !candidate.Native.Dashboard {
					nativeDashReady = false
				}
				clashDropped := hadClash && !candidate.Enabled
				nativeDropped := hadNative && !candidate.Native.Enabled
				switch {
				case clashDropped && !nativeDropped:
					controllerWarning = "Clash API disabled for this session: " + firstMsg
				case nativeDropped && !clashDropped:
					controllerWarning = "sing-box API disabled for this session: " + firstMsg
				default:
					controllerWarning = "External API disabled for this session: " + firstMsg
				}
				s.engine.LogHub().AppendSystem(3, controllerWarning)
				startErr = nil
				break
			} else if s.engine.PendingCleanup() != nil {
				startErr = retryErr
				break
			}
		}
	}
	// A stop arriving during engine startup wins before any proxy write.
	if s.macStops.Load() != 0 {
		if s.engine.PendingCleanup() == nil {
			startErr = errors.Join(errMacStartCancelled, s.stopMeasured())
		} else {
			startErr = errors.Join(errMacStartCancelled, startErr, engine.ErrStopTimeout)
		}
	}
	if startErr != nil {
		err := tagControllerBindError(startErr, effectiveController)
		s.publishEngineStoppedLocked(err, s.engine.PendingCleanup())
		return err
	}
	s.engine.SetPrimaryTag(built.PrimaryTag)
	if len(built.DesiredSelections) > 0 {
		s.engine.ApplySelections(built.DesiredSelections)
	}
	for _, w := range built.Warnings {
		s.engine.LogHub().AppendSystem(3, "topology warning: "+w)
	}

	var activeBridgeEntries []model.PerAppEntry
	if useWinBridge && s.winBridge != nil {
		if opts.useFixedWinBridgeEntries {
			activeBridgeEntries = append([]model.PerAppEntry(nil), opts.fixedWinBridgeEntries...)
		} else {
			activeBridgeEntries = s.resolveWinBridgeEntriesWithInstalled(settings, coreInstalled)
		}
		err := s.winBridge.Start(winbridge.Config{
			CoreExecPath: s.execPath,
			MixedPort:    settings.MixedPort,
			ProxyDialer:  s.engine.ProxyDialer(),
			BypassMode:   false, // Transparent Proxy is strictly Allowlist ("proxy selected apps only")
			Entries:      activeBridgeEntries,
			LogFunc:      s.logDiagnostic,
			OnFatalError: func(reason string) {
				s.scheduleBridgeRecoveryForGen(ownerGen, reason)
			},
			OnStateChange: func(active bool, reason string) {
				s.handleWinBridgeStateChangeForGen(ownerGen, active, reason)
			},
		})
		if err != nil {
			err = errors.Join(err, s.stopMeasured())
			s.winBridgeFailed = true
			s.winBridgeFailureMsg = err.Error()
			s.publishEngineStoppedLocked(err, s.engine.PendingCleanup())
			return err
		}
	}

	s.activeSysProxy = settings.SystemProxyEnabled
	if settings.SystemProxyEnabled && settings.MixedPort > 0 {
		s.activeSysProxyTarget = fmt.Sprintf("127.0.0.1:%d", settings.MixedPort)
	} else {
		s.activeSysProxyTarget = ""
	}
	if settings.SystemProxyEnabled && !opts.preserveSystemProxy && s.manageSysProxyInCore() {
		if err := s.enableProxy(srcStore, settings, built.ConfigJSON); err != nil {
			s.activeSysProxy = false
			s.activeSysProxyTarget = ""
			if model.IsMacRelease() {
				if cleanupErr := s.disableProxy(); cleanupErr == nil {
					err = errors.Join(err, s.stopMeasured())
					s.publishEngineStoppedLocked(err, s.engine.PendingCleanup())
					return err
				} else {
					// Commit/Apply may have succeeded before reporting failure.
					// Keep serving the port until the user can retry restoration.
					err = errors.Join(err, cleanupErr)
				}
			}
			warning := "system proxy enable warning: " + err.Error()
			if model.IsMacRelease() {
				warning = macRestoreFailed + warning
			}
			s.engine.LogHub().AppendSystem(3, warning)
			controllerWarning = strings.TrimSpace(controllerWarning + "\n" + warning)
		}
	}

	s.selectionRecovery = false
	s.state = model.StateRunning
	s.wantRunningAfterRecovery = false
	s.recoveryOrigSince = 0
	s.recoveryWantBridge = false
	s.tunActive = settings.TunEnabled
	s.activeConfigJSON = built.ConfigJSON
	s.activeBuilt = built
	s.activeProfiles = profiles
	if s.traffic != nil {
		s.trafficMu.Lock()
		s.traffic.BeginSession()
		s.trafficMu.Unlock()
	}
	s.activeController = effectiveController
	s.activeNativeDashReady = nativeDashReady
	s.lastError = controllerWarning
	s.controllerEpoch++
	s.activeWinBridge = useWinBridge
	s.activeWinBridgeEntries = activeBridgeEntries
	s.connectedSinceMs = model.NowMs()
	if isDirect {
		s.activeProfileID = -1
		s.activeProfile = "Direct"
	} else {
		s.activeProfileID = prof.ID
		s.activeProfile = prof.Name
	}
	if !opts.skipLateAppScanCatchup && (needTunBundles || needBridgeBundles) {
		// Re-check AFTER engine/bridge startup completes so any scan started or finished
		// during validation or startup is reconciled against the exact seq baked into this core.
		s.appsCacheMu.Lock()
		anyInFlight := s.installedScanRun != nil || s.installedPathsScanRun != nil
		newerComplete := s.installedPathsCacheValid && s.installedPathsAppliedSeq > coreAppliedSeq
		newerPartial := !s.installedPathsCacheValid && s.installedPathsPartialSeq > 0
		s.appsCacheMu.Unlock()
		if coreAppsDegraded || anyInFlight || newerComplete || newerPartial {
			s.registerLateAppScanCatchup(ownerGen, coreAppliedSeq, 0)
		}
	}
	s.broadcastStatus(s.commitStatusLocked())
	return nil
}
