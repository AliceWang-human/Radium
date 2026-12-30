package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/elevate"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

var (
	errMacTunPermission  = errors.New("mac_tun_authorization_required: TUN requires an authorized system service")
	errMacProxyPending   = errors.New("mac_proxy_recovery_pending: review macOS proxy settings before activating a network mode")
	errMacStartCancelled = errors.New("mac_start_cancelled")
	errMacProbeCancelled = errors.New("mac_probe_cancelled")
	errMacServiceBusy    = errors.New("mac_network_busy")
	errMacInvalidMatch   = errors.New("mac_per_app_invalid_match")
)

// Validate both saved lists after projecting the selected mode. The active
// list is authoritative even in older profiles without separate slots.
func validateMacPerAppChange(prev, next model.AppSettings) error {
	if !model.IsMacRelease() {
		return nil
	}
	bypass, proxy := prev.PerAppBypassEntries, prev.PerAppProxyEntries
	if prev.PerAppBypassMode {
		bypass = prev.PerAppEntries
	} else {
		proxy = prev.PerAppEntries
	}
	activate := next.PerAppEnabled && (!prev.PerAppEnabled || prev.PerAppBypassMode != next.PerAppBypassMode ||
		(!prev.TunEnabled && next.TunEnabled))
	if !validMacMatches(bypass, next.PerAppBypassEntries, activate && next.PerAppBypassMode) ||
		!validMacMatches(proxy, next.PerAppProxyEntries, activate && !next.PerAppBypassMode) {
		return errMacInvalidMatch
	}
	return nil
}

func validMacMatches(prev, next []model.PerAppEntry, activate bool) bool {
	if !activate && slices.Equal(prev, next) {
		return true
	}
	// Preserve legacy entries when unrelated settings change and always
	// permit disabling/deleting them. Do not grandfather a duplicate.
	existing := make(map[model.PerAppEntry]int, len(prev))
	for _, entry := range prev {
		existing[entry]++
	}
	for _, entry := range next {
		if !activate || !entry.Enabled {
			old := entry
			if !old.Enabled && existing[old] == 0 {
				old.Enabled = true
			}
			if existing[old] > 0 {
				existing[old]--
				continue
			}
		}
		path := strings.TrimSpace(entry.Pattern)
		if path == "" {
			path = strings.TrimSpace(entry.ExecPath)
		}
		switch entry.MatchMode {
		case model.MatchModeBundlePrefix, model.MatchModeExactPath, model.MatchModeDirPrefix:
			if !filepath.IsAbs(path) || strings.ContainsRune(path, 0) {
				return false
			}
			if entry.MatchMode == model.MatchModeBundlePrefix && !strings.HasSuffix(path, ".app") && !strings.Contains(path, ".app/") {
				return false
			}
		case model.MatchModeRegex, model.MatchModeProcessName, "": // Empty mode is legacy exact matching.
		default:
			return false
		}
		rx, name := config.CompilePerAppEntryRegex(entry)
		if (rx == "" && name == "") || strings.ContainsAny(name, "/\x00") {
			return false
		}
	}
	return true
}

// Reserve a stopped core while macOS asks for approval. Never hold opMu
// across the prompt: a simultaneous Stop or Quit must be able to finish.
func (s *Server) revokeMacService(uninstall func(string) error) error {
	if !model.IsMacRelease() || !s.opMu.TryLock() {
		return errMacServiceBusy
	}
	if s.macStopDeferred || s.proxyRecoveryPending.Load() {
		s.opMu.Unlock()
		return errMacProxyPending
	}
	if s.state != model.StateStopped || s.macStops.Load() != 0 || s.activeSysProxy || s.tunActive ||
		s.engine.IsRunning() || s.wantRunningAfterRecovery || s.pendingResume.active || s.pendingHeal.active {
		s.opMu.Unlock()
		return errMacServiceBusy
	}
	// Invalidate starts queued before the prompt and reject new ones until
	// the result has been persisted. This does not run any proxy cleanup.
	s.beginMacStop()
	s.opMu.Unlock()
	defer s.macStops.Add(-1)
	if err := uninstall(s.execPath); err != nil {
		return err
	}
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	current := s.store.Settings()
	if current.SystemProxyEnabled || current.TunEnabled {
		if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
			st.SystemProxyEnabled, st.TunEnabled = false, false
		}); err != nil {
			return errors.New("mac_network_revoked_preferences_failed")
		}
	}
	return nil
}

func (s *Server) beginMacStop() {
	s.macStops.Add(1)
	s.operations.CancelScheduled()
	s.macStopEpoch.Add(1)
	s.urlTestMu.Lock()
	cancel := s.cancelMacProbes
	s.macProbes, s.cancelMacProbes = nil, nil
	s.urlTestMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Measurements use separate dialers and sometimes a temporary engine.
// Capture the shared cancellation scope in wire order, before scheduling
// the worker. An explicit measurement after Stop gets a new scope.
func (s *Server) macProbeContext() context.Context {
	s.urlTestMu.Lock()
	defer s.urlTestMu.Unlock()
	if s.macStops.Load() != 0 {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx
	}
	if s.macProbes == nil {
		s.macProbes, s.cancelMacProbes = context.WithCancel(context.Background())
	}
	return s.macProbes
}

func (s *Server) idleForEgressLocked() bool {
	return s.state == model.StateStopped && !s.engine.IsRunning() && !s.activeSysProxy && !s.tunActive &&
		s.macStops.Load() == 0 && s.coreCleanup == nil && !s.macStopDeferred && !s.proxyRecoveryPending.Load() &&
		!s.wantRunningAfterRecovery && !s.pendingResume.active && !s.pendingHeal.active
}

// Never trust a delayed renderer timer to decide whether direct traffic is
// appropriate. Release opMu during I/O so Start and Stop remain responsive.
func (s *Server) inspectIdleEgress(parent context.Context, lookup func(context.Context) (*model.EgressIpInfo, error)) (*model.EgressIpInfo, error) {
	s.opMu.Lock()
	if parent.Err() != nil || s.cancelIdleEgress != nil || !s.idleForEgressLocked() {
		s.opMu.Unlock()
		return nil, errMacServiceBusy
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	s.cancelIdleEgress = cancel
	s.opMu.Unlock()

	info, err := lookup(ctx)
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.cancelIdleEgress = nil
	if ctx.Err() != nil || !s.idleForEgressLocked() {
		return nil, errMacServiceBusy
	}
	return info, err
}

func (s *Server) finishMacStop() error {
	defer s.macStops.Add(-1)
	return s.stopEngine()
}

// New Mac clients send the intended takeover with Start. A missing mode
// keeps the saved configuration for legacy clients and crash recovery.
func macStartMode(params json.RawMessage) (string, error) {
	if runtime.GOOS != "darwin" || len(params) == 0 {
		return "", nil
	}
	var req struct {
		Mode json.RawMessage `json:"macMode"`
	}
	if err := json.Unmarshal(params, &req); err != nil {
		return "", err
	}
	if req.Mode == nil {
		return "", nil
	}
	var mode string
	if !model.IsMacRelease() || json.Unmarshal(req.Mode, &mode) != nil || (mode != "systemProxy" && mode != "tun") {
		return "", errors.New("mac_network_mode_invalid")
	}
	return mode, nil
}

// Called with settingsMu and opMu held. Never persist a denied request, and
// restore only the two edited fields if binding or starting the engine fails.
func (s *Server) prepareMacStartLocked(mode string) (func() error, error) {
	prev := s.store.Settings()
	next := prev
	next.SystemProxyEnabled, next.TunEnabled = true, mode == "tun"
	if err := s.authorizeMacMode(next); err != nil {
		return nil, err
	}
	if err := validateMacPerAppChange(prev, next); err != nil {
		return nil, err
	}
	if prev.SystemProxyEnabled && prev.TunEnabled == next.TunEnabled {
		return nil, nil
	}
	save := func(target model.AppSettings) error {
		_, err := s.store.UpdateSettings(func(st *model.AppSettings) {
			st.SystemProxyEnabled, st.TunEnabled = target.SystemProxyEnabled, target.TunEnabled
		})
		return err
	}
	if err := save(next); err != nil {
		return nil, err
	}
	return func() error { return save(prev) }, nil
}

// Called only after authentication. Capture the generation before handing
// concurrent RPCs to the scheduler, including background sessions.
func (s *Server) streamDispatch(req Request) func() (any, error) {
	return s.clientDispatch(nil, req)
}

func (s *Server) clientDispatch(owner *clientConn, req Request) action {
	switch req.Method {
	case "urltest/batch":
		parent := context.Background()
		if runtime.GOOS == "darwin" {
			parent = s.macProbeContext()
		}
		return s.queueURLTest(parent, req.Params)
	case "urltest/cancel":
		result, err := s.cancelURLTest(req.Params)
		return func() (any, error) { return result, err }
	}
	if runtime.GOOS == "darwin" {
		switch req.Method {
		case "core/start":
			epoch := s.macStopEpoch.Load()
			alreadyStopping := s.macStops.Load() != 0
			return func() (any, error) {
				if alreadyStopping {
					return nil, errMacStartCancelled
				}
				if err := s.startCoreAt(epoch, req.Params); err != nil {
					return nil, err
				}
				return s.stateSnapshot(), nil
			}
		case "core/stop":
			s.beginMacStop()
			return func() (any, error) {
				if err := s.finishMacStop(); err != nil {
					return nil, err
				}
				return s.stateSnapshot(), nil
			}
		case "subscription/importRaw":
			ctx := s.macProbeContext()
			return func() (any, error) { return s.dispatchWithContext(ctx, req.Method, req.Params) }
		case "egress/inspect", "policy/testGroup", "tailscale/ping":
			ctx := s.macProbeContext()
			if req.Method == "egress/inspect" && owner != nil {
				ctx = context.WithValue(ctx, egressPeerKey{}, owner)
			}
			return func() (any, error) {
				if ctx.Err() != nil {
					return nil, errMacProbeCancelled
				}
				result, err := s.dispatchWithContext(ctx, req.Method, req.Params)
				if ctx.Err() != nil {
					return nil, errMacProbeCancelled
				}
				return result, err
			}
		}
	}
	return func() (any, error) { return s.dispatch(req.Method, req.Params) }
}

// Inspect at startup and on a stopped core's explicit retry. The release
// driver rechecks the lease under lock before reading system preferences.
// Lab only observes its own record.
func (s *Server) inspectMacRecovery() {
	pending := inspectPreviousProxy(s.dataDir)
	if verify := s.sysProxyOps().recoverStale; model.IsMacRelease() && verify != nil && (pending || s.sysProxy == nil) {
		if err := verify(context.Background(), s.dataDir, false); err != nil {
			pending = true
			s.logDiagnostic(3, "System proxy recovery deferred: "+err.Error())
		} else {
			pending = inspectPreviousProxy(s.dataDir)
		}
	}
	s.proxyRecoveryPending.Store(pending)
	if pending {
		s.logDiagnostic(3, "Previous proxy recovery record retained. Check macOS network settings.")
	}
}

// Recheck on start as well as on edits. A profile load is not a grant.
func (s *Server) authorizeMacMode(next model.AppSettings) error {
	if !model.IsMacRelease() {
		return nil
	}
	if err := model.DesktopNetwork().Validate(next); err != nil {
		return err
	}
	if (next.SystemProxyEnabled || next.TunEnabled) && s.proxyRecoveryPending.Load() {
		return errMacProxyPending
	}
	checkProxy := next.SystemProxyEnabled && s.sysProxy == nil
	if checkProxy || next.TunEnabled {
		status := elevate.Status(s.execPath)
		if !status.TunReady {
			if checkProxy {
				return errors.New(status.Message)
			}
			return errMacTunPermission
		}
	}
	return nil
}

func (s *Server) validateProxyListener(config string, settings model.AppSettings) error {
	if model.IsMacRelease() && settings.SystemProxyEnabled {
		if err := s.engine.CheckMixedProxy(config, settings.MixedPort); err != nil {
			return fmt.Errorf("mac_proxy_listener_required: %w", err)
		}
	}
	return nil
}

// Caller holds opMu. The driver also checks a live handshake before writing.
func (s *Server) enableProxy(source *store.Store, settings model.AppSettings, cfg string) error {
	if s.macStopDeferred || s.macStops.Load() != 0 {
		return errMacStartCancelled
	}
	if err := s.authorizeMacMode(settings); err != nil {
		return err
	}
	if err := s.validateProxyListener(cfg, settings); err != nil {
		return err
	}
	err := s.sysProxyOps().enable("127.0.0.1", settings.MixedPort, s.effectiveSysProxyBypassDomainsFromStore(source, settings), s.userSID)
	if err == nil {
		s.proxyChange = ""
	}
	if err == nil && model.IsMacRelease() && settings.TunEnabled && !s.engine.ManagedTunActive() {
		// The tunnel could have died between engine startup and proxy apply.
		// Return through the caller's normal restore-before-close path.
		err = errors.New("mac_network_disconnected")
	}
	if err != nil && model.IsMacRelease() && s.dataDir != "" {
		s.proxyRecoveryPending.Store(inspectPreviousProxy(s.dataDir))
	}
	return err
}

func (s *Server) disableProxy() error {
	driver := s.sysProxyOps()
	err := driver.disable(s.userSID)
	if err == nil {
		s.proxyChange = ""
	}
	if model.IsMacRelease() {
		if err != nil {
			s.proxyRecoveryPending.Store(true)
		} else if s.proxyRecoveryPending.Load() && s.dataDir != "" {
			if s.state == model.StateStopped && !s.activeSysProxy && !s.tunActive &&
				s.engine != nil && !s.engine.IsRunning() && !driver.isActive() {
				s.inspectMacRecovery()
			} else {
				s.proxyRecoveryPending.Store(inspectPreviousProxy(s.dataDir))
			}
			if !s.proxyRecoveryPending.Load() && strings.HasPrefix(s.lastError, macRestoreFailed) {
				s.lastError = ""
			}
		}
	}
	return err
}

const macRestoreFailed = "mac_proxy_restore_failed: "

// Called with opMu held. Retain the running engine and its generation on
// failure. The recovery record and the active port are needed for retry.
func (s *Server) restoreBeforeStopLocked() error {
	if err := s.disableProxy(); err != nil {
		failure := fmt.Errorf("%s%w", macRestoreFailed, err)
		s.lastError = failure.Error()
		s.broadcastStatus(s.commitStatusLocked())
		return failure
	}
	return nil
}

// Called only for a staged deletion of the final usable profile.
func (s *Server) commitLastRemovalLocked(commit func() error) error {
	restore := model.IsMacRelease() && s.activeSysProxy
	if model.IsMacRelease() {
		if err := s.restoreBeforeStopLocked(); err != nil {
			return err
		}
	}
	if err := commit(); err != nil {
		if restore {
			if enableErr := s.enableProxy(s.store, s.store.Settings(), s.activeConfigJSON); enableErr != nil {
				s.activeSysProxy, s.activeSysProxyTarget = false, ""
				s.lastError = enableErr.Error()
				s.broadcastStatus(s.commitStatusLocked())
				return errors.Join(err, enableErr)
			}
		}
		return err
	}
	return s.stopRunningCoreOnlyLocked()
}
