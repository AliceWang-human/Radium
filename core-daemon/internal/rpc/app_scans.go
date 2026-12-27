package rpc

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/appbundle"
	"github.com/hacrubin/hacbox/core-daemon/internal/appscan"
	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

type appScanRun struct {
	seq  uint64
	full bool
	done chan struct{}
	apps []model.InstalledAppInfo
	err  error
}

func stripInstalledAppIcons(apps []model.InstalledAppInfo) []model.InstalledAppInfo {
	if len(apps) == 0 {
		return nil
	}
	out := make([]model.InstalledAppInfo, len(apps))
	for i, a := range apps {
		a.IconData = ""
		out[i] = a
	}
	return out
}

func (s *Server) startAppScanLocked(full bool) *appScanRun {
	s.appsScanSeq++
	seq := s.appsScanSeq
	run := &appScanRun{
		seq:  seq,
		full: full,
		done: make(chan struct{}),
	}
	var scanFn func(string) ([]model.InstalledAppInfo, error)
	if full {
		s.installedScanRun = run
		scanFn = s.scanInstalledAppsFn
	} else {
		s.installedPathsScanRun = run
		s.installedPathsScanDone = run.done
		scanFn = s.scanInstalledAppPathsFn
	}
	dataDir := s.dataDir

	go func() {
		if scanFn == nil {
			if full {
				scanFn = appscan.ScanInstalledApps
			} else {
				scanFn = appscan.ScanInstalledAppPaths
			}
		}
		var (
			apps      []model.InstalledAppInfo
			err       error
			succeeded bool
		)
		defer func() {
			var catchupRuntimeGen uint64
			var catchupTargetSeq uint64
			s.appsCacheMu.Lock()
			run.apps = append([]model.InstalledAppInfo(nil), apps...)
			run.err = err
			if succeeded {
				now := time.Now()
				if full {
					s.installedCache = append([]model.InstalledAppInfo(nil), apps...)
					s.installedCacheValid = true
					s.installedCacheAt = now
					s.installedCacheDoneSeq = seq
				}
				// Monotonic path freshness: either full or path-only scan updates the shared
				// path cache without retaining redundant base64 icon payloads.
				if seq >= s.installedPathsAppliedSeq {
					s.installedPathsCache = stripInstalledAppIcons(apps)
					s.installedPathsCacheValid = true
					s.installedPathsCacheAt = now
					s.installedPathsAppliedSeq = seq
					s.installedPathsPartial = nil
				}
			} else if len(apps) > 0 && !s.installedPathsCacheValid && seq >= s.installedPathsPartialSeq {
				// Preserve non-authoritative partial discovery (e.g. Registry succeeded while
				// Start Menu timed out) when no valid complete snapshot exists yet, so running
				// rules can still pick up known install dirs while keeping catch-up pending.
				s.installedPathsPartial = stripInstalledAppIcons(apps)
				s.installedPathsPartialSeq = seq
			}
			if full {
				if s.installedScanRun == nil || s.installedScanRun == run {
					s.installedScanRun = nil
				}
			} else {
				if s.installedPathsScanRun == nil || s.installedPathsScanRun == run {
					s.installedPathsScanRun = nil
					s.installedPathsScanDone = nil
				}
			}
			// Wake pending late-scan catch-up whenever a newer complete snapshot (or cold partial
			// snapshot) is available. Never clear pending catch-up on a failed scan before a
			// reconciliation has actually verified a complete snapshot!
			if s.pendingCatchupRuntimeGen != 0 {
				if s.installedPathsAppliedSeq > s.pendingCatchupAppliedSeq {
					catchupRuntimeGen = s.pendingCatchupRuntimeGen
					catchupTargetSeq = s.installedPathsAppliedSeq
				} else if !s.installedPathsCacheValid && s.installedPathsPartialSeq > s.pendingCatchupPartialSeq {
					catchupRuntimeGen = s.pendingCatchupRuntimeGen
					catchupTargetSeq = s.installedPathsPartialSeq
				} else if s.pendingCatchupVerified && s.installedScanRun == nil && s.installedPathsScanRun == nil {
					s.pendingCatchupRuntimeGen = 0
					s.pendingCatchupAppliedSeq = 0
					s.pendingCatchupPartialSeq = 0
					s.pendingCatchupVerified = false
				}
			}
			close(run.done)
			s.appsCacheMu.Unlock()

			if catchupRuntimeGen != 0 {
				go s.reconcileLateAppScanForGen(catchupRuntimeGen, catchupTargetSeq)
			}
		}()
		apps, err = scanFn(dataDir)
		if err == nil {
			succeeded = true
		}
	}()

	return run
}

func (s *Server) bestCoreInstalledSnapshotLocked() ([]model.InstalledAppInfo, uint64, bool) {
	apps, seq, complete, ok := s.bestCoreInstalledSnapshotWithCompleteLocked()
	if !ok || !complete {
		return nil, 0, false
	}
	return apps, seq, true
}

func (s *Server) bestCoreInstalledSnapshotWithCompleteLocked() ([]model.InstalledAppInfo, uint64, bool, bool) {
	if s.installedPathsCacheValid {
		return append([]model.InstalledAppInfo(nil), s.installedPathsCache...), s.installedPathsAppliedSeq, true, true
	}
	if s.installedCacheValid {
		return stripInstalledAppIcons(s.installedCache), s.installedCacheDoneSeq, true, true
	}
	if len(s.installedPathsPartial) > 0 {
		return append([]model.InstalledAppInfo(nil), s.installedPathsPartial...), s.installedPathsPartialSeq, false, true
	}
	return nil, 0, false, false
}

func (s *Server) getInstalledAppsCachedWithErr(forceRefresh bool) ([]model.InstalledAppInfo, error) {
	s.appsCacheMu.Lock()
	seenSeq := s.installedCacheDoneSeq
	if s.installedScanRun != nil && s.installedScanRun.seq > seenSeq {
		seenSeq = s.installedScanRun.seq
	}
	for {
		// Non-forced UI callers (such as apps/bundles) reuse a valid <60s cache when idle,
		// but wait for an in-flight forced scan so bundles and installed apps stay consistent.
		if (!forceRefresh && s.installedScanRun == nil && s.installedCacheValid && time.Since(s.installedCacheAt) < 60*time.Second) ||
			(forceRefresh && s.installedCacheDoneSeq > seenSeq) {
			cp := append([]model.InstalledAppInfo(nil), s.installedCache...)
			s.appsCacheMu.Unlock()
			return cp, nil
		}
		if s.installedScanRun != nil {
			run := s.installedScanRun
			hook := s.onAppsScanWaitHook
			s.appsCacheMu.Unlock()
			if hook != nil {
				hook()
			}
			<-run.done
			s.appsCacheMu.Lock()
			// If a non-forced waiter waited for a failed cold scan, surface its partial/error result without looping.
			if !forceRefresh && run.err != nil && !s.installedCacheValid {
				if len(run.apps) > 0 {
					cp := append([]model.InstalledAppInfo(nil), run.apps...)
					s.appsCacheMu.Unlock()
					return cp, nil
				}
				err := run.err
				s.appsCacheMu.Unlock()
				return nil, err
			}
			continue
		}
		run := s.startAppScanLocked(true)
		s.appsCacheMu.Unlock()
		<-run.done
		s.appsCacheMu.Lock()
		if run.err == nil {
			// Return this scan's exact snapshot rather than re-reading s.installedCache,
			// which may already have been superseded by a concurrent follow-up scan.
			cp := append([]model.InstalledAppInfo(nil), run.apps...)
			s.appsCacheMu.Unlock()
			return cp, nil
		}
		// Preserve prior complete cache when a refresh fails; on cold cache, return partial
		// discovered apps (without caching as complete) or surface the error when empty.
		if s.installedCacheValid {
			cp := append([]model.InstalledAppInfo(nil), s.installedCache...)
			s.appsCacheMu.Unlock()
			return cp, nil
		}
		if len(run.apps) > 0 {
			cp := append([]model.InstalledAppInfo(nil), run.apps...)
			s.appsCacheMu.Unlock()
			return cp, nil
		}
		err := run.err
		s.appsCacheMu.Unlock()
		return nil, err
	}
}

func (s *Server) getInstalledAppsCached(forceRefresh bool) []model.InstalledAppInfo {
	apps, _ := s.getInstalledAppsCachedWithErr(forceRefresh)
	return apps
}

// getInstalledAppsForCoreWithMeta serves core control paths (start/reload under opMu) using
// fast icon-free path discovery when available, bounding cold waits, avoiding repeated waits on
// the same hung scan, and returning (apps, appliedSeq, degraded) so startCoreWithOptionsLocked
// can register a unified late-scan catch-up whenever discovery was incomplete or in flight.
func (s *Server) getInstalledAppsForCoreWithMeta() ([]model.InstalledAppInfo, uint64, bool) {
	s.appsCacheMu.Lock()
	noScansInFlight := s.installedScanRun == nil && s.installedPathsScanRun == nil
	if noScansInFlight && s.installedPathsCacheValid && time.Since(s.installedPathsCacheAt) < 60*time.Second {
		cp := append([]model.InstalledAppInfo(nil), s.installedPathsCache...)
		seq := s.installedPathsAppliedSeq
		s.appsCacheMu.Unlock()
		return cp, seq, false
	}
	if noScansInFlight && s.installedCacheValid && time.Since(s.installedCacheAt) < 60*time.Second && s.installedCacheDoneSeq >= s.installedPathsAppliedSeq {
		cp := stripInstalledAppIcons(s.installedCache)
		seq := s.installedCacheDoneSeq
		s.appsCacheMu.Unlock()
		return cp, seq, false
	}

	// If a full UI scan is already running, reuse any valid snapshot immediately (zero opMu stall),
	// or wait at most once up to waitTimeout when completely cold.
	if s.installedScanRun != nil {
		run := s.installedScanRun
		if best, seq, ok := s.bestCoreInstalledSnapshotLocked(); ok {
			s.appsCacheMu.Unlock()
			return best, seq, true
		}
		if s.installedScanTimedOutSeq == run.seq {
			s.appsCacheMu.Unlock()
			return nil, 0, true
		}
		waitTimeout := s.effectiveCoreAppsWaitTimeoutLocked()
		s.appsCacheMu.Unlock()
		return s.waitCoreScanRun(run, waitTimeout)
	}

	// Cold or stale cache with no UI scan running: prefer fast icon-free path discovery in production
	// (or when scanInstalledAppPathsFn is injected); share full scan when only scanInstalledAppsFn is injected.
	usePathOnly := s.scanInstalledAppPathsFn != nil || s.scanInstalledAppsFn == nil
	var run *appScanRun
	if usePathOnly {
		if s.installedPathsScanRun != nil {
			run = s.installedPathsScanRun
			if best, seq, ok := s.bestCoreInstalledSnapshotLocked(); ok {
				s.appsCacheMu.Unlock()
				return best, seq, true
			}
			if s.installedPathsTimedOutSeq == run.seq {
				s.appsCacheMu.Unlock()
				return nil, 0, true
			}
		} else {
			run = s.startAppScanLocked(false)
		}
	} else {
		run = s.startAppScanLocked(true)
	}
	waitTimeout := s.effectiveCoreAppsWaitTimeoutLocked()
	s.appsCacheMu.Unlock()
	return s.waitCoreScanRun(run, waitTimeout)
}

func (s *Server) effectiveCoreAppsWaitTimeoutLocked() time.Duration {
	if s.coreAppsScanWaitTimeout > 0 {
		return s.coreAppsScanWaitTimeout
	}
	return 3 * time.Second
}

func (s *Server) waitCoreScanRun(run *appScanRun, waitTimeout time.Duration) ([]model.InstalledAppInfo, uint64, bool) {
	timer := time.NewTimer(waitTimeout)
	timedOut := false
	select {
	case <-run.done:
	case <-timer.C:
		timedOut = true
	}
	timer.Stop()

	s.appsCacheMu.Lock()
	best, seq, hasComplete := s.bestCoreInstalledSnapshotLocked()
	if timedOut {
		if run.full {
			s.installedScanTimedOutSeq = run.seq
		} else {
			s.installedPathsTimedOutSeq = run.seq
		}
	}
	// Degraded if timed out, failed without a strictly newer complete snapshot, or another scan is still running.
	degraded := timedOut || (run.err != nil && !(hasComplete && seq > run.seq)) || s.installedScanRun != nil || s.installedPathsScanRun != nil
	// On cold partial failure (no valid complete snapshot yet, scan failed with partial Registry entries),
	// still supply partial Registry entries for immediate matching while keeping degraded=true.
	if !timedOut && !hasComplete && run.err != nil && len(run.apps) > 0 {
		best = stripInstalledAppIcons(run.apps)
	}
	s.appsCacheMu.Unlock()
	return best, seq, degraded
}

func (s *Server) getInstalledAppsForCore() []model.InstalledAppInfo {
	apps, _, _ := s.getInstalledAppsForCoreWithMeta()
	return apps
}

func (s *Server) registerLateAppScanCatchup(runtimeGen uint64, appliedSeq uint64, partialSeq uint64) {
	if runtimeGen == 0 {
		return
	}
	var triggerSeq uint64
	s.appsCacheMu.Lock()
	s.pendingCatchupRuntimeGen = runtimeGen
	s.pendingCatchupAppliedSeq = appliedSeq
	s.pendingCatchupPartialSeq = partialSeq
	s.pendingCatchupVerified = false
	if s.installedPathsAppliedSeq > appliedSeq {
		// A newer complete scan already finished before startCoreWithOptionsLocked returned.
		triggerSeq = s.installedPathsAppliedSeq
	} else if !s.installedPathsCacheValid && s.installedPathsPartialSeq > partialSeq {
		triggerSeq = s.installedPathsPartialSeq
	}
	s.appsCacheMu.Unlock()

	if triggerSeq != 0 {
		go s.reconcileLateAppScanForGen(runtimeGen, triggerSeq)
	}
}

func (s *Server) clearPendingAppScanCatchup() {
	s.appsCacheMu.Lock()
	s.pendingCatchupRuntimeGen = 0
	s.pendingCatchupAppliedSeq = 0
	s.pendingCatchupPartialSeq = 0
	s.pendingCatchupVerified = false
	s.appsCacheMu.Unlock()
}

func (s *Server) isPowerSuspendedOrRecoveringLocked() bool {
	return s.deviceSuspended ||
		s.pendingResume.active ||
		s.pendingHeal.active ||
		s.recoveryCycleActive ||
		s.wantRunningAfterRecovery ||
		s.winBridgeWaiting ||
		s.winBridgeRecovering ||
		s.isPowerRecovering()
}

func (s *Server) finishCatchupAttempt(expectedRuntimeGen, reconciledSeq uint64, isComplete bool, keepPending bool) {
	s.appsCacheMu.Lock()
	defer s.appsCacheMu.Unlock()
	if s.pendingCatchupRuntimeGen != expectedRuntimeGen {
		return
	}
	if isComplete {
		if reconciledSeq > s.pendingCatchupAppliedSeq {
			s.pendingCatchupAppliedSeq = reconciledSeq
		}
		if !keepPending {
			s.pendingCatchupVerified = true
		}
		if !keepPending && s.installedScanRun == nil && s.installedPathsScanRun == nil && s.installedPathsAppliedSeq <= reconciledSeq {
			s.pendingCatchupRuntimeGen = 0
			s.pendingCatchupAppliedSeq = 0
			s.pendingCatchupPartialSeq = 0
			s.pendingCatchupVerified = false
		}
	} else {
		if reconciledSeq > s.pendingCatchupPartialSeq {
			s.pendingCatchupPartialSeq = reconciledSeq
		}
		// Partial snapshot applied: keep catch-up pending until a complete scan succeeds.
	}
}

func (s *Server) reconcileLateAppScanForGen(expectedRuntimeGen, targetSeq uint64) {
	s.opMu.Lock()
	defer s.opMu.Unlock()

	notify := func(updated bool) {
		if hook := s.onLateScanReconcileHook; hook != nil {
			hook(expectedRuntimeGen, updated)
		}
	}

	if s.state != model.StateRunning || s.runtimeGen != expectedRuntimeGen || s.store == nil {
		s.finishCatchupAttempt(expectedRuntimeGen, targetSeq, true, false)
		notify(false)
		return
	}

	// Never interrupt device suspend or post-wake network recovery; keep the refreshed
	// path cache so the recovery flow applies it automatically when the network returns.
	if s.isPowerSuspendedOrRecoveringLocked() {
		notify(false)
		return
	}

	s.appsCacheMu.Lock()
	if s.pendingCatchupRuntimeGen != expectedRuntimeGen {
		s.appsCacheMu.Unlock()
		notify(false)
		return
	}
	latestApps, snapSeq, snapIsComplete, hasSnap := s.bestCoreInstalledSnapshotWithCompleteLocked()
	alreadyApplied := (snapIsComplete && snapSeq <= s.pendingCatchupAppliedSeq) ||
		(!snapIsComplete && snapSeq <= s.pendingCatchupPartialSeq)
	s.appsCacheMu.Unlock()

	if !hasSnap || alreadyApplied {
		if snapIsComplete {
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, true, false)
		}
		notify(false)
		return
	}

	settings := s.store.Settings()
	isDirect := strings.EqualFold(settings.OutboundMode, "DIRECT")
	useWinBridge := runtime.GOOS == "windows" && settings.WinBridgeEnabled && !settings.TunEnabled && !isDirect

	// 1. WinBridge transparent proxy: hot-swap matcher atomically when live; only fall back to
	//    a rollback-protected restart if transitioning out of standby (0 prior entries).
	if useWinBridge && s.activeWinBridge && len(settings.WinBridgeBundles) > 0 {
		latestEntries := s.resolveWinBridgeEntriesWithInstalled(settings, latestApps)
		if reflect.DeepEqual(latestEntries, s.activeWinBridgeEntries) {
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
			notify(false)
			return
		}
		if s.winBridge != nil && s.winBridge.UpdateMatcher(false, latestEntries) {
			s.activeWinBridgeEntries = latestEntries
			s.logDiagnostic(4, fmt.Sprintf("[appscan] hot-updated WinBridge matcher after late scan (seq=%d, complete=%v, entries=%d)", snapSeq, snapIsComplete, len(latestEntries)))
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
			notify(true)
			return
		}
		if s.engine == nil || !s.engine.IsRunning() {
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
			notify(false)
			return
		}
		updated := s.reloadWithRollbackForLateScanLocked(settings, s.activeBuilt, latestEntries, true, snapSeq, snapIsComplete)
		s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, !updated)
		notify(updated)
		return
	}

	// 2. TUN per-app routing: build with latest snapshot, skip if effective JSON is identical,
	//    validate before stopping current core, and roll back to previous built config on start failure.
	if settings.TunEnabled && settings.PerAppEnabled && !useWinBridge && len(settings.TunAppBundles) > 0 {
		if s.engine == nil || !s.engine.IsRunning() {
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
			notify(false)
			return
		}
		activeID := int64(-1)
		if !isDirect {
			if prof, ok := s.store.GetProfile(settings.SelectedProfileId); ok {
				activeID = prof.ID
			} else if all := s.store.Profiles(); len(all) > 0 {
				activeID = all[0].ID
			} else {
				s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
				notify(false)
				return
			}
		}
		coreSettings := s.resolveTunPerAppWithInstalled(settings, latestApps)
		built, err := s.buildActiveRuntimeWithOverrides(activeID, coreSettings, settings.OverrideJson)
		if err != nil {
			s.logDiagnostic(3, fmt.Sprintf("[appscan] late TUN catch-up config build failed (seq=%d): %v", snapSeq, err))
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
			notify(false)
			return
		}
		if s.activeConfigJSON != "" && built.ConfigJSON == s.activeConfigJSON {
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
			notify(false)
			return
		}
		if err := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, settings.ExternalController, settings.TunEnabled); err != nil {
			s.logDiagnostic(3, fmt.Sprintf("[appscan] late TUN catch-up config validation failed (seq=%d): %v", snapSeq, err))
			s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
			notify(false)
			return
		}
		updated := s.reloadWithRollbackForLateScanLocked(settings, built, nil, false, snapSeq, snapIsComplete)
		s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
		notify(updated)
		return
	}

	s.finishCatchupAttempt(expectedRuntimeGen, snapSeq, snapIsComplete, false)
	notify(false)
}

// reloadWithRollbackForLateScanLocked applies a late-scan candidate config while preserving
// controller degradation state and restoring the previous known-good runtime if startup fails.
// builtSnapSeq / builtIsComplete record the exact snapshot that candidateBuilt was compiled from
// so any newer scan finishing during CheckConfig or Start immediately schedules follow-up catch-up.
func (s *Server) reloadWithRollbackForLateScanLocked(
	settings model.AppSettings,
	candidateBuilt *config.RuntimeBuildOutput,
	candidateBridgeEntries []model.PerAppEntry,
	useFixedBridge bool,
	builtSnapSeq uint64,
	builtIsComplete bool,
) bool {
	prevBuilt := s.activeBuilt
	prevBridgeEntries := append([]model.PerAppEntry(nil), s.activeWinBridgeEntries...)
	prevSysProxy := s.activeSysProxy
	keepClashDegraded := settings.ExternalController.Enabled && !s.activeController.Enabled
	keepNativeDegraded := settings.ExternalController.Native.Enabled && !s.activeController.Native.Enabled
	prevWarning := ""
	if keepClashDegraded || keepNativeDegraded {
		prevWarning = s.lastError
	}

	startErr := s.startCoreWithOptionsLocked(candidateBuilt, startCoreOptions{
		allowControllerFallback:  true,
		preserveSystemProxy:      settings.SystemProxyEnabled && prevSysProxy,
		keepClashDegraded:        keepClashDegraded,
		keepNativeDegraded:       keepNativeDegraded,
		preservedWarning:         prevWarning,
		fixedWinBridgeEntries:    candidateBridgeEntries,
		useFixedWinBridgeEntries: useFixedBridge,
		skipLateAppScanCatchup:   true,
	})
	if startErr == nil {
		// Compare against the exact snapshot sequence baked into candidateBuilt, NOT the
		// current cache sequence, so scans completing during validation or startup are never missed.
		s.appsCacheMu.Lock()
		anyInFlight := s.installedScanRun != nil || s.installedPathsScanRun != nil
		newerComplete := !builtIsComplete && s.installedPathsCacheValid || (builtIsComplete && s.installedPathsAppliedSeq > builtSnapSeq)
		newerPartial := !builtIsComplete && !s.installedPathsCacheValid && s.installedPathsPartialSeq > builtSnapSeq
		s.appsCacheMu.Unlock()
		if !builtIsComplete || anyInFlight || newerComplete || newerPartial {
			appliedSeq := uint64(0)
			partialSeq := uint64(0)
			if builtIsComplete {
				appliedSeq = builtSnapSeq
			} else {
				partialSeq = builtSnapSeq
			}
			s.registerLateAppScanCatchup(s.runtimeGen, appliedSeq, partialSeq)
		}
		return true
	}

	s.logDiagnostic(2, fmt.Sprintf("[appscan] late-scan reload failed (%v); restoring previous working core", startErr))
	if prevBuilt != nil {
		rbErr := s.startCoreWithOptionsLocked(prevBuilt, startCoreOptions{
			allowControllerFallback:  true,
			preserveSystemProxy:      prevSysProxy,
			keepClashDegraded:        keepClashDegraded,
			keepNativeDegraded:       keepNativeDegraded,
			preservedWarning:         prevWarning,
			fixedWinBridgeEntries:    prevBridgeEntries,
			useFixedWinBridgeEntries: useFixedBridge,
			skipLateAppScanCatchup:   true,
		})
		if rbErr != nil {
			s.logDiagnostic(2, fmt.Sprintf("[appscan] rollback after late-scan reload failure also failed: %v", rbErr))
		}
	}
	if runtime.GOOS == "darwin" && prevSysProxy && s.state != model.StateRunning {
		if err := s.disableProxy(); err != nil {
			s.logDiagnostic(3, "restore proxy after failed app reload: "+err.Error())
		}
		s.activeSysProxy = false
		s.activeSysProxyTarget = ""
	}
	return false
}

func (s *Server) resolveTunPerAppWithInstalled(settings model.AppSettings, installed []model.InstalledAppInfo) model.AppSettings {
	out := settings
	if !settings.TunEnabled || !settings.PerAppEnabled || len(settings.TunAppBundles) == 0 {
		return out
	}
	out.PerAppEntries = appbundle.CombineScopeEntries(s.dataDir, settings.TunAppBundles, settings.PerAppEntries, installed)
	return out
}

func (s *Server) resolveWinBridgeEntriesWithInstalled(settings model.AppSettings, installed []model.InstalledAppInfo) []model.PerAppEntry {
	if len(settings.WinBridgeBundles) == 0 {
		return append([]model.PerAppEntry(nil), settings.WinBridgeEntries...)
	}
	return appbundle.CombineScopeEntries(s.dataDir, settings.WinBridgeBundles, settings.WinBridgeEntries, installed)
}

func (s *Server) resolveTunPerApp(settings model.AppSettings) model.AppSettings {
	out := settings
	if !settings.TunEnabled || !settings.PerAppEnabled || len(settings.TunAppBundles) == 0 {
		return out
	}
	return s.resolveTunPerAppWithInstalled(settings, s.getInstalledAppsForCore())
}

func (s *Server) resolveWinBridgeEntries(settings model.AppSettings) []model.PerAppEntry {
	if len(settings.WinBridgeBundles) == 0 {
		return append([]model.PerAppEntry(nil), settings.WinBridgeEntries...)
	}
	return s.resolveWinBridgeEntriesWithInstalled(settings, s.getInstalledAppsForCore())
}

func (s *Server) enabledBundlesForScope(settings model.AppSettings, scope string) []string {
	if scope == "" {
		if runtime.GOOS == "windows" {
			scope = "winbridge"
		} else {
			scope = "tun"
		}
	}
	if scope == "tun" {
		return settings.TunAppBundles
	}
	return settings.WinBridgeBundles
}
