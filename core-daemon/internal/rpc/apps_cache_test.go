package rpc

import (
	"errors"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func TestGetInstalledAppsCachedFreshnessAndCoalescing(t *testing.T) {
	t.Run("sequential force refresh picks up newly installed apps", func(t *testing.T) {
		var calls atomic.Int32
		srv := &Server{
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				n := calls.Add(1)
				if n == 1 {
					return []model.InstalledAppInfo{{ID: "a", Name: "AppA", ExecPath: `C:\Apps\a.exe`}}, nil
				}
				return []model.InstalledAppInfo{
					{ID: "a", Name: "AppA", ExecPath: `C:\Apps\a.exe`},
					{ID: "b", Name: "AppB", ExecPath: `C:\Apps\b.exe`},
				}, nil
			},
		}

		first := srv.getInstalledAppsCached(true)
		if len(first) != 1 || first[0].Name != "AppA" {
			t.Fatalf("unexpected first scan result: %+v", first)
		}
		second := srv.getInstalledAppsCached(true)
		if len(second) != 2 || second[1].Name != "AppB" {
			t.Fatalf("expected newly installed AppB on second force refresh, got: %+v", second)
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("expected 2 scan calls, got %d", got)
		}
	})

	t.Run("concurrent forced and non-forced callers share one scan", func(t *testing.T) {
		var calls atomic.Int32
		scan1Entered := make(chan struct{})
		releaseScan1 := make(chan struct{})
		waiterRegistered := make(chan struct{})
		var hookedOnce sync.Once

		srv := &Server{
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				if calls.Add(1) == 1 {
					close(scan1Entered)
					<-releaseScan1
				}
				return []model.InstalledAppInfo{{ID: "a", Name: "AppA", ExecPath: `C:\Apps\a.exe`}}, nil
			},
			onAppsScanWaitHook: func() {
				hookedOnce.Do(func() { close(waiterRegistered) })
			},
		}

		var wg sync.WaitGroup
		var forcedRes, cachedRes []model.InstalledAppInfo
		wg.Add(1)
		go func() {
			defer wg.Done()
			forcedRes = srv.getInstalledAppsCached(true)
		}()
		<-scan1Entered

		wg.Add(1)
		go func() {
			defer wg.Done()
			cachedRes = srv.getInstalledAppsCached(false)
		}()
		<-waiterRegistered

		close(releaseScan1)
		wg.Wait()

		if got := calls.Load(); got != 1 {
			t.Fatalf("expected non-forced caller to reuse in-flight scan (1 total scan), got %d", got)
		}
		if len(forcedRes) != 1 || len(cachedRes) != 1 {
			t.Fatalf("unexpected results: forced=%+v cached=%+v", forcedRes, cachedRes)
		}
	})

	t.Run("warm cache non-forced caller waits for in-flight forced scan so bundles stay synced", func(t *testing.T) {
		var calls atomic.Int32
		scanEntered := make(chan struct{})
		releaseScan := make(chan struct{})
		waiterRegistered := make(chan struct{})
		var hookedOnce sync.Once

		srv := &Server{
			installedCache:      []model.InstalledAppInfo{{ID: "old", Name: "OldApp"}},
			installedCacheValid: true,
			installedCacheAt:    time.Now(),
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				calls.Add(1)
				close(scanEntered)
				<-releaseScan
				return []model.InstalledAppInfo{{ID: "new", Name: "NewApp"}}, nil
			},
			onAppsScanWaitHook: func() {
				hookedOnce.Do(func() { close(waiterRegistered) })
			},
		}

		freshCh := make(chan []model.InstalledAppInfo, 1)
		go func() { freshCh <- srv.getInstalledAppsCached(true) }()
		<-scanEntered

		bundleCh := make(chan []model.InstalledAppInfo, 1)
		go func() { bundleCh <- srv.getInstalledAppsCached(false) }()
		<-waiterRegistered

		close(releaseScan)
		fresh := <-freshCh
		bundle := <-bundleCh

		if len(fresh) != 1 || fresh[0].Name != "NewApp" {
			t.Fatalf("expected forced scan to return NewApp, got %+v", fresh)
		}
		if len(bundle) != 1 || bundle[0].Name != "NewApp" {
			t.Fatalf("expected concurrent non-forced bundle caller to observe NewApp, got %+v", bundle)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("expected exactly 1 scan, got %d", got)
		}
	})

	t.Run("mid-flight forced refresh runs fresh scan and deterministically coalesces queued waiters", func(t *testing.T) {
		var calls atomic.Int32
		scan1Entered := make(chan struct{})
		releaseScan1 := make(chan struct{})
		var registeredCount atomic.Int32
		bothWaiting := make(chan struct{})

		srv := &Server{
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				n := calls.Add(1)
				if n == 1 {
					close(scan1Entered)
					<-releaseScan1
					return []model.InstalledAppInfo{{ID: "a", Name: "AppA", ExecPath: `C:\Apps\a.exe`}}, nil
				}
				return []model.InstalledAppInfo{
					{ID: "a", Name: "AppA", ExecPath: `C:\Apps\a.exe`},
					{ID: "new", Name: "NewApp", ExecPath: `C:\Apps\new.exe`},
				}, nil
			},
			onAppsScanWaitHook: func() {
				if registeredCount.Add(1) == 2 {
					close(bothWaiting)
				}
			},
		}

		var wg sync.WaitGroup
		var r1, r2, r3 []model.InstalledAppInfo

		wg.Add(1)
		go func() {
			defer wg.Done()
			r1 = srv.getInstalledAppsCached(true)
		}()
		<-scan1Entered

		wg.Add(2)
		go func() {
			defer wg.Done()
			r2 = srv.getInstalledAppsCached(true)
		}()
		go func() {
			defer wg.Done()
			r3 = srv.getInstalledAppsCached(true)
		}()

		// Deterministic barrier: wait until both callers have observed scan #1 in flight
		// and recorded seenGen=1 before releasing scan #1.
		<-bothWaiting
		close(releaseScan1)
		wg.Wait()

		if len(r1) != 1 {
			t.Fatalf("expected scan 1 result to have 1 app, got %+v", r1)
		}
		if len(r2) != 2 || len(r3) != 2 {
			t.Fatalf("expected mid-flight forced waiters to observe NewApp, got r2=%+v r3=%+v", r2, r3)
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("expected strictly 2 scans (scan 1 + one coalesced scan 2), got %d", got)
		}
	})

	t.Run("successful empty scan is reused while failed scan retries", func(t *testing.T) {
		var calls atomic.Int32
		srv := &Server{
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				calls.Add(1)
				return []model.InstalledAppInfo{}, nil
			},
		}
		first := srv.getInstalledAppsCached(false)
		second := srv.getInstalledAppsCached(false)
		if len(first) != 0 || len(second) != 0 {
			t.Fatalf("expected empty results, got first=%+v second=%+v", first, second)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("expected successful empty scan to be cached (1 call), got %d", got)
		}

		var errCalls atomic.Int32
		srvErr := &Server{
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				if errCalls.Add(1) == 1 {
					return nil, errors.New("transient failure")
				}
				return []model.InstalledAppInfo{{ID: "ok", Name: "Recovered"}}, nil
			},
		}
		if got := srvErr.getInstalledAppsCached(false); len(got) != 0 {
			t.Fatalf("expected empty fallback on first failure, got %+v", got)
		}
		recovered := srvErr.getInstalledAppsCached(false)
		if len(recovered) != 1 || recovered[0].Name != "Recovered" || errCalls.Load() != 2 {
			t.Fatalf("expected retry after failed scan, got=%+v calls=%d", recovered, errCalls.Load())
		}
	})

	t.Run("scan error preserves prior cache and allows retry", func(t *testing.T) {
		var calls atomic.Int32
		srv := &Server{
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				switch calls.Add(1) {
				case 1:
					return []model.InstalledAppInfo{{ID: "a", Name: "AppA", ExecPath: `C:\Apps\a.exe`}}, nil
				case 2:
					return nil, errors.New("transient scan failure")
				default:
					return []model.InstalledAppInfo{
						{ID: "a", Name: "AppA", ExecPath: `C:\Apps\a.exe`},
						{ID: "c", Name: "AppC", ExecPath: `C:\Apps\c.exe`},
					}, nil
				}
			},
		}

		first := srv.getInstalledAppsCached(true)
		if len(first) != 1 {
			t.Fatalf("unexpected first result: %+v", first)
		}
		failedFallback := srv.getInstalledAppsCached(true)
		if len(failedFallback) != 1 || failedFallback[0].Name != "AppA" {
			t.Fatalf("expected prior cache fallback on error, got: %+v", failedFallback)
		}
		recovered := srv.getInstalledAppsCached(true)
		if len(recovered) != 2 || recovered[1].Name != "AppC" {
			t.Fatalf("expected retry to recover fresh list, got: %+v", recovered)
		}
	})
}

func TestCorePerAppResolutionDoesNotStallOpMuOnBlockedUIScan(t *testing.T) {
	t.Run("manual-only TUN and WinBridge skip scanner completely while UI scan is blocked", func(t *testing.T) {
		start, release := make(chan struct{}), make(chan struct{})
		srv := &Server{
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				close(start)
				<-release
				return []model.InstalledAppInfo{{ID: "a", Name: "AppA"}}, nil
			},
		}
		uiDone := make(chan struct{})
		go func() {
			_ = srv.getInstalledAppsCached(true)
			close(uiDone)
		}()
		<-start

		done := make(chan struct{})
		srv.opMu.Lock()
		go func() {
			manual := []model.PerAppEntry{{ID: "m1", Name: "Manual", Pattern: "manual.exe", Enabled: true}}
			tunRes := srv.resolveTunPerApp(model.AppSettings{
				TunEnabled:    true,
				PerAppEnabled: true,
				PerAppEntries: manual,
			})
			bridgeRes := srv.resolveWinBridgeEntries(model.AppSettings{
				WinBridgeEnabled: true,
				WinBridgeEntries: manual,
			})
			if len(tunRes.PerAppEntries) != 1 || len(bridgeRes) != 1 {
				t.Errorf("expected manual entries preserved: tun=%+v bridge=%+v", tunRes.PerAppEntries, bridgeRes)
			}
			srv.opMu.Unlock()
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(150 * time.Millisecond):
			close(release)
			t.Fatal("manual-only per-app resolution stalled opMu on blocked UI scan")
		}
		close(release)
		<-uiDone
	})

	t.Run("bundle-enabled core path reuses prior cache immediately or respects bounded wait on cold cache", func(t *testing.T) {
		start, release := make(chan struct{}), make(chan struct{})
		srv := &Server{
			installedCache:          []model.InstalledAppInfo{{ID: "old", Name: "OldApp"}},
			installedCacheValid:     true,
			installedCacheAt:        time.Now().Add(-2 * time.Minute), // expired (>60s), still valid fallback
			coreAppsScanWaitTimeout: 80 * time.Millisecond,
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				close(start)
				<-release
				return []model.InstalledAppInfo{{ID: "new", Name: "NewApp"}}, nil
			},
		}
		uiDone := make(chan struct{})
		go func() {
			_ = srv.getInstalledAppsCached(true)
			close(uiDone)
		}()
		<-start

		// Stale-but-valid cache returns immediately while UI scan is blocked.
		t0 := time.Now()
		got := srv.getInstalledAppsForCore()
		if len(got) != 1 || got[0].Name != "OldApp" {
			t.Fatalf("expected immediate stale-cache fallback, got %+v", got)
		}
		if elapsed := time.Since(t0); elapsed > 100*time.Millisecond {
			t.Fatalf("expected immediate return with prior cache, took %v", elapsed)
		}
		close(release)
		<-uiDone

		// Cold cache with blocked UI scan returns after bounded coreAppsScanWaitTimeout instead of hanging.
		coldStart, coldRelease := make(chan struct{}), make(chan struct{})
		coldSrv := &Server{
			coreAppsScanWaitTimeout: 60 * time.Millisecond,
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				close(coldStart)
				<-coldRelease
				return []model.InstalledAppInfo{{ID: "late", Name: "LateApp"}}, nil
			},
		}
		coldUIDone := make(chan struct{})
		go func() {
			_ = coldSrv.getInstalledAppsCached(true)
			close(coldUIDone)
		}()
		<-coldStart

		coldDone := make(chan struct{})
		coldSrv.opMu.Lock()
		go func() {
			_ = coldSrv.resolveTunPerApp(model.AppSettings{
				TunEnabled:    true,
				PerAppEnabled: true,
				TunAppBundles: []string{"cursor"},
			})
			coldSrv.opMu.Unlock()
			close(coldDone)
		}()

		select {
		case <-coldDone:
		case <-time.After(400 * time.Millisecond):
			close(coldRelease)
			t.Fatal("cold-cache bundle resolution hung opMu past bounded wait timeout")
		}
		close(coldRelease)
		<-coldUIDone
	})

	t.Run("decoupled path scan skips icon scanner and single hung scan only waits once", func(t *testing.T) {
		var fullCalls, pathCalls atomic.Int32
		srv := &Server{
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				fullCalls.Add(1)
				return []model.InstalledAppInfo{{ID: "full", Name: "Full"}}, nil
			},
			scanInstalledAppPathsFn: func(string) ([]model.InstalledAppInfo, error) {
				pathCalls.Add(1)
				return []model.InstalledAppInfo{{ID: "fast", Name: "FastPath", ExecPath: `C:\Apps\fast.exe`, InstallDir: `C:\Apps`}}, nil
			},
		}

		apps, _, degraded := srv.getInstalledAppsForCoreWithMeta()
		if degraded || len(apps) != 1 || apps[0].Name != "FastPath" {
			t.Fatalf("expected non-degraded fast path discovery, got apps=%+v degraded=%v", apps, degraded)
		}
		if pathCalls.Load() != 1 || fullCalls.Load() != 0 {
			t.Fatalf("expected 1 path scan and 0 full icon scans, got path=%d full=%d", pathCalls.Load(), fullCalls.Load())
		}
		if srv.installedCacheValid {
			t.Fatalf("path-only discovery must not pollute full UI icon cache")
		}

		// Calling core lookup twice while the same path scan is hung must only pay waitTimeout ONCE.
		hungStart, hungRelease := make(chan struct{}), make(chan struct{})
		hungSrv := &Server{
			coreAppsScanWaitTimeout: 60 * time.Millisecond,
			scanInstalledAppPathsFn: func(string) ([]model.InstalledAppInfo, error) {
				close(hungStart)
				<-hungRelease
				return []model.InstalledAppInfo{{ID: "late", Name: "Late"}}, nil
			},
		}
		_, seq1, deg1 := hungSrv.getInstalledAppsForCoreWithMeta()
		if !deg1 {
			close(hungRelease)
			t.Fatalf("expected first call to degrade on hung path scan, got deg=%v seq=%d", deg1, seq1)
		}
		<-hungStart
		tSecond := time.Now()
		_, seq2, deg2 := hungSrv.getInstalledAppsForCoreWithMeta()
		if elapsed := time.Since(tSecond); elapsed > 25*time.Millisecond {
			close(hungRelease)
			t.Fatalf("expected second lookup during same hung scan to return immediately, took %v", elapsed)
		}
		if !deg2 || seq2 != seq1 {
			close(hungRelease)
			t.Fatalf("expected matching degraded result, got (%v,%d) vs (%v,%d)", deg2, seq2, deg1, seq1)
		}
		close(hungRelease)
	})

	t.Run("cold partial scan returns discovered registry apps without marking cache complete", func(t *testing.T) {
		var calls atomic.Int32
		srv := &Server{
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				if calls.Add(1) == 1 {
					return []model.InstalledAppInfo{{ID: "reg", Name: "RegistryApp", ExecPath: `C:\Apps\reg.exe`}}, errors.New("start menu timed out")
				}
				return []model.InstalledAppInfo{
					{ID: "reg", Name: "RegistryApp", ExecPath: `C:\Apps\reg.exe`},
					{ID: "lnk", Name: "StartMenuApp", ExecPath: `C:\Apps\lnk.exe`},
				}, nil
			},
		}
		partial, err := srv.getInstalledAppsCachedWithErr(true)
		if err != nil || len(partial) != 1 || partial[0].Name != "RegistryApp" {
			t.Fatalf("expected partial registry app without hiding result, got apps=%+v err=%v", partial, err)
		}
		if srv.installedCacheValid {
			t.Fatalf("partial failed scan must not be marked as authoritative complete cache")
		}
		// Next non-forced call must retry and succeed with full list.
		full, err := srv.getInstalledAppsCachedWithErr(false)
		if err != nil || len(full) != 2 {
			t.Fatalf("expected follow-up non-forced call to retry and succeed, got apps=%+v err=%v", full, err)
		}

		// Cold total failure (0 apps + error) must surface error instead of empty success.
		srvTotalErr := &Server{
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				return nil, errors.New("scan completely failed")
			},
		}
		if apps, err := srvTotalErr.getInstalledAppsCachedWithErr(true); err == nil || len(apps) != 0 {
			t.Fatalf("expected error on cold empty failure, got apps=%+v err=%v", apps, err)
		}
	})

	t.Run("newer valid empty cache is not overwritten by older scan finishing late", func(t *testing.T) {
		pathEntered := make(chan struct{})
		releasePath := make(chan struct{})
		srv := &Server{
			coreAppsScanWaitTimeout: time.Second,
			scanInstalledAppPathsFn: func(string) ([]model.InstalledAppInfo, error) {
				close(pathEntered)
				<-releasePath
				return []model.InstalledAppInfo{{ID: "old", Name: "OldApp", ExecPath: `C:\Old\old.exe`, InstallDir: `C:\Old`}}, nil
			},
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				return []model.InstalledAppInfo{}, nil
			},
		}

		resCh := make(chan struct {
			apps     []model.InstalledAppInfo
			seq      uint64
			degraded bool
		}, 1)
		go func() {
			apps, seq, deg := srv.getInstalledAppsForCoreWithMeta()
			resCh <- struct {
				apps     []model.InstalledAppInfo
				seq      uint64
				degraded bool
			}{apps, seq, deg}
		}()
		<-pathEntered

		// Newer full scan succeeds with a valid empty list while older path scan is still running.
		if got, err := srv.getInstalledAppsCachedWithErr(true); err != nil || len(got) != 0 {
			close(releasePath)
			t.Fatalf("expected valid empty full scan, got apps=%+v err=%v", got, err)
		}

		// Releasing older path scan must NOT clobber the newer empty snapshot.
		close(releasePath)
		res := <-resCh
		if len(res.apps) != 0 || res.seq != 2 {
			t.Fatalf("expected waitCoreScanRun to keep newer valid empty snapshot (seq=2), got apps=%+v seq=%d degraded=%v", res.apps, res.seq, res.degraded)
		}

		// Subsequent core lookup must still observe the valid empty snapshot at seq=2.
		apps2, seq2, deg2 := srv.getInstalledAppsForCoreWithMeta()
		if len(apps2) != 0 || seq2 != 2 || deg2 {
			t.Fatalf("expected cached valid empty snapshot (seq=2, degraded=false), got apps=%+v seq=%d degraded=%v", apps2, seq2, deg2)
		}
	})

	t.Run("apps/bundles manual refresh propagates cold total error while passive load keeps catalog", func(t *testing.T) {
		dataDir := filepath.Join(t.TempDir(), "AppData", "Roaming", "HacBox")
		st, err := store.Open(dataDir)
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		srv := &Server{
			dataDir: dataDir,
			store:   st,
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				return nil, errors.New("registry and start menu unavailable")
			},
		}

		if _, err := srv.dispatch("apps/bundles", []byte(`{"refresh":true,"scope":"tun"}`)); err == nil {
			t.Fatalf("expected manual apps/bundles refresh to propagate cold total scan error")
		}
		res, err := srv.dispatch("apps/bundles", []byte(`{"refresh":false,"scope":"tun"}`))
		if err != nil {
			t.Fatalf("expected passive apps/bundles load to succeed with preset catalog, got err=%v", err)
		}
		if res == nil {
			t.Fatalf("expected non-nil bundle catalog on passive load")
		}
	})
}

func TestLateAppScanCatchupUpdatesWinBridgeAndRespectsStoppedCore(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("WinBridge bundle catch-up test is Windows-specific")
	}

	t.Run("late custom VS Code install dir automatically updates active WinBridge entries", func(t *testing.T) {
		dir := t.TempDir()
		codeExe := filepath.Join(dir, "Code.exe")
		dataDir := filepath.Join(t.TempDir(), "AppData", "Roaming", "HacBox")

		st, err := store.Open(dataDir)
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		_, err = st.UpdateSettings(func(cfg *model.AppSettings) {
			cfg.OutboundMode = "RULE"
			cfg.WinBridgeEnabled = true
			cfg.TunEnabled = false
			cfg.WinBridgeBundles = []string{"vscode"}
		})
		if err != nil {
			t.Fatalf("update settings: %v", err)
		}

		release := make(chan struct{})
		reconciled := make(chan bool, 1)
		srv := &Server{
			dataDir:                 dataDir,
			store:                   st,
			state:                   model.StateRunning,
			runtimeGen:              7,
			activeWinBridge:         true,
			coreAppsScanWaitTimeout: 50 * time.Millisecond,
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				<-release
				return []model.InstalledAppInfo{{Name: "Microsoft VS Code", ExecPath: codeExe, InstallDir: dir}}, nil
			},
			onLateScanReconcileHook: func(gen uint64, updated bool) {
				if gen == 7 {
					reconciled <- updated
				}
			},
		}

		// Simulate degraded start (cold scan times out -> initial entries lack custom dir).
		apps, appliedSeq, degraded := srv.getInstalledAppsForCoreWithMeta()
		if !degraded {
			close(release)
			t.Fatalf("expected degraded initial core lookup")
		}
		settings := st.Settings()
		initialEntries := srv.resolveWinBridgeEntriesWithInstalled(settings, apps)
		for _, e := range initialEntries {
			if e.MatchMode == model.MatchModeDirPrefix && e.Pattern == dir {
				close(release)
				t.Fatalf("did not expect custom dir before late scan finished")
			}
		}
		srv.activeWinBridgeEntries = initialEntries
		srv.registerLateAppScanCatchup(7, appliedSeq, 0)

		// Release scan and verify catch-up runs and observes the new dir entry.
		close(release)
		select {
		case <-reconciled:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for late-scan catch-up reconcile")
		}

		latestEntries := srv.resolveWinBridgeEntries(settings)
		foundDir := false
		for _, e := range latestEntries {
			if e.MatchMode == model.MatchModeDirPrefix && e.Pattern == dir {
				foundDir = true
				break
			}
		}
		if !foundDir {
			t.Fatalf("expected latest resolved WinBridge entries to include custom VS Code dir %q, got %+v", dir, latestEntries)
		}
	})

	t.Run("stopped core, suspend, or pending resume suppresses late-scan reconcile", func(t *testing.T) {
		dir := t.TempDir()
		codeExe := filepath.Join(dir, "Code.exe")
		dataDir := filepath.Join(t.TempDir(), "AppData", "Roaming", "HacBox")

		st, err := store.Open(dataDir)
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		_, _ = st.UpdateSettings(func(cfg *model.AppSettings) {
			cfg.OutboundMode = "RULE"
			cfg.WinBridgeEnabled = true
			cfg.WinBridgeBundles = []string{"vscode"}
		})

		release := make(chan struct{})
		reconciled := make(chan bool, 2)
		srv := &Server{
			dataDir:                 dataDir,
			store:                   st,
			state:                   model.StateRunning,
			runtimeGen:              10,
			activeWinBridge:         true,
			coreAppsScanWaitTimeout: 40 * time.Millisecond,
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				<-release
				return []model.InstalledAppInfo{{Name: "Microsoft VS Code", ExecPath: codeExe, InstallDir: dir}}, nil
			},
			onLateScanReconcileHook: func(_ uint64, updated bool) {
				reconciled <- updated
			},
		}

		_, appliedSeq, degraded := srv.getInstalledAppsForCoreWithMeta()
		if !degraded {
			close(release)
			t.Fatalf("expected degraded scan")
		}
		srv.registerLateAppScanCatchup(10, appliedSeq, 0)

		// Suspend/pending resume must suppress reconcile without altering power state or runtimeGen.
		srv.pendingResume = pendingResumeState{active: true, expectedGen: 10}
		close(release)
		select {
		case updated := <-reconciled:
			if updated {
				t.Fatalf("expected pendingResume to suppress late-scan reload")
			}
		case <-time.After(1 * time.Second):
			t.Fatal("expected reconcile callback during pendingResume")
		}
		if !srv.pendingResume.active || srv.runtimeGen != 10 {
			t.Fatalf("late scan must not disturb pendingResume or runtimeGen: pending=%v gen=%d", srv.pendingResume.active, srv.runtimeGen)
		}

		// Stopped core must also never be restarted by stale reconcile.
		srv.pendingResume = pendingResumeState{}
		srv.state = model.StateStopped
		srv.runtimeGen++
		srv.clearPendingAppScanCatchup()
		srv.reconcileLateAppScanForGen(10, 1)
		select {
		case updated := <-reconciled:
			if updated {
				t.Fatalf("stale-gen reconcile must never update or restart stopped core")
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("expected reconcile hook call")
		}
	})

	t.Run("warm cache failed refresh keeps catchup pending until subsequent retry succeeds", func(t *testing.T) {
		dir := t.TempDir()
		codeExe := filepath.Join(dir, "Code.exe")
		dataDir := filepath.Join(t.TempDir(), "AppData", "Roaming", "HacBox")

		st, err := store.Open(dataDir)
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		_, _ = st.UpdateSettings(func(cfg *model.AppSettings) {
			cfg.OutboundMode = "RULE"
			cfg.WinBridgeEnabled = true
			cfg.WinBridgeBundles = []string{"vscode"}
		})

		var calls atomic.Int32
		failStarted, failRelease, failDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
		reconciled := make(chan bool, 4)
		srv := &Server{
			dataDir:                 dataDir,
			store:                   st,
			state:                   model.StateRunning,
			runtimeGen:              21,
			activeWinBridge:         true,
			coreAppsScanWaitTimeout: 40 * time.Millisecond,
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				switch calls.Add(1) {
				case 1:
					return []model.InstalledAppInfo{{Name: "Earlier", ExecPath: `C:\Earlier\earlier.exe`}}, nil
				case 2:
					close(failStarted)
					<-failRelease
					return nil, errors.New("forced refresh timed out")
				default:
					return []model.InstalledAppInfo{{Name: "Microsoft VS Code", ExecPath: codeExe, InstallDir: dir}}, nil
				}
			},
			onLateScanReconcileHook: func(_ uint64, updated bool) {
				reconciled <- updated
			},
		}

		// Seed complete cache (seq=1), then overlap a failing forced refresh (seq=2).
		if got := srv.getInstalledAppsCached(true); len(got) != 1 {
			t.Fatalf("seed failed: %+v", got)
		}
		go func() {
			defer close(failDone)
			_ = srv.getInstalledAppsCached(true)
		}()
		<-failStarted

		apps, appliedSeq, degraded := srv.getInstalledAppsForCoreWithMeta()
		if !degraded || appliedSeq != 1 {
			close(failRelease)
			t.Fatalf("expected degraded warm reuse at seq=1, got degraded=%v seq=%d", degraded, appliedSeq)
		}
		srv.activeWinBridgeEntries = srv.resolveWinBridgeEntriesWithInstalled(st.Settings(), apps)
		srv.registerLateAppScanCatchup(21, appliedSeq, 0)

		// Fail seq=2: catchup MUST remain pending.
		close(failRelease)
		<-failDone
		srv.appsCacheMu.Lock()
		stillPending := srv.pendingCatchupRuntimeGen
		srv.appsCacheMu.Unlock()
		if stillPending != 21 {
			t.Fatalf("failed refresh must NOT clear pending catchup; got pendingCatchupRuntimeGen=%d", stillPending)
		}

		// Retry seq=3 succeeds -> must trigger reconcile with new VS Code dir.
		_ = srv.getInstalledAppsCached(true)
		select {
		case <-reconciled:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for catchup after warm retry succeeded")
		}
		latest := srv.resolveWinBridgeEntries(st.Settings())
		found := false
		for _, e := range latest {
			if e.MatchMode == model.MatchModeDirPrefix && e.Pattern == dir {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected custom VS Code dir after warm retry, got %+v", latest)
		}
	})

	t.Run("installedPathsCache strips redundant IconData while UI cache retains icons", func(t *testing.T) {
		srv := &Server{
			scanInstalledAppsFn: func(string) ([]model.InstalledAppInfo, error) {
				return []model.InstalledAppInfo{
					{
						ID:         "vscode",
						Name:       "Visual Studio Code",
						ExecPath:   `C:\Apps\VSCode\Code.exe`,
						InstallDir: `C:\Apps\VSCode`,
						IconData:   "data:image/png;base64,AAAA",
						Platform:   "windows",
					},
				}, nil
			},
		}

		uiApps := srv.getInstalledAppsCached(true)
		if len(uiApps) != 1 || uiApps[0].IconData == "" {
			t.Fatalf("expected UI cache to retain IconData, got %+v", uiApps)
		}

		srv.appsCacheMu.Lock()
		pathsCached := append([]model.InstalledAppInfo(nil), srv.installedPathsCache...)
		srv.appsCacheMu.Unlock()
		if len(pathsCached) != 1 || pathsCached[0].IconData != "" || pathsCached[0].InstallDir != `C:\Apps\VSCode` {
			t.Fatalf("expected installedPathsCache to strip IconData while preserving paths, got %+v", pathsCached)
		}

		coreApps := srv.getInstalledAppsForCore()
		if len(coreApps) != 1 || coreApps[0].IconData != "" || coreApps[0].ExecPath != `C:\Apps\VSCode\Code.exe` {
			t.Fatalf("expected getInstalledAppsForCore to return icon-free entries, got %+v", coreApps)
		}
	})
}
