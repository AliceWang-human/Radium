package rpc

import (
	"encoding/json"
	"fmt"
	"net"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func newIsolatedRPCServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if model.IsMacRelease() {
		if _, err := db.UpdateSettings(func(s *model.AppSettings) { s.SystemProxyEnabled = false }); err != nil {
			t.Fatal(err)
		}
	}
	return &Server{
		store:   db,
		engine:  engine.New(dir, t.TempDir()),
		state:   model.StateStopped,
		traffic: store.OpenTrafficStore(dir),
	}
}

func TestEffectiveSysProxyBypassIsolatesActiveProfile(t *testing.T) {
	s := newIsolatedRPCServer(t)
	inactive, err := s.store.SaveRoutingProfile(model.RoutingProfile{Name: "Campus"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.SaveRule(model.RoutingRule{
		ProfileID: inactive.ID,
		Enabled:   true,
		Name:      "Campus Direct",
		Domains:   "only-inactive.example, demo.example",
		Outbound:  "direct",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.SaveRule(model.RoutingRule{
		ProfileID: model.DefaultRoutingProfileID,
		Enabled:   true,
		Name:      "Default Direct",
		Domains:   "active-direct.example",
		Outbound:  "direct",
	}); err != nil {
		t.Fatal(err)
	}

	snap := s.stateSnapshot()
	if slices.Contains(snap.EffectiveSysProxyBypass, "only-inactive.example") ||
		slices.Contains(snap.EffectiveSysProxyBypass, "demo.example") {
		t.Fatalf("inactive profile domains leaked into effectiveSysProxyBypass: %v", snap.EffectiveSysProxyBypass)
	}
	if !slices.Contains(snap.EffectiveSysProxyBypass, "active-direct.example") {
		t.Fatalf("active profile direct domain missing from effectiveSysProxyBypass: %v", snap.EffectiveSysProxyBypass)
	}

	// GLOBAL mode must never emit rule-based OS bypass exceptions.
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) { st.OutboundMode = "GLOBAL" }); err != nil {
		t.Fatal(err)
	}
	globalSnap := s.stateSnapshot()
	if len(globalSnap.EffectiveSysProxyBypass) != 0 {
		t.Fatalf("GLOBAL mode must have empty effectiveSysProxyBypass, got %v", globalSnap.EffectiveSysProxyBypass)
	}
}

func TestSeparateTrafficResetPreservesPendingProfileTraffic(t *testing.T) {
	s := newIsolatedRPCServer(t)
	prof, err := s.store.SaveProfile(model.ProxyProfile{Name: "Demo"})
	if err != nil {
		t.Fatal(err)
	}
	s.accumulateProfileTraffic(prof.ID, 200, 300)
	if _, err := s.dispatch("traffic/reset", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := s.settleTrafficSnapshot(time.Now(), true, false); err != nil {
		t.Fatal(err)
	}
	got, ok := s.store.GetProfile(prof.ID)
	if !ok || got.TxBytes+got.RxBytes != 500 {
		t.Fatalf("history-only traffic/reset wiped pending profile traffic: got %d want 500", got.TxBytes+got.RxBytes)
	}

	// Atomic reset with includeProfiles clears profile counters too.
	s.accumulateProfileTraffic(prof.ID, 50, 50)
	if _, err := s.dispatch("traffic/reset", json.RawMessage(`{"includeProfiles":true}`)); err != nil {
		t.Fatal(err)
	}
	if err := s.settleTrafficSnapshot(time.Now(), true, false); err != nil {
		t.Fatal(err)
	}
	got2, _ := s.store.GetProfile(prof.ID)
	if got2.TxBytes+got2.RxBytes != 0 {
		t.Fatalf("includeProfiles reset did not clear profile traffic: got %d", got2.TxBytes+got2.RxBytes)
	}
}

func TestSystemProxyToggleRollsBackOnDriverFailure(t *testing.T) {
	s := newIsolatedRPCServer(t)
	called := false
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		enable:   func(string, int, []string, string) error { called = true; return fmt.Errorf("networksetup denied") },
	}
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.SystemProxyEnabled = false
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.engine.Start(`{"outbounds":[{"type":"direct","tag":"direct"}]}`); err != nil {
		t.Fatal(err)
	}
	defer s.engine.Stop()
	s.state = model.StateRunning
	// The stubbed driver sees a valid profile without opening a real listener.
	s.activeConfigJSON = fmt.Sprintf(`{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":%d}]}`, s.store.Settings().MixedPort)
	_, err := s.dispatch("settings/update", json.RawMessage(`{
		"settings":{"systemProxyEnabled":true},
		"fields":["systemProxyEnabled"]
	}`))
	if runtime.GOOS == "darwin" && !model.IsMacRelease() {
		if err != model.ErrLabSystemProxy || called {
			t.Fatalf("lab should reject the edit before the driver: %v", err)
		}
	} else if err == nil || !strings.Contains(err.Error(), "networksetup denied") {
		t.Fatalf("expected proxy failure, got %v", err)
	}
	if s.store.Settings().SystemProxyEnabled || s.activeSysProxy {
		t.Fatal("failed proxy toggle remained enabled")
	}
}

func TestCombinedPerAppModeAndListUpdateSurvivesCloudSync(t *testing.T) {
	s := newIsolatedRPCServer(t)
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.PerAppBypassMode = true
		st.PerAppDualInit = true
	}); err != nil {
		t.Fatal(err)
	}
	_, err := s.dispatch("settings/update", json.RawMessage(`{
		"settings": {
			"perAppBypassMode": false,
			"perAppEntries": [{"name": "new", "enabled": true, "pattern": "new.exe"}],
			"tunAppBundles": ["dev_tools"]
		},
		"fields": ["perAppBypassMode", "perAppEntries", "tunAppBundles"]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	got := s.store.Settings()
	payload := cloudsync.BuildPayload(got, nil, nil, nil, nil)
	merged := cloudsync.MergePayloadIntoSettings(got, &payload)
	if merged.PerAppBypassMode || len(merged.PerAppEntries) != 1 || len(merged.TunAppBundles) != 1 {
		t.Fatalf("combined mode+list update lost after cloudsync roundtrip: mode=%v entries=%v bundles=%v",
			merged.PerAppBypassMode, merged.PerAppEntries, merged.TunAppBundles)
	}
}

func TestRoutingProfileSwitchToMissingRuleSetKeepsLiveCoreRunning(t *testing.T) {
	s := newIsolatedRPCServer(t)
	s.rules = engine.NewRuleSetManager(t.TempDir(), "")
	_, err := s.store.SaveProfile(model.ProxyProfile{
		Name:     "Demo",
		Protocol: model.ProtocolSOCKS5,
		Config:   model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "198.51.100.10", ServerPort: 1080},
	})
	if err != nil {
		t.Fatal(err)
	}
	rp, err := s.store.SaveRoutingProfile(model.RoutingProfile{Name: "Work", DefaultOutbound: "direct"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.SaveRule(model.RoutingRule{
		ProfileID: rp.ID,
		Name:      "Office Proxy",
		Enabled:   true,
		RuleSets:  "office-missing",
		Outbound:  "proxy",
	}); err != nil {
		t.Fatal(err)
	}
	prevActive := s.store.Settings().ActiveRoutingProfileID
	s.state = model.StateRunning
	raw, _ := json.Marshal(map[string]string{"id": rp.ID})
	if _, err := s.dispatch("routingProfile/select", raw); err == nil {
		t.Fatal("expected routingProfile/select to reject profile with missing required rule-set")
	}
	if s.store.Settings().ActiveRoutingProfileID != prevActive {
		t.Fatalf("expected active profile rolled back to %q, got %q", prevActive, s.store.Settings().ActiveRoutingProfileID)
	}
	if s.state != model.StateRunning {
		t.Fatalf("expected running core preserved, got state=%s", s.state)
	}
}

func TestStartBeforeCommitPreservesConcurrentDuplicateAndTraffic(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		dataDir: dir,
		store:   db,
		engine:  engine.New(dir, t.TempDir()),
		rules:   engine.NewRuleSetManager(dir, ""),
		state:   model.StateStopped,
		stopCh:  make(chan struct{}),
		sysProxy: &sysProxyDriver{
			isActive: func() bool { return false },
			enable:   func(string, int, []string, string) error { return nil },
			disable:  func(string) error { return nil },
		},
	}

	grp, err := s.store.CreateGroup(model.ProxyGroup{Name: "Sub", Type: model.GroupManual})
	if err != nil {
		t.Fatal(err)
	}
	baseProf, err := s.store.SaveProfile(model.ProxyProfile{
		GroupID:  grp.ID,
		Name:     "Base",
		Protocol: model.ProtocolSOCKS5,
		Config:   model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "198.51.100.1", ServerPort: 1080},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Occupy a loopback TCP port so a custom node targeting that port passes CheckConfig
	// yet fails during actual sing-box startup.
	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Close()
	blockedPort := blocker.Addr().(*net.TCPAddr).Port
	blockedJSON := fmt.Sprintf(
		`{"inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":%d}],"outbounds":[{"type":"direct","tag":"direct"}]}`,
		blockedPort,
	)
	blockedProf, err := s.store.SaveProfile(model.ProxyProfile{
		GroupID:  grp.ID,
		Name:     "Blocked",
		Protocol: model.ProtocolCustom,
		Config:   model.ProxyConfig{Protocol: model.ProtocolCustom, RawSingBoxJson: blockedJSON},
	})
	if err != nil {
		t.Fatal(err)
	}
	goodProf, err := s.store.SaveProfile(model.ProxyProfile{
		GroupID:  grp.ID,
		Name:     "Good",
		Protocol: model.ProtocolSOCKS5,
		Config:   model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "198.51.100.2", ServerPort: 1080},
	})
	if err != nil {
		t.Fatal(err)
	}

	tmpPortLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mixedPort := tmpPortLn.Addr().(*net.TCPAddr).Port
	_ = tmpPortLn.Close()

	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.SelectedProfileId = baseProf.ID
		st.SelectedGroupId = baseProf.GroupID
		st.MixedPort = mixedPort
		st.SystemProxyEnabled = false
		st.TunEnabled = false
		st.WinBridgeEnabled = false
		st.PolicyGroupsEnabled = false
		st.AllowLan = false
		st.OutboundMode = "RULE"
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.startCoreLocked(); err != nil {
		t.Fatal(err)
	}
	defer s.engine.Stop()

	hasProfileName := func(st *store.Store, name string) bool {
		for _, rp := range st.RoutingProfiles() {
			if rp.Name == name {
				return true
			}
		}
		return false
	}

	// Phase 1: Late bind failure while trafficMu pauses reload right before traffic settlement.
	s.accumulateProfileTraffic(baseProf.ID, 200, 300)
	s.trafficMu.Lock()
	selectDone := make(chan error, 1)
	rawBlocked, _ := json.Marshal(map[string]int64{"profileId": blockedProf.ID})
	go func() {
		_, err := s.dispatch("profile/select", rawBlocked)
		selectDone <- err
	}()
	// The reload holds opMu until traffic settlement. Observe the same
	// published snapshot as a concurrent UI status request.
	waitStarting := func() time.Time {
		t.Helper()
		until := time.Now().Add(5 * time.Second)
		for s.lastStatus.Load().State != model.StateStarting {
			if time.Now().After(until) {
				s.trafficMu.Unlock()
				t.Fatalf("expected reload to publish StateStarting, got %s", s.lastStatus.Load().State)
			}
			time.Sleep(time.Millisecond)
		}
		return until
	}
	deadline := waitStarting()
	// Live store must NOT have been dirtied with the unstarted broken selection.
	if s.store.Settings().SelectedProfileId != baseProf.ID {
		s.trafficMu.Unlock()
		t.Fatalf("store was mutated before candidate core started: selected=%d", s.store.Settings().SelectedProfileId)
	}
	dupErrCh := make(chan error, 1)
	go func() {
		_, e := s.dispatch("routingProfile/duplicate", json.RawMessage(`{"sourceId":"default","name":"Keep on failure"}`))
		dupErrCh <- e
	}()
	for !hasProfileName(s.store, "Keep on failure") && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	s.trafficMu.Unlock()

	if err := <-selectDone; err == nil || !strings.Contains(err.Error(), "restored previous core") {
		t.Fatalf("expected late bind failure with previous core restored, got %v", err)
	}
	if err := <-dupErrCh; err != nil {
		t.Fatalf("concurrent duplicate failed: %v", err)
	}
	if !s.engine.IsRunning() || s.store.Settings().SelectedProfileId != baseProf.ID {
		t.Fatalf("expected previous core alive and selected=%d, got running=%v selected=%d", baseProf.ID, s.engine.IsRunning(), s.store.Settings().SelectedProfileId)
	}
	reopened, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !hasProfileName(reopened, "Keep on failure") {
		t.Fatal("concurrent routingProfile/duplicate vanished after late bind failure")
	}
	gotBase, _ := reopened.GetProfile(baseProf.ID)
	if gotBase.TxBytes+gotBase.RxBytes != 500 {
		t.Fatalf("expected 500 settled bytes preserved on disk after late bind failure, got %d", gotBase.TxBytes+gotBase.RxBytes)
	}

	// Phase 2: Successful switch with concurrent routingProfile/duplicate + pending traffic.
	s.accumulateProfileTraffic(baseProf.ID, 40, 60)
	s.trafficMu.Lock()
	okDone := make(chan error, 1)
	rawGood, _ := json.Marshal(map[string]int64{"profileId": goodProf.ID})
	go func() {
		_, err := s.dispatch("profile/select", rawGood)
		okDone <- err
	}()
	deadline = waitStarting()
	dupOkErrCh := make(chan error, 1)
	go func() {
		_, e := s.dispatch("routingProfile/duplicate", json.RawMessage(`{"sourceId":"default","name":"Keep on success"}`))
		dupOkErrCh <- e
	}()
	for !hasProfileName(s.store, "Keep on success") && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	s.trafficMu.Unlock()

	if err := <-okDone; err != nil {
		t.Fatalf("expected valid switch with concurrent duplicate to succeed via rebase, got %v", err)
	}
	if err := <-dupOkErrCh; err != nil {
		t.Fatalf("concurrent duplicate during success failed: %v", err)
	}
	reopened2, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reopened2.Settings().SelectedProfileId != goodProf.ID {
		t.Fatalf("expected selected=%d after rebase commit, got %d", goodProf.ID, reopened2.Settings().SelectedProfileId)
	}
	if !hasProfileName(reopened2, "Keep on success") || !hasProfileName(reopened2, "Keep on failure") {
		t.Fatal("expected both concurrent routingProfile/duplicate entries preserved on disk")
	}
	gotBase2, _ := reopened2.GetProfile(baseProf.ID)
	if gotBase2.TxBytes+gotBase2.RxBytes != 600 {
		t.Fatalf("expected cumulative 600 settled bytes preserved after successful switch, got %d", gotBase2.TxBytes+gotBase2.RxBytes)
	}
}
