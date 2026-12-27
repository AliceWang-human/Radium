package rpc

import (
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func trafficRestoreFixture(t *testing.T, hosts ...string) *Server {
	t.Helper()
	s := backupTestServer(t)
	s.traffic = s.store.OpenTrafficStore()
	for _, host := range hosts {
		cfg := model.DefaultProxyConfig()
		cfg.Protocol, cfg.Server, cfg.ServerPort = model.ProtocolSOCKS5, host, 1080
		if _, err := s.store.SaveProfile(model.ProxyProfile{
			Name: "Same label", GroupID: 1, Protocol: cfg.Protocol, Config: cfg,
		}); err != nil {
			t.Fatal(err)
		}
	}
	_, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.OutboundMode = "GLOBAL"
		st.SelectedGroupId = 1
		st.SelectedProfileId = 1
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMacTrafficRestoreFileDoesNotRecycleNodeHistory(t *testing.T) {
	s := trafficRestoreFixture(t, "192.0.2.3")
	other := trafficRestoreFixture(t, "192.0.2.4")
	now := time.Now()
	s.traffic.Record(now, []model.AppTrafficDelta{{ProfileID: 1, App: "offline", ProxyDown: 12345}})
	s.traffic.RemapNodes(map[int64]int64{2: 1})
	s.accumulateProfileTraffic(1, 100, 200)
	params := testBackupPreview(t, s, testBackupExport(t, other))
	if got := s.traffic.Query("day", now).Nodes[1].RxBytes; got != 12345 {
		t.Fatal("preview moved history")
	}
	if _, err := testBackupCall(s, "backup/import", params); err != nil {
		t.Fatal(err)
	}
	// The real collector now drains under trafficMu. A delayed writer must
	// have no pre-restore deltas to apply to the newly assigned profile.
	if len(s.pendingProfileTraffic) != 0 {
		t.Fatal("pre-restore samples were left in the collector")
	}
	if !s.flushTrafficWithin(2 * time.Second) {
		t.Fatal("late persistence did not settle")
	}
	if err := s.settleTrafficSnapshot(now, true, true); err != nil {
		t.Fatal(err)
	}
	p, ok := s.store.GetProfile(1)
	if !ok || p.Config.Server != "192.0.2.4" || p.TxBytes != 0 || p.RxBytes != 0 {
		t.Fatal("old cumulative traffic reached restored endpoint")
	}
	for _, ts := range []*store.TrafficStore{s.traffic, store.OpenTrafficStore(s.dataDir)} {
		stats := ts.Query("day", now)
		if len(stats.Nodes) != 1 || stats.Nodes[0].RxBytes != 12345 || stats.TotalBytes != 12345 {
			t.Fatalf("wanted archived history: %+v", stats.Nodes)
		}
	}
	s.traffic.Record(now, []model.AppTrafficDelta{{ProfileID: 1, ProxyDown: 10}, {ProfileID: 2, ProxyUp: 31}})
	got := s.traffic.Query("day", now)
	if got.Nodes[1].RxBytes != 10 || got.Nodes[2].TxBytes != 31 || got.Nodes[0].RxBytes != 12345 || got.TotalBytes != 12386 {
		t.Fatalf("new session used stale aliases: %+v", got.Nodes)
	}
}

func TestMacTrafficRestoreWebDAVFollowsEndpoint(t *testing.T) {
	s := trafficRestoreFixture(t, "192.0.2.3")
	other := trafficRestoreFixture(t, "192.0.2.4", "192.0.2.3")
	now := time.Now()
	s.traffic.Record(now, []model.AppTrafficDelta{{ProfileID: 1, ProxyUp: 42}})
	if err := s.store.AddProfileTraffic(1, 31, 42); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpdateProfileLatency(1, 27); err != nil {
		t.Fatal(err)
	}
	if err := other.store.UpdateProfileLatency(1, 8); err != nil {
		t.Fatal(err)
	}
	ss := other.store.Snapshot()
	payload := cloudsync.BuildPayload(ss.Settings, ss.Groups, ss.Profiles, ss.Rules, nil, ss.PolicyGroups)
	payload.RoutingProfiles = ss.RoutingProfiles
	raw, err := cloudsync.EncodeEnvelope(payload, ss.Settings.SyncEncryptionPassword)
	if err != nil {
		t.Fatal(err)
	}
	view, commit := s.store.PrepareSubscription()
	resp, err := s.processMacRemoteBackup(raw, view, commit, false, "")
	if err != nil {
		t.Fatal(err)
	}
	ticket := resp.(*cloudsync.RemoteMeta).Token
	view, commit = s.store.PrepareSubscription()
	if _, err := s.processMacRemoteBackup(raw, view, commit, true, ticket); err != nil {
		t.Fatal(err)
	}
	got := s.traffic.Query("day", now)
	if len(got.Nodes) != 1 || got.Nodes[2].TxBytes != 42 || got.TotalBytes != 42 {
		t.Fatalf("wrong remote attribution: %+v", got.Nodes)
	}
	st := s.store.Settings()
	if st.SelectedProfileId != 2 || st.LastProfileByGroup[1] != 2 {
		t.Errorf("lost selection after renumbering, selected %d", st.SelectedProfileId)
	}
	p, ok := s.store.GetProfile(2)
	if !ok || p.TxBytes != 31 || p.RxBytes != 42 || p.LatencyMs != 27 {
		t.Errorf("wrong node counters after renumbering, got %d/%d/%d", p.TxBytes, p.RxBytes, p.LatencyMs)
	}
}
