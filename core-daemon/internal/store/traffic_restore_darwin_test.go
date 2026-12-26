package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacTrafficRestoreEndpointSwapAndArchive(t *testing.T) {
	profile := func(id int64, host, credential string) model.ProxyProfile {
		return model.ProxyProfile{ID: id, Name: "Same name", Protocol: model.ProtocolSOCKS5,
			Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: host, ServerPort: 1080, Password: credential}}
	}
	before := &persistedData{Profiles: []model.ProxyProfile{
		profile(1, "a.invalid", "a"), profile(2, "b.invalid", "b"),
		profile(3, "c.invalid", "old"), profile(4, "copy.invalid", "dup"),
		profile(5, "stable.invalid", "same"), profile(6, "a.invalid", "other"),
	}}
	after := &persistedData{Profiles: []model.ProxyProfile{
		profile(1, "B.invalid", "b"), profile(2, "a.invalid", "a"),
		profile(3, "c.invalid", "new"), profile(5, "stable.invalid", "same"),
		profile(7, "copy.invalid", "dup"), profile(8, "copy.invalid", "dup"),
		profile(9, "a.invalid", "other"),
	}}
	after.Profiles[1].Name = "Renamed"
	s := OpenTrafficStore(t.TempDir())
	now := time.Date(2026, 5, 12, 10, 30, 0, 0, time.Local)
	for _, offset := range []int{0, 1, 10} {
		for _, id := range []int64{1, 2, 3, 4, 5, 6, 99} {
			s.Record(now.AddDate(0, 0, -offset), []model.AppTrafficDelta{
				{ProfileID: id, App: "offline", ProxyDown: id, ProxyUp: 1, DirectDown: 10},
			})
		}
	}
	s.moveHistory(restoreMoves(restoreSources(before, after), s.data.DailyNodes))
	for period, n := range map[string]int64{"day": 1, "week": 2, "month": 3} {
		got := s.Query(period, now)
		want := map[int64]model.NodeTrafficTotal{
			1: {RxBytes: 2 * n, TxBytes: n}, 2: {RxBytes: n, TxBytes: n}, 5: {RxBytes: 5 * n, TxBytes: n},
			9: {RxBytes: 6 * n, TxBytes: n}, archivedNodeID: {RxBytes: 106 * n, TxBytes: 3 * n},
		}
		if !reflect.DeepEqual(got.Nodes, want) || got.ProxyDown != 120*n || got.ProxyUp != 7*n || got.DirectDown != 70*n {
			t.Fatalf("%s history lost or misattributed: %+v", period, got)
		}
	}
}

func TestMacTrafficRestoreCrashAndCommitFailure(t *testing.T) {
	for _, success := range []bool{false, true} {
		t.Run(map[bool]string{true: "commit", false: "rollback"}[success], func(t *testing.T) {
			st := openMacStore(t)
			if err := st.ImportBackupJSON(macV1Fixture); err != nil {
				t.Fatal(err)
			}
			ts := st.OpenTrafficStore()
			now := time.Now()
			ts.Record(now, []model.AppTrafficDelta{{ProfileID: 4, ProxyDown: 12345}})
			if err := ts.Flush(); err != nil {
				t.Fatal(err)
			}
			oldRaw, err := os.ReadFile(ts.filePath)
			if err != nil {
				t.Fatal(err)
			}
			view, commit := st.PrepareSubscription()
			if err := view.ImportBackupJSON(strings.ReplaceAll(macV1Fixture, "example.invalid", "other.invalid")); err != nil {
				t.Fatal(err)
			}
			var intent []byte
			failed := errors.New("failed configuration publication")
			err = ts.CommitRestore(view, func() error {
				var err error
				intent, err = os.ReadFile(ts.filePath)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Contains(intent, []byte("pendingRestore")) || bytes.Contains(intent, []byte(".invalid")) || bytes.Contains(intent, []byte("fake-node")) {
					t.Fatal("invalid traffic intent or endpoint data leaked")
				}
				if !success {
					return failed
				}
				return commit()
			})
			if (success && err != nil) || (!success && !errors.Is(err, failed)) {
				t.Fatal("unexpected commit result", err)
			}
			wantID := int64(4)
			if success {
				wantID = archivedNodeID
			}
			check := func(ts *TrafficStore) {
				t.Helper()
				got := ts.Query("day", now)
				if len(got.Nodes) != 1 || got.Nodes[wantID].RxBytes != 12345 || got.TotalBytes != 12345 {
					t.Fatalf("unexpected history %+v", got.Nodes)
				}
			}
			check(ts)
			check(OpenTrafficStore(filepath.Dir(ts.filePath)))
			raw, err := os.ReadFile(ts.filePath)
			if err != nil || (!success && !bytes.Equal(raw, oldRaw)) {
				t.Fatal("rollback changed history file", err)
			}
			exported, err := st.ExportBackupJSON()
			if err != nil || strings.Contains(exported, "trafficRestore") {
				t.Fatal("restore marker entered backup", err)
			}
			// Simulate termination after the intent was written and before it
			// could be compacted, on both sides of the configuration commit.
			if err := os.WriteFile(ts.filePath, intent, 0600); err != nil {
				t.Fatal(err)
			}
			reopened, err := Open(filepath.Dir(st.filePath))
			if err != nil {
				t.Fatal(err)
			}
			recovered := reopened.OpenTrafficStore()
			check(recovered)
			if err := recovered.Flush(); err != nil {
				t.Fatal(err)
			}
			check(reopened.OpenTrafficStore())
		})
	}
}

func TestMacTrafficRestorePrepareFailure(t *testing.T) {
	st := openMacStore(t)
	if err := st.ImportBackupJSON(macV1Fixture); err != nil {
		t.Fatal(err)
	}
	ts := st.OpenTrafficStore()
	now := time.Now()
	ts.Record(now, []model.AppTrafficDelta{{ProfileID: 4, ProxyDown: 120}})
	view, _ := st.PrepareSubscription()
	if err := view.ImportBackupJSON(strings.ReplaceAll(macV1Fixture, "example.invalid", "new.invalid")); err != nil {
		t.Fatal(err)
	}
	// Make publishing to the history path impossible, even as root.
	if err := os.Mkdir(ts.filePath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := ts.CommitRestore(view, func() error { t.Fatal("published after failed prepare"); return nil }); err == nil {
		t.Fatal("missing write error")
	}
	if got := ts.Query("day", now).Nodes[4].RxBytes; got != 120 {
		t.Fatalf("failed write moved %d", got)
	}
}

func TestMacTrafficRestoreLegacyHistoryWithNoMatchingProfile(t *testing.T) {
	st := openMacStore(t)
	now := time.Now()
	path := filepath.Join(filepath.Dir(st.filePath), "hacbox-traffic.json")
	raw := `{"version":1,"dailyNodes":{"` + formatDayKey(now) + `":{"4":{"txBytes":45},"0":{"rxBytes":5}}}}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	ts := st.OpenTrafficStore()
	view, commit := st.PrepareSubscription()
	if err := view.ImportBackupJSON(macV1Fixture); err != nil {
		t.Fatal(err)
	}
	if err := ts.CommitRestore(view, commit); err != nil {
		t.Fatal(err)
	}
	got := st.OpenTrafficStore().Query("day", now).Nodes
	if len(got) != 1 || got[archivedNodeID] != (model.NodeTrafficTotal{TxBytes: 45, RxBytes: 5}) {
		t.Fatalf("legacy rows merged into new profile: %+v", got)
	}
}

func TestMacTrafficRestoreArchivesChainWithReplacedTarget(t *testing.T) {
	before := &persistedData{Profiles: []model.ProxyProfile{
		{ID: 1, Protocol: model.ProtocolSOCKS5, Config: model.ProxyConfig{Server: "old.invalid", ServerPort: 1080}},
		{ID: 2, Protocol: model.ProtocolChain, Config: model.ProxyConfig{ChainHops: []string{"node:1"}}},
	}}
	after := clonePersistedData(*before)
	daily := map[string]map[int64]model.NodeTrafficTotal{"2026-01-01": {2: {TxBytes: 8}}}
	if moves := restoreMoves(restoreSources(before, &after), daily); len(moves) != 0 {
		t.Fatalf("unmodified chain should retain history: %v", moves)
	}
	after.Profiles[0].Config.Server = "new.invalid"
	if moves := restoreMoves(restoreSources(before, &after), daily); !reflect.DeepEqual(moves, map[int64]int64{2: archivedNodeID}) {
		t.Fatalf("same hop ID must not inherit a replaced endpoint: %v", moves)
	}
}

func TestMacTrafficRestoreRejectsDamagedHistory(t *testing.T) {
	st := openMacStore(t)
	path := filepath.Join(filepath.Dir(st.filePath), "hacbox-traffic.json")
	raw := []byte(`{"version":1,"dailyNodes":`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	ts := st.OpenTrafficStore()
	view, commit := st.PrepareSubscription()
	if err := view.ImportBackupJSON(macV1Fixture); err != nil {
		t.Fatal(err)
	}
	if err := ts.CommitRestore(view, commit); err == nil || len(st.Profiles()) != 0 {
		t.Fatal("restored over unverified history")
	}
	ts.Record(time.Now(), []model.AppTrafficDelta{{ProfileID: 4, ProxyUp: 5}})
	if err := ts.Flush(); err == nil {
		t.Fatal("overwrote damaged history")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, raw) {
		t.Fatal("damaged history changed", err)
	}
}
