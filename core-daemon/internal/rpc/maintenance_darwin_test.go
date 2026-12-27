package rpc

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestReviewSampleAcrossQuickRestartAndReset(t *testing.T) {
	now := time.Now()
	var sampler trafficSampler
	sample := func(tick int, id uint64, proxy, direct int64) model.CoreStatsSnapshot {
		return sampler.sample(now.Add(time.Duration(tick)*time.Second), model.CoreStatsSnapshot{
			Running: true, TrackerID: id, ProxyUplinkTotal: proxy, DirectDownlinkTotal: direct,
		})
	}
	a, b, c := sample(0, 10, 100, 80), sample(1, 10, 107, 82), sample(2, 11, 240, 20)
	if a.UplinkRate != 100 || b.UplinkRate != 7 || b.DownlinkRate != 2 || c.UplinkRate != 240 || c.DownlinkRate != 20 {
		t.Fatal(a, b, c)
	}
	sampler = trafficSampler{previous: c, at: now.Add(2 * time.Second)}
	if d := sample(3, 11, 249, 30); d.UplinkRate != 9 || d.DownlinkRate != 10 {
		t.Fatal(d)
	}
}

func TestReviewTrafficUsesActualNodeAndReattemptsDirtyWrites(t *testing.T) {
	s := trafficRestoreFixture(t, "192.0.2.1", "192.0.2.2")
	now := time.Now()
	s.recordTrafficLocked(now, []model.AppTrafficDelta{
		{App: "one", ProfileID: 2, ProxyUp: 31, ProxyDown: 43},
		{App: "one", ProfileID: 1, DirectUp: 9},
		{App: "unknown", ProxyDown: 10},
	}, nil)
	// Make the persistence destination unavailable without touching the store.
	target := filepath.Join(s.dataDir, "hacbox-traffic.json")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	query := s.queryTraffic("day", now)
	if query.PersistencePending || len(query.Nodes) != 1 || query.Nodes[2].TxBytes != 31 || query.ProxyDown != 53 || query.DirectUp != 9 {
		t.Fatal("query misattributed bytes")
	}
	if p, _ := s.store.GetProfile(2); p.TxBytes != 0 {
		t.Fatal("read triggered a profile write")
	}
	if s.flushTrafficWithin(3*time.Second) || !s.queryTraffic("day", now).PersistencePending {
		t.Fatal("history write failure not reported")
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if !s.flushTrafficWithin(3*time.Second) || s.queryTraffic("day", now).PersistencePending {
		t.Fatal("failed to retry pending data")
	}
	one, _ := s.store.GetProfile(1)
	two, _ := s.store.GetProfile(2)
	if one.TxBytes+one.RxBytes != 0 || two.TxBytes != 31 || two.RxBytes != 43 {
		t.Fatal("incorrect attribution after retry")
	}
	if got := s.store.OpenTrafficStore().Query("day", now); got.Nodes[2].RxBytes != 43 {
		t.Fatal("disk history mismatch")
	}
	if err := s.resetTrafficAll(false, true); err != nil {
		t.Fatal(err)
	}
	if got := s.queryTraffic("day", now); got.Nodes[2].RxBytes != 43 {
		t.Fatal("profile reset erased history")
	}
	s.recordTrafficLocked(now, []model.AppTrafficDelta{{ProfileID: 2, App: "one", ProxyDown: 7}}, nil)
	if err := s.resetTrafficAll(true, false); err != nil {
		t.Fatal(err)
	}
	if !s.flushTrafficWithin(3 * time.Second) {
		t.Fatal("flush failed")
	}
	two, _ = s.store.GetProfile(2)
	if two.RxBytes != 7 || len(s.queryTraffic("day", now).Nodes) != 0 {
		t.Fatal("separate reset lost a delta or restored a cleared record")
	}
}

func TestReviewSharedShutdownAndDiagnostics(t *testing.T) {
	s, _ := continuityServer(t)
	s.state = model.StateStopped
	s.opMu.Lock()
	report := s.ShutdownWithin(20 * time.Millisecond)
	s.opMu.Unlock()
	if code, label := report.Exit(); code != 75 || label != "core_shutdown_timeout" {
		t.Fatal(code, label)
	}
	complete := s.ShutdownWithin(3 * time.Second)
	if complete != (ShutdownReport{}) || s.ShutdownWithin(time.Second) != complete {
		t.Fatal(complete)
	}
	for _, tc := range []struct {
		r    ShutdownReport
		code int
	}{
		{ShutdownReport{TrafficPending: true}, 74},
		{ShutdownReport{RecoveryPending: true}, 70},
		{ShutdownReport{RecoveryPending: true, TrafficPending: true}, 70},
	} {
		if code, text := tc.r.Exit(); code != tc.code || text == "" {
			t.Fatal(code, text)
		}
	}
}

func TestReviewFailureRestoringProxyDoesNotSignalSuccess(t *testing.T) {
	if !model.IsMacRelease() {
		t.Skip("mac release only")
	}
	s, driver := continuityServer(t)
	s.state = model.StateStopped
	driver.active = true
	s.activeSysProxy = true
	s.sysProxy.disable = func(string) error { return errors.New("test preferences busy") }
	report := s.ShutdownWithin(4 * time.Second)
	if !report.RecoveryPending || !driver.active {
		t.Fatal("shutdown failed to surface retained system settings", report)
	}
	driver.active = false
}
