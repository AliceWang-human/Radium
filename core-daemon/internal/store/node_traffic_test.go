package store

import (
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestNodeTrafficRefreshMergesHistoryAndLateDeltas(t *testing.T) {
	dir := t.TempDir()
	s := OpenTrafficStore(dir)
	now := time.Date(2026, 5, 1, 13, 0, 0, 0, time.Local)
	s.Record(now.AddDate(0, 0, -1), []model.AppTrafficDelta{{ProfileID: 1, ProxyDown: 50}})
	s.Record(now, []model.AppTrafficDelta{
		{ProfileID: 1, ProxyDown: 20},
		{ProfileID: 2, ProxyDown: 30},
		{ProfileID: 3, ProxyUp: 5},
	})
	s.RemapNodes(map[int64]int64{1: 2})
	s.RemapNodes(map[int64]int64{2: 4})
	s.Record(now, []model.AppTrafficDelta{{ProfileID: 1, ProxyUp: 8}})
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	s = OpenTrafficStore(dir)
	for period, down := range map[string]int64{"day": 50, "week": 100} {
		totals := s.Query(period, now)
		if len(totals.Nodes) != 2 || totals.Nodes[4].RxBytes != down || totals.Nodes[4].TxBytes != 8 ||
			totals.Nodes[3].TxBytes != 5 || totals.ProxyDown != down || totals.ProxyUp != 13 {
			t.Fatalf("%s: %+v", period, totals)
		}
	}
}

func TestNodeTrafficMatchesRangeAndReset(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 5, 1, 0, 5, 0, 0, time.Local)
	store := OpenTrafficStore(dir)
	for _, offset := range []int{0, 6, 7, 29, 30, 91} {
		store.Record(now.AddDate(0, 0, -offset), []model.AppTrafficDelta{
			{App: "browser", ProfileID: 1, ProxyDown: 100, ProxyUp: 10},
			{App: "browser", ProfileID: 2, ProxyDown: 20},
			{App: "browser", DirectDown: 999},
			{App: "mail", ProfileID: 1, ProxyUp: 5},
		})
	}
	if err := store.Flush(); err != nil {
		t.Fatal(err)
	}
	store = OpenTrafficStore(dir)
	for key, n := range map[string]int64{"day": 1, "week": 2, "month": 4} {
		stats := store.Query(key, now)
		if len(stats.Nodes) != 2 || stats.Nodes[1].TxBytes != n*15 || stats.Nodes[1].RxBytes != n*100 ||
			stats.Nodes[2].RxBytes != n*20 || stats.ProxyUp+stats.ProxyDown != n*135 || stats.DirectDown != n*999 {
			t.Fatalf("incorrect %s totals: %+v", key, stats.Nodes)
		}
	}
	if err := store.Reset(); err != nil {
		t.Fatal(err)
	}
	if got := OpenTrafficStore(dir).Query("month", now).Nodes; len(got) != 0 {
		t.Fatalf("node history survived reset: %+v", got)
	}
}
