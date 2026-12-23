package engine

import (
	"sync/atomic"
	"testing"
)

// M6: one combined drain must return both app and domain deltas, record
// each active connection exactly once, and leave nothing for a second
// drain. The old paired drains scanned active twice, with the second scan
// always finding zero.
func TestDrainTrafficDeltasSingleScan(t *testing.T) {
	tr := NewTrafficTracker()
	mk := func(id, domain, process string, direct bool, up, down int64) {
		e := &trackedConnection{
			id:          id,
			domain:      domain,
			processName: process,
			isDirect:    direct,
			upload:      new(atomic.Int64),
			download:    new(atomic.Int64),
		}
		e.upload.Store(up)
		e.download.Store(down)
		if !tr.addEntry(e) {
			t.Fatalf("addEntry %s rejected", id)
		}
	}
	mk("1", "www.example.com", "Codex", false, 100, 200)
	mk("2", "api.example.com", "Codex", false, 10, 20)
	mk("3", "cdn.other.org", "Safari", true, 5, 7)

	app, dom := tr.DrainTrafficDeltas()
	if len(app) != 2 {
		t.Fatalf("app deltas=%v want 2 buckets", app)
	}
	byApp := map[string][4]int64{}
	for _, d := range app {
		byApp[d.App] = [4]int64{d.ProxyUp, d.ProxyDown, d.DirectUp, d.DirectDown}
	}
	if got := byApp["Codex"]; got != [4]int64{110, 220, 0, 0} {
		t.Fatalf("Codex delta=%v want [110 220 0 0]", got)
	}
	if got := byApp["Safari"]; got != [4]int64{0, 0, 5, 7} {
		t.Fatalf("Safari delta=%v want [0 0 5 7]", got)
	}
	if len(dom) != 2 {
		t.Fatalf("domain deltas=%v want 2 buckets", dom)
	}
	byDom := map[string][4]int64{}
	for _, d := range dom {
		byDom[d.Domain] = [4]int64{d.ProxyUp, d.ProxyDown, d.DirectUp, d.DirectDown}
	}
	if got := byDom["example.com"]; got != [4]int64{110, 220, 0, 0} {
		t.Fatalf("example.com delta=%v want [110 220 0 0]", got)
	}
	if got := byDom["other.org"]; got != [4]int64{0, 0, 5, 7} {
		t.Fatalf("other.org delta=%v want [0 0 5 7]", got)
	}

	// Nothing new: second drain is empty, and the single-map drains agree.
	app, dom = tr.DrainTrafficDeltas()
	if len(app) != 0 || len(dom) != 0 {
		t.Fatalf("second drain app=%v dom=%v want empty", app, dom)
	}

	// Incremental traffic after a drain is reported once, not replayed.
	tr.active["1"].upload.Add(3)
	app, dom = tr.DrainTrafficDeltas()
	if len(app) != 1 || app[0].ProxyUp != 3 || len(dom) != 1 || dom[0].ProxyUp != 3 {
		t.Fatalf("incremental drain app=%v dom=%v want single +3", app, dom)
	}
}

func TestTrafficTrackerListResolvesSelectorWithoutLosingTag(t *testing.T) {
	for _, tc := range []struct {
		tag            string
		resolved, want bool
	}{
		{"proxy", true, true}, {"proxy", false, false}, {"DiReCt", false, true},
	} {
		tr := NewTrafficTracker()
		e := &trackedConnection{id: "id", outbound: tc.tag, isDirect: tc.resolved, upload: new(atomic.Int64), download: new(atomic.Int64)}
		if !tr.addEntry(e) {
			t.Fatal("entry rejected")
		}
		rows := tr.Connections()
		if len(rows) != 1 || rows[0].Direct != tc.want || rows[0].Outbound != tc.tag {
			t.Fatalf("mismatched route for %+v: %+v", tc, rows)
		}
	}
}
