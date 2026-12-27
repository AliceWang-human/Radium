package store

import (
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"os"
	"testing"
	"time"
)

func auditItem(t *testing.T, s *Store, n string) model.ProxyProfile {
	t.Helper()
	p, e := s.SaveProfile(model.ProxyProfile{Name: n, GroupID: s.Groups()[0].ID, Protocol: model.ProtocolSOCKS5, Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "localhost", ServerPort: 4422}})
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func TestReviewV105A04Traffic(t *testing.T) {
	for _, timing := range []string{"before", "between", "after"} {
		t.Run(timing, func(t *testing.T) {
			dir := t.TempDir()
			s, e := Open(dir)
			if e != nil {
				t.Fatal(e)
			}
			ts := OpenTrafficStore(dir)
			now := time.Now()
			a := auditItem(t, s, "one")
			b := auditItem(t, s, "two")
			record := func(tx1, rx1, tx2, rx2 int64) {
				ts.Record(now, []model.AppTrafficDelta{{App: "first", ProfileID: a.ID, ProxyUp: tx1, ProxyDown: rx1}, {App: "second", ProfileID: b.ID, ProxyUp: tx2, ProxyDown: rx2}})
				m := map[int64][2]int64{}
				for id, pair := range map[int64][2]int64{a.ID: {tx1, rx1}, b.ID: {tx2, rx2}} {
					target := ts.CurrentNode(id)
					prev := m[target]
					m[target] = [2]int64{prev[0] + pair[0], prev[1] + pair[1]}
				}
				s.ProjectProfileTraffic(m)
				if e := s.FlushProfileTraffic(); e != nil {
					t.Fatal(e)
				}
			}
			record(10, 20, 100, 200)
			extra := func() { record(7, 13, 31, 47) }
			if timing == "before" {
				extra()
			}
			v, commit := s.PrepareSubscription()
			count, remap, _, e := v.DeduplicateProfiles(a.GroupID)
			if e != nil || count != 1 || remap[b.ID] != a.ID {
				t.Fatal("expected a single merge", e)
			}
			if timing == "between" {
				extra()
			}
			if e = commit(); e != nil {
				t.Fatal(e)
			}
			ts.RemapNodes(remap)
			if timing == "after" {
				extra()
			}
			if e = ts.Flush(); e != nil {
				t.Fatal(e)
			}
			s2, e := Open(dir)
			if e != nil {
				t.Fatal(e)
			}
			p, ok := s2.GetProfile(a.ID)
			if !ok {
				t.Fatal("missing kept node")
			}
			day := OpenTrafficStore(dir).Query("day", now)
			t.Logf("AUDIT A04 timing=%s profile=%d/%d history=%d/%d", timing, p.TxBytes, p.RxBytes, day.ProxyUp, day.ProxyDown)
			if day.ProxyUp != 148 || day.ProxyDown != 280 {
				t.Fatal("traffic history control")
			}
			if p.TxBytes != day.ProxyUp || p.RxBytes != day.ProxyDown {
				t.Error("projected bytes lost in deduplication")
			}
		})
	}
}
func TestReviewV105A06ProbeRollback(t *testing.T) {
	for _, path := range []string{"ok", "save_error"} {
		t.Run(path, func(t *testing.T) {
			s, e := Open(t.TempDir())
			if e != nil {
				t.Fatal(e)
			}
			p := auditItem(t, s, "node")
			s.BeginProbe([]int64{p.ID}, "running")
			if _, ok := s.RecordProbe(p, 19, "running", ""); !ok {
				t.Fatal("setup failed")
			}
			if path == "save_error" {
				if e = os.Rename(s.filePath, s.filePath+".before"); e != nil {
					t.Fatal(e)
				}
				if e = os.Mkdir(s.filePath, 0700); e != nil {
					t.Fatal(e)
				}
			}
			e = s.ClearGroupLatencies(p.GroupID)
			if (e != nil) != (path == "save_error") {
				t.Fatal("unexpected scenario", e)
			}
			got, _ := s.GetProfile(p.ID)
			owner := len(s.ProbeTargets([]int64{p.ID}, "running")) == 1
			t.Logf("AUDIT A06 path=%s latency=%d owner=%t", path, got.LatencyMs, owner)
			if e != nil && (!owner || got.LatencyMs != 19) {
				t.Error("failed clear only rolled back data")
			}
			if e == nil && (owner || got.LatencyMs != -1) {
				t.Error("successful clear did not clear all fields")
			}
		})
	}
}

func failNextSave(t *testing.T, s *Store) func() {
	t.Helper()
	if err := os.Rename(s.filePath, s.filePath+".before"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(s.filePath, 0700); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.Remove(s.filePath); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(s.filePath+".before", s.filePath); err != nil {
			t.Fatal(err)
		}
	}
}
func TestReviewV105A01SuspendRestart(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.CreateGroup(model.ProxyGroup{Name: "local", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: "https://example.invalid/fixture"})
	if err != nil {
		t.Fatal(err)
	}
	groups := []model.PolicyGroup{
		{Tag: "parent", Type: "selector", MemberRefs: []string{"pg:child"}},
		{Tag: "child", Type: "selector", MemberRefs: []string{"direct"}},
		{Tag: "irrelevant", Type: "selector", MemberRefs: []string{"direct"}},
	}
	if err = s.ReplaceSubscriptionFullConfig(g.ID, groups, []model.RoutingRule{{Name: "provider", Outbound: "direct"}}, ""); err != nil {
		t.Fatal(err)
	}
	rule, err := s.SaveRule(model.RoutingRule{OriginGroupId: g.ID, Name: "preserve", Domains: "example.invalid", Enabled: true, Outbound: "pg:parent"})
	if err != nil {
		t.Fatal(err)
	}
	pg, err := s.SavePolicyGroup(model.PolicyGroup{OriginGroupId: g.ID, Tag: "manual", Type: "selector", MemberRefs: []string{"direct"}})
	if err != nil {
		t.Fatal(err)
	}
	g.ImportMode = "NODES_ONLY"
	restore := failNextSave(t, s)
	if _, err = s.UpdateGroup(g); err == nil {
		t.Fatal("expected rollback on disk failure")
	}
	restore()
	old, _ := s.GetGroup(g.ID)
	if old.ImportMode != "FULL_CONFIG" || len(s.EffectiveRulesForSub(g.ID)) != 2 {
		t.Fatal("failed downgrade did not roll back")
	}
	if _, err = s.UpdateGroup(g); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, owned := s.EffectivePolicyGroupsForSub(g.ID); owned {
		t.Fatal("dormant groups activated")
	}
	for _, r := range s.EffectiveRulesForSub(g.ID) {
		if r.OriginGroupId == g.ID {
			t.Fatal("dormant rule activated")
		}
	}
	for _, p := range s.AllEffectivePolicyGroups() {
		if p.OriginGroupId == g.ID {
			t.Fatal("dormant group globally visible")
		}
	}
	g.ImportMode = "FULL_CONFIG"
	if _, err = s.UpdateGroup(g); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	rr := s.EffectiveRulesForSub(g.ID)
	if len(rr) != 1 || rr[0].ID != rule.ID || rr[0].Name != rule.Name || rr[0].Domains != rule.Domains || rr[0].Outbound != rule.Outbound || !rr[0].UserManaged {
		t.Fatal("custom rule lost")
	}
	saved, own := s.EffectivePolicyGroupsForSub(g.ID)
	tags := map[string]bool{}
	for _, p := range saved {
		tags[p.Tag] = true
		if p.Tag == "manual" && (pg.Tag != p.Tag || !p.UserManaged) {
			t.Fatal("custom group lost")
		}
	}
	if !own || len(saved) != 3 || !tags["child"] || !tags["parent"] || !tags["manual"] {
		t.Fatalf("policy graph lost %v", tags)
	}
}

func TestReviewV105A04MultipleSourcesRollback(t *testing.T) {
	dir := t.TempDir()
	s, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	a := auditItem(t, s, "a")
	b := auditItem(t, s, "b")
	c := auditItem(t, s, "c")
	s.ProjectProfileTraffic(map[int64][2]int64{a.ID: {10, 20}, b.ID: {80, 160}, c.ID: {20, 40}})
	for run := 0; run < 2; run++ {
		v, commit := s.PrepareSubscription()
		count, m, _, err := v.DeduplicateProfiles(a.GroupID)
		if err != nil || count != 2 || m[b.ID] != a.ID || m[c.ID] != a.ID {
			t.Fatal("expected two merges", err)
		}
		if run == 0 {
			s.ProjectProfileTraffic(map[int64][2]int64{a.ID: {7, 14}, b.ID: {30, 60}, c.ID: {1, 2}})
			restore := failNextSave(t, s)
			if err := commit(); err == nil {
				t.Fatal("failed disk write accepted")
			}
			restore()
			if len(s.Profiles()) != 3 {
				t.Fatal("partial publication")
			}
			continue
		}
		if err := commit(); err != nil {
			t.Fatal(err)
		}
	}
	s, e = Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	p, ok := s.GetProfile(a.ID)
	if !ok || len(s.Profiles()) != 1 || p.TxBytes != 148 || p.RxBytes != 296 {
		t.Fatalf("missing or duplicate deltas %d/%d", p.TxBytes, p.RxBytes)
	}
}
