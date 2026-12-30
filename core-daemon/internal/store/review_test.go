package store

import (
	"errors"
	"reflect"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestReviewProbeOwnershipAndCleanup(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.SaveProfile(model.ProxyProfile{Name: "Visible", Config: model.ProxyConfig{Server: "visible.example"}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.SaveProfile(model.ProxyProfile{Name: "Hidden", GroupID: a.GroupID})
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.SaveProfile(model.ProxyProfile{Name: "Invalid", GroupID: a.GroupID})
	if err != nil {
		t.Fatal(err)
	}
	s.BeginProbe([]int64{a.ID}, "old")
	s.BeginProbe([]int64{a.ID, b.ID, c.ID}, "new")
	if _, ok := s.RecordProbe(a, 39, "new", ""); !ok {
		t.Fatal("fresh")
	}
	if _, ok := s.RecordProbe(a, 1, "old", ""); ok {
		t.Fatal("stale probe")
	}
	s.AddProfileTraffic(a.ID, 50, 75)
	a.Name = "Edited"
	a, err = s.SaveProfile(a)
	if err != nil || a.LatencyMs != 39 || a.TxBytes != 50 || a.RxBytes != 75 {
		t.Fatalf("edit reset counters %v", err)
	}
	if m, ok := s.RecordProbe(a, 0, "new", "timeout"); !ok || m.LastSuccess != 39 {
		t.Fatal("last success lost")
	}
	s.RecordProbe(b, 0, "new", "timeout")
	s.RecordProbe(c, 0, "new", "configuration")
	v, _ := s.PrepareSubscription()
	if _, err := v.DeleteTimedOutProfiles(a.GroupID, []int64{a.ID, c.ID}, "new"); err == nil || len(v.Profiles()) != 3 {
		t.Fatal("invalid result allowed")
	}
	v, commit := s.PrepareSubscription()
	if n, err := v.DeleteTimedOutProfiles(a.GroupID, []int64{a.ID}, "new"); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	s.BeginProbe([]int64{a.ID}, "next")
	if !errors.Is(commit(), ErrStagedRevisionConflict) {
		t.Fatal("race lost")
	}
	s.RecordProbe(a, 0, "next", "timeout")
	v, commit = s.PrepareSubscription()
	if n, err := v.DeleteTimedOutProfiles(a.GroupID, []int64{a.ID}, "next"); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	undo := v.UndoFor("timeouts")
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.GetProfile(b.ID); !ok || len(s.Profiles()) != 2 {
		t.Fatal("hidden node deleted")
	}
	v, commit = s.PrepareSubscription()
	if err := v.RestoreUndo(undo); err != nil {
		t.Fatal(err)
	}
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	a, ok := s.GetProfile(a.ID)
	if !ok || a.TxBytes != 50 || len(s.Profiles()) != 3 {
		t.Fatal("undo failed")
	}
	if _, ok := s.RecordProbe(a, 10, "next", ""); ok {
		t.Fatal("undo reactivated deleted probe")
	}
	if _, ok := s.RecordProbe(b, 12, "new", ""); !ok {
		t.Fatal("unrelated probe cancelled")
	}
	v, _ = s.PrepareSubscription()
	if v.RestoreUndo(undo) == nil {
		t.Fatal("stale undo")
	}
	prior := a
	a.Config.Server = "changed.example"
	edited, err := s.SaveProfile(a)
	if err != nil || edited.LatencyMs != -1 || edited.Measurement.Run != "" {
		t.Fatal("old endpoint result reused")
	}
	if _, ok := s.RecordProbe(prior, 20, "next", ""); ok {
		t.Fatal("result from replaced endpoint")
	}
}

func TestReviewLocalOwnership(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	grp, err := s.CreateGroup(model.ProxyGroup{Name: "Plan", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.UpdateSettings(func(st *model.AppSettings) { st.SelectedGroupId = grp.ID }); err != nil {
		t.Fatal(err)
	}
	v, _ := s.PrepareSubscription()
	for _, id := range []int64{0, grp.ID} {
		target, err := v.ManualTarget(id, "")
		g, ok := v.GetGroup(target)
		if err != nil || !ok || g.Type != model.GroupManual || target == grp.ID {
			t.Fatal("manual destination", target, err)
		}
	}
	p, err := s.SavePolicyGroup(model.PolicyGroup{Tag: "mine", OriginGroupId: grp.ID, MemberRefs: []string{"direct"}, Selected: "direct"})
	if err != nil || !p.UserManaged {
		t.Fatal("lost ownership", err)
	}
	if err := s.ReplaceSubscriptionFullConfig(grp.ID, []model.PolicyGroup{{Tag: "remote", MemberRefs: []string{"direct"}}}, nil, ""); err != nil {
		t.Fatal(err)
	}
	before := s.PolicyGroups()
	found := false
	for _, item := range before {
		if item.ID == p.ID && item.UserManaged && item.Tag == p.Tag {
			found = true
		}
	}
	if !found {
		t.Fatal("manual group removed")
	}
	if err := s.ReplaceSubscriptionFullConfig(grp.ID, []model.PolicyGroup{{Tag: "mine"}}, nil, ""); err == nil || !reflect.DeepEqual(before, s.PolicyGroups()) {
		t.Fatal("name collision overwrote group")
	}
}

func TestReviewDefaultUndo(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SaveRule(model.RoutingRule{Name: "manual", Enabled: true, Domains: "example.test", Outbound: "direct", ProfileID: model.DefaultRoutingProfileID}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.SavePolicyGroup(model.PolicyGroup{Tag: "mine", MemberRefs: []string{"direct"}}); err != nil {
		t.Fatal(err)
	}
	before := s.Snapshot()
	for _, kind := range []string{"rules", "policies"} {
		v, commit := s.PrepareSubscription()
		if kind == "rules" {
			if _, err := v.ResetDefaultRules(model.DefaultRoutingProfileID); err != nil {
				t.Fatal(err)
			}
		} else {
			v, commit = s.PrepareDefaultPolicyGroups("EN")
		}
		undo := v.UndoFor(kind)
		if err := commit(); err != nil {
			t.Fatal(err)
		}
		v, commit = s.PrepareSubscription()
		if err := v.RestoreUndo(undo); err != nil {
			t.Fatal(err)
		}
		if err := commit(); err != nil {
			t.Fatal(err)
		}
		after := s.Snapshot()
		if !reflect.DeepEqual(before.Rules, after.Rules) || !reflect.DeepEqual(before.PolicyGroups, after.PolicyGroups) {
			t.Fatal(kind, "undo failed")
		}
	}
}

func TestReviewStagedProbeChangeAndRollback(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.SaveProfile(model.ProxyProfile{Name: "A", Config: model.ProxyConfig{Server: "a.example"}})
	if err != nil {
		t.Fatal(err)
	}
	s.BeginProbe([]int64{p.ID, 9999, -1}, "first")
	if len(s.probeRuns) != 1 {
		t.Error("nonexistent probe targets were retained")
	}
	change := func(next model.ProxyProfile) func() error {
		view, commit := s.PrepareSubscription()
		if _, err := view.SaveProfile(next); err != nil {
			t.Fatal(err)
		}
		return commit
	}
	edited := p
	edited.Config.Server = "b.example"
	failed := change(edited)
	if _, err := s.UpdateSettings(func(st *model.AppSettings) { st.LightweightDelaySec = 99 }); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(failed(), ErrStagedRevisionConflict) {
		t.Fatal("stale edit succeeded")
	}
	if _, ok := s.RecordProbe(p, 31, "first", ""); !ok {
		t.Fatal("rolled back edit cancelled probe")
	}
	if err := change(edited)(); err != nil {
		t.Fatal(err)
	}
	if err := change(p)(); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.RecordProbe(p, 4, "first", ""); ok {
		t.Error("delayed result revived after changing back")
	}
	rename := p
	rename.Name = "A2"
	commit := change(rename)
	s.BeginProbe([]int64{p.ID}, "new")
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.RecordProbe(p, 6, "new", ""); !ok {
		t.Error("rename cancelled live probe")
	}
}

func TestReviewSubscriptionCountersFollowVerifiedEndpointsOnly(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	group := s.Groups()[0].ID
	makeNode := func(name, host string) model.ProxyProfile {
		return model.ProxyProfile{Name: name, Protocol: model.ProtocolHTTP, Config: model.ProxyConfig{Protocol: model.ProtocolHTTP, Server: host, ServerPort: 4040, SourceName: name}}
	}
	input := []model.ProxyProfile{makeNode("A", "one.example"), makeNode("B", "two.example"), makeNode("C", "three.example")}
	orig, err := s.AddProfiles(group, input)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range orig {
		if err = s.AddProfileTraffic(p.ID, 3, 10); err != nil {
			t.Fatal(err)
		}
		s.SetProfileLatencyMemory(p.ID, 80)
	}
	view, commit := s.PrepareSubscription()
	next := []model.ProxyProfile{makeNode("B", "changed.example"), makeNode("Other", "one.example"), input[2]}
	next[2].Config.Username = "different"
	added, moves, err := view.ReplaceGroupProfilesWithRemap(group, next)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(moves, map[int64]int64{orig[0].ID: added[1].ID}) {
		t.Error("name or account alone moved history", moves)
	}
	if err = s.AddProfileTraffic(orig[0].ID, 2, 6); err != nil {
		t.Fatal(err)
	}
	s.SetProfileLatencyMemory(orig[0].ID, 44)
	if err = commit(); err != nil {
		t.Fatal(err)
	}
	for idx, p := range added {
		got, ok := s.GetProfile(p.ID)
		if !ok {
			t.Fatal("missing profile")
		}
		if idx == 1 {
			if got.TxBytes != 5 || got.RxBytes != 16 || got.LatencyMs != 44 {
				t.Errorf("lost counters %d/%d and probe %d", got.TxBytes, got.RxBytes, got.LatencyMs)
			}
		} else if got.TxBytes != 0 || got.RxBytes != 0 || got.LatencyMs != -1 {
			t.Errorf("metrics leaked to row %d", idx)
		}
	}
}

func TestReviewSubscriptionIdentityTiers(t *testing.T) {
	row := func(id int64, name, provider, account, host string) model.ProxyProfile {
		return model.ProxyProfile{ID: id, Name: name, Protocol: model.ProtocolHTTP, Config: model.ProxyConfig{
			Protocol: model.ProtocolHTTP, SourceProvider: provider, SourceName: name, Username: account, Server: host, ServerPort: 8080,
		}}
	}
	old := []model.ProxyProfile{row(1, "Seat1", "A", "first", "same"), row(2, "Seat2", "A", "second", "same"),
		row(3, "Seat1", "B", "first", "same"), row(4, "Rotated", "A", "third", "old"), row(5, "Legacy", "", "fourth", "legacy"),
		row(6, "Shared", "A", "fifth", "pool"), row(7, "Shared", "A", "fifth", "pool"), row(8, "Different", "C", "first", "same")}
	next := []model.ProxyProfile{row(11, "Seat2", "A", "first", "same"), row(12, "Seat3", "A", "second", "same"),
		row(13, "Seat1", "B", "first", "same"), row(14, "Rotated", "A", "third", "new"), row(15, "New", "A", "fourth", "legacy"),
		row(16, "Shifted", "A", "fifth", "pool"), row(17, "Other", "A", "fifth", "pool"), row(18, "Different", "D", "first", "same")}
	got := BuildProfileIDRemap(old, next)
	if !reflect.DeepEqual(got, map[int64]int64{1: 11, 2: 12, 3: 13, 4: 14, 5: 15}) {
		t.Fatalf("identity migration: %v", got)
	}
	if got := BuildProfileIDRemap([]model.ProxyProfile{old[5], old[6]}, []model.ProxyProfile{
		row(19, "Shared", "A", "fifth", "pool"), row(20, "Shared", "A", "fifth", "pool"),
	}); !reflect.DeepEqual(got, map[int64]int64{6: 19, 7: 20}) {
		t.Fatalf("duplicate order: %v", got)
	}
}

func TestReviewStagedPolicyAndUndoIsolation(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SavePolicyGroup(model.PolicyGroup{Tag: "manual", MemberRefs: []string{"direct"}}); err != nil {
		t.Fatal(err)
	}
	start := s.ConfigRevision()
	candidate, _ := s.PrepareDefaultPolicyGroups("EN")
	if !candidate.staged {
		t.Fatal("template is not staged")
	}
	if _, err = candidate.SavePolicyGroup(model.PolicyGroup{Tag: "preview", MemberRefs: []string{"direct"}}); err != nil {
		t.Fatal(err)
	}
	if s.ConfigRevision() != start || len(s.PolicyGroups()) != 1 {
		t.Fatal("preview leaked to parent")
	}
	ticket := candidate.UndoFor("policies")
	candidate, commit := s.PrepareSubscription()
	if err = commit(); err != nil {
		t.Fatal(err)
	}
	restore, _ := s.PrepareSubscription()
	if err = restore.RestoreUndo(ticket); err != nil {
		t.Fatal(err)
	}
	restore.data.PolicyGroups[0].MemberRefs[0] = "changed"
	if ticket.policies[0].MemberRefs[0] != "direct" {
		t.Fatal("shared undo members")
	}
	ticket.expiresMs = model.NowMs() - 1
	if err = restore.RestoreUndo(ticket); err == nil {
		t.Fatal("expired undo")
	}
}
