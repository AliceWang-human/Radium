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
