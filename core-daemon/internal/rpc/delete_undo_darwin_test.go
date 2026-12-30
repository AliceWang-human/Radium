package rpc

import (
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"testing"
)

func TestMacOrdinaryDeletesAreReversible(t *testing.T) {
	s, _ := continuityServer(t)
	group, err := s.store.CreateGroup(model.ProxyGroup{Name: "manual", Type: model.GroupManual})
	if err != nil {
		t.Fatal(err)
	}
	a := auditNode(t, s, group.ID, "one")
	auditNode(t, s, group.ID, "two")
	undo := func(command string, p map[string]any, kind string) {
		t.Helper()
		if _, err := auditRPC(t, s, command, p); err != nil {
			t.Fatal(command, err)
		}
		snap := s.stateSnapshot()
		if snap.UndoToken == "" || snap.UndoKind != kind {
			t.Fatal("missing undo", kind)
		}
		if _, err := auditRPC(t, s, "config/undo", map[string]any{"token": snap.UndoToken}); err != nil {
			t.Fatal(command, err)
		}
	}
	undo("profile/delete", map[string]any{"profileId": a.ID}, "profile")
	if _, ok := s.store.GetProfile(a.ID); !ok {
		t.Fatal("node missing after undo")
	}
	pg, err := s.store.SavePolicyGroup(model.PolicyGroup{Tag: "manual-policy", Type: "selector", MemberRefs: []string{"direct"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.store.UpdateSettings(func(st *model.AppSettings) { st.PolicyGroupsEnabled = true }); err != nil {
		t.Fatal(err)
	}
	undo("policy/delete", map[string]any{"id": pg.ID}, "policies")
	if !s.store.Settings().PolicyGroupsEnabled || len(s.store.PolicyGroups()) != 1 {
		t.Fatal("last policy group not restored")
	}
}
