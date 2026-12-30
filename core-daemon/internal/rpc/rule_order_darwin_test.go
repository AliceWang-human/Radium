package rpc

import (
	"reflect"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestSwapRulesIsAtomicScopedAndUndoable(t *testing.T) {
	s := newIsolatedRPCServer(t)
	s.instanceID = "swap"
	insert := func(out, scope string) model.RoutingRule {
		r, err := s.store.SaveRule(model.RoutingRule{Enabled: true, Domains: "office.invalid", Outbound: out, ProfileID: scope})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	a, b, c := insert("proxy", ""), insert("direct", ""), insert("block", "other")
	before := s.store.Rules()
	swap := map[string]any{"first": a.ID, "second": c.ID, "instance": s.instanceID, "revision": s.stateSnapshot().ConfigRevision}
	if _, err := auditRPC(t, s, "rule/swapOrder", swap); err == nil {
		t.Fatal("crossed profile boundary")
	}
	swap["second"] = b.ID
	if _, err := auditRPC(t, s, "rule/swapOrder", swap); err != nil {
		t.Fatal(err)
	}
	got, _ := s.store.EffectiveRoutingForGroup(0, false, "default")
	if got[0].ID != a.ID || got[1].ID != b.ID {
		t.Fatal("wrong precedence")
	}
	token := s.stateSnapshot().UndoToken
	if token == "" {
		t.Fatal("missing undo")
	}
	if _, err := auditRPC(t, s, "rule/swapOrder", swap); err == nil {
		t.Fatal("replayed stale swap")
	}
	if _, err := auditRPC(t, s, "config/undo", map[string]any{"token": token}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s.store.Rules(), before) {
		t.Fatal("did not restore exact order")
	}
}
func TestInvalidRangesRejectedBeforePersistence(t *testing.T) {
	s := newIsolatedRPCServer(t)
	before := s.stateSnapshot().ConfigRevision
	for _, port := range []string{"0", "65536", "443,1000-500"} {
		if _, err := auditRPC(t, s, "rule/save", model.RoutingRule{Enabled: true, Ports: port, Domains: "site.invalid", Outbound: "direct"}); err == nil {
			t.Errorf("saved %q", port)
		}
	}
	if s.stateSnapshot().ConfigRevision != before {
		t.Fatal("changed state")
	}
}
