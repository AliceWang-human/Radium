package rpc

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// Exercise the normal editor path both before launch and during a live session.
// continuityServer uses an isolated store and a simulated system proxy driver.
func TestMacPolicyRenameKeepsOtherSubscription(t *testing.T) {
	s, _ := continuityServer(t)
	var ids []int64
	for _, name := range []string{"A", "B"} {
		g, err := s.store.CreateGroup(model.ProxyGroup{Name: name, Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, g.ID)
		p, err := s.store.SaveProfile(model.ProxyProfile{Name: name, GroupID: g.ID, Protocol: model.ProtocolSOCKS5,
			Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "127.0.0.1", ServerPort: 1080 + len(ids)}})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.store.ReplaceSubscriptionFullConfigWithFinal(g.ID,
			[]model.PolicyGroup{{Tag: "Shared", Type: "selector", MemberRefs: []string{fmt.Sprintf("node:%d", p.ID)}}},
			[]model.RoutingRule{{Name: "Route", Enabled: true, Domains: "example.invalid", Outbound: "pg:Shared"}},
			"", "pg:Shared"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.PolicyGroupsEnabled = true
		st.OutboundMode = "RULE"
	}); err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"Edited", "Shared", "Live"} {
		if tag == "Live" {
			if err := s.startCore(); err != nil {
				t.Fatal(err)
			}
		}
		groups, _ := s.store.EffectivePolicyGroupsForSub(ids[0])
		groups[0].Tag = tag
		request, err := json.Marshal(map[string]any{"group": groups[0]})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.dispatch("policy/save", request); err != nil {
			t.Fatal(err)
		}
		for i, want := range []string{tag, "Shared"} {
			groups, _ := s.store.EffectivePolicyGroupsForSub(ids[i])
			rules, final := s.store.EffectiveRoutingForGroup(ids[i], true, model.DefaultRoutingProfileID)
			if len(groups) != 1 || groups[0].Tag != want || len(rules) != 1 ||
				rules[0].Outbound != "pg:"+want || final != "pg:"+want {
				t.Fatalf("unexpected target after %q in subscription %d", tag, ids[i])
			}
		}
		if _, err := s.store.ExportBackupJSON(); err != nil {
			t.Fatal(err)
		}
	}
	if !s.engine.IsRunning() || s.activeBuilt == nil || s.activeBuilt.PrimaryTag != "Live" {
		t.Fatal("active runtime did not adopt renamed group")
	}
}

func TestMacPinnedNodeDeleteKeepsSession(t *testing.T) {
	s, pg, first, _ := newPolicySelectionServer(t, "")
	pg.MemberRefs = []string{fmt.Sprintf("node:%d", first.ID)}
	pg.Selected = ""
	if _, err := s.store.SavePolicyGroup(pg); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) { st.PolicyGroupsEnabled = false }); err != nil {
		t.Fatal(err)
	}
	if err := s.startCore(); err != nil {
		t.Fatal(err)
	}
	gen := s.runtimeGen
	request := json.RawMessage(fmt.Sprintf(`{"profileId":%d}`, first.ID))
	if _, err := s.dispatch("profile/delete", request); err == nil || !strings.Contains(err.Error(), "policy member") {
		t.Fatalf("missing dependency rejection: %v", err)
	}
	if _, ok := s.store.GetProfile(first.ID); !ok || !s.engine.IsRunning() || gen != s.runtimeGen {
		t.Fatal("rejected deletion changed live session")
	}
	if _, err := s.store.ExportBackupJSON(); err != nil {
		t.Fatal(err)
	}
}

func TestMacDynamicNodeDeletionRepairsSelection(t *testing.T) {
	s, _, first, second := newPolicySelectionServer(t, "")
	request := json.RawMessage(fmt.Sprintf(`{"profileId":%d}`, first.ID))
	if _, err := s.dispatch("profile/delete", request); err != nil {
		t.Fatal(err)
	}
	if pg := s.store.PolicyGroups()[0]; pg.Selected != fmt.Sprintf("node:%d", second.ID) {
		t.Fatalf("expected dynamic replacement, got %s", pg.Selected)
	}
	if _, err := s.store.ExportBackupJSON(); err != nil {
		t.Fatal(err)
	}
}

func TestMacLegacyMissingNodeExportAndRepair(t *testing.T) {
	s, pg, first, _ := newPolicySelectionServer(t, "")
	pg.MemberRefs = []string{"node:9999"}
	if _, err := s.store.SavePolicyGroup(pg); err != nil {
		t.Fatal(err)
	}
	params := json.RawMessage(`{"password":"local-fixture-123"}`)
	if _, err := s.macBackupRPC("backup/export", params); err == nil || err.Error() != "backup_missing_node" {
		t.Fatalf("expected fixed error code, got %v", err)
	}
	pg.MemberRefs = []string{fmt.Sprintf("node:%d", first.ID)}
	request, err := json.Marshal(map[string]any{"group": pg})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.dispatch("policy/save", request); err != nil {
		t.Fatal(err)
	}
	if _, err := s.macBackupRPC("backup/export", params); err != nil {
		t.Fatal(err)
	}
}
