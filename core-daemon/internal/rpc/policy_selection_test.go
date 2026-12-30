package rpc

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func newPolicySelectionServer(t *testing.T, exclude string) (*Server, model.PolicyGroup, model.ProxyProfile, model.ProxyProfile) {
	t.Helper()
	s := newTestRPCServer(t)
	s.state = model.StateStopped
	s.traffic = store.OpenTrafficStore(s.dataDir)
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		enable:   func(string, int, []string, string) error { return fmt.Errorf("unexpected system proxy change") },
		disable:  func(string) error { return nil },
	}
	t.Cleanup(func() { _ = s.engine.Stop() })

	add := func(name string, port int) model.ProxyProfile {
		t.Helper()
		p, err := s.store.SaveProfile(model.ProxyProfile{
			Name:     name,
			Protocol: model.ProtocolSOCKS5,
			Config:   model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "127.0.0.1", ServerPort: port},
		})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	first, second := add("US-1", 1080), add("JP-2", 1081)
	pg, err := s.store.SavePolicyGroup(model.PolicyGroup{
		Tag:             "Main",
		Type:            "selector",
		Selected:        fmt.Sprintf("node:%d", first.ID),
		MemberRefs:      []string{"direct"},
		IncludeAllNodes: true,
		SourceGroupIds:  []int64{-1},
		ExcludeRegex:    exclude,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.AllowLan = false
		st.SelectedProfileId = first.ID
		st.SelectedGroupId = first.GroupID
		st.PolicyGroupsEnabled = true
		st.OutboundMode = "RULE"
	}); err != nil {
		t.Fatal(err)
	}
	return s, pg, first, second
}

func checkPolicySelection(t *testing.T, s *Server, want model.ProxyProfile) {
	t.Helper()
	groups := s.engine.OutboundGroups()
	if len(groups) != 1 || groups[0].Resolved != fmt.Sprintf("node_%d", want.ID) {
		t.Fatalf("expected live node %d, got %+v", want.ID, groups)
	}
	disk, err := store.Open(s.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	saved := disk.PolicyGroups()
	if len(saved) != 1 || saved[0].Selected != fmt.Sprintf("node:%d", want.ID) {
		t.Fatalf("expected persisted node %d, got %+v", want.ID, saved)
	}
}

func TestPolicySelectionEditAndRestart(t *testing.T) {
	s, pg, first, second := newPolicySelectionServer(t, "")
	save := func(filter string) error {
		pg.IncludeRegex = filter
		data, err := json.Marshal(map[string]any{"group": pg})
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.dispatch("policy/save", data)
		return err
	}
	for _, running := range []bool{false, true} {
		if running {
			if err := s.startCore(); err != nil {
				t.Fatal(err)
			}
		}
		before := s.runtimeGen
		if err := save("^HK-"); err == nil || !strings.Contains(err.Error(), "no selectable proxy node") {
			t.Fatalf("running=%v: expected rejection, got %v", running, err)
		}
		if s.runtimeGen != before || s.store.PolicyGroups()[0].IncludeRegex != "" {
			t.Fatal("rejected edit changed the runtime or the saved filter")
		}
	}
	checkPolicySelection(t, s, first)
	if err := save("^JP-"); err != nil {
		t.Fatal(err)
	}
	checkPolicySelection(t, s, second)
	if err := s.stopCore(); err != nil {
		t.Fatal(err)
	}
	if err := s.startCore(); err != nil {
		t.Fatal(err)
	}
	checkPolicySelection(t, s, second)
}

func TestPolicySelectionBackgroundRefresh(t *testing.T) {
	sub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "proxies:\n  - {name: B-1, type: socks5, server: 127.0.0.1, port: 1091}\n")
	}))
	defer sub.Close()

	for _, exclude := range []string{"", "^B-"} {
		t.Run("exclude="+exclude, func(t *testing.T) {
			s, pg, first, second := newPolicySelectionServer(t, exclude)
			background, err := s.store.CreateGroup(model.ProxyGroup{
				Name: "B", Type: model.GroupSubscription, SubscriptionUrl: sub.URL, ImportMode: "NODES_ONLY",
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.startCore(); err != nil {
				t.Fatal(err)
			}
			// A manual policy selection can differ from the global profile.
			data, err := json.Marshal(map[string]any{
				"groupTag":   pg.Tag,
				"targetTag":  fmt.Sprintf("node_%d", second.ID),
				"subGroupId": first.GroupID,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.dispatch("policy/select", data); err != nil {
				t.Fatal(err)
			}
			checkPolicySelection(t, s, second)
			if _, err := s.refreshSubscriptionGroup(background); err != nil {
				t.Fatal(err)
			}
			checkPolicySelection(t, s, second)
			if st := s.store.Settings(); st.SelectedGroupId != first.GroupID || st.SelectedProfileId != first.ID {
				t.Fatal("background refresh changed the active subscription or global profile")
			}
		})
	}
}

func TestPolicyRepairUsesNestedSelection(t *testing.T) {
	s, pg, _, second := newPolicySelectionServer(t, "")
	if _, err := s.store.SavePolicyGroup(model.PolicyGroup{Tag: "nested", OrderIndex: 1, Type: "selector", MemberRefs: []string{fmt.Sprintf("node:%d", second.ID)}}); err != nil {
		t.Fatal(err)
	}
	pg.MemberRefs = []string{"direct", "pg:nested"}
	pg.IncludeAllNodes = false
	pg.SourceGroupIds = nil
	pg.Selected = ""
	if _, err := s.store.SavePolicyGroup(pg); err != nil {
		t.Fatal(err)
	}
	if err := s.repairPolicySelections(s.store, 0, map[string]string{pg.Tag: "node:909"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range s.store.PolicyGroups() {
		if p.Tag == pg.Tag && p.Selected != "pg:nested" {
			t.Fatalf("expected nested selection, got %q", p.Selected)
		}
	}
}
