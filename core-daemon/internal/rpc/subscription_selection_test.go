package rpc

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-shared/topology"
)

func TestMacImportedSelectorDefault(t *testing.T) {
	const raw = `{"outbounds":[
		{"type":"selector","tag":"Pool","outbounds":["A","B","C"],"default":"B","interrupt_exist_connections":true},
		{"type":"urltest","tag":"Speed","outbounds":["A","B"],"interval":"1m","idle_timeout":"9m","interrupt_exist_connections":true},
		{"type":"socks","tag":"A","server":"192.0.2.11","server_port":1080},
		{"type":"socks","tag":"B","server":"192.0.2.12","server_port":1080},
		{"type":"socks","tag":"C","server":"192.0.2.13","server_port":1080}],
		"route":{"final":"Pool"}}`
	s, group := importRuleDocument(t, raw)
	check := func(name string, fromDefault bool, idle int, interrupt bool) {
		t.Helper()
		pgs, owned := s.store.EffectivePolicyGroupsForSub(group.ID)
		profiles := s.groupProfiles(group.ID)
		var wanted int64
		for _, p := range profiles {
			if p.Name == name {
				wanted = p.ID
			}
		}
		if wanted == 0 || !owned || len(pgs) != 2 || pgs[0].Selected != fmt.Sprintf("node:%d", wanted) ||
			pgs[0].SelectedByDefault != fromDefault || pgs[1].IdleTimeoutSec != idle ||
			pgs[0].InterruptExistConnections != interrupt || !pgs[1].InterruptExistConnections {
			t.Fatalf("wrong imported group for %s: %+v", name, pgs)
		}
		st := s.store.Settings()
		st.OutboundMode = "RULE"
		built, err := s.buildActiveRuntimeWithOverrides(profiles[0].ID, st, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
			t.Fatal(err)
		}
		var runtime struct {
			Outbounds []struct {
				Tag, Default string
				Interrupt    bool `json:"interrupt_exist_connections"`
			}
		}
		if err := json.Unmarshal([]byte(built.ConfigJSON), &runtime); err != nil {
			t.Fatal(err)
		}
		for _, ob := range runtime.Outbounds {
			if ob.Tag == "Pool" {
				if ob.Default != topology.NodeTag(wanted) || ob.Interrupt != interrupt {
					t.Fatalf("runtime Pool: %+v", ob)
				}
				return
			}
		}
		t.Fatal("missing compiled Pool")
	}
	refresh := func(body string) {
		t.Helper()
		if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), group, body, 0, true, nil); err != nil {
			t.Fatal(err)
		}
		group, _ = s.store.GetGroup(group.ID)
	}
	check("B", true, 540, true)
	firstID := s.groupProfiles(group.ID)[0].ID
	refresh(raw)
	if s.groupProfiles(group.ID)[0].ID != firstID {
		t.Fatal("unchanged defaults churned IDs")
	}
	changed := strings.Replace(raw, `"default":"B"`, `"default":"C"`, 1)
	refresh(changed)
	check("C", true, 540, true)
	changed = strings.Replace(changed, `"idle_timeout":"9m"`, `"idle_timeout":"7m"`, 1)
	refresh(changed)
	check("C", true, 420, true)
	changed = strings.Replace(changed, `"interrupt_exist_connections":true`, `"interrupt_exist_connections":false`, 1)
	refresh(changed)
	check("C", true, 420, false)
	if err := s.store.UpdatePolicyGroupSelectionForOrigin("Pool", fmt.Sprintf("node:%d", s.groupProfiles(group.ID)[2].ID), group.ID); err != nil {
		t.Fatal(err)
	}
	refresh(raw)
	check("C", false, 540, true)
	refresh(strings.Replace(raw, `"A","B","C"`, `"A","B"`, 1))
	check("B", true, 540, true)
	before := s.store.Snapshot()
	if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), group, strings.Replace(raw, `"default":"B"`, `"default":"foreign"`, 1), 0, true, nil); err == nil || !reflect.DeepEqual(s.store.Snapshot(), before) {
		t.Fatal("invalid default was accepted or altered persisted selection")
	}
}

func TestMacImportedSelectorLegacyBackup(t *testing.T) {
	const raw = `{"outbounds":[
		{"type":"selector","tag":"Pool","outbounds":["A","B"],"default":"B"},
		{"type":"socks","tag":"A","server":"192.0.2.11","server_port":1080},
		{"type":"socks","tag":"B","server":"192.0.2.12","server_port":1080}],
		"route":{"final":"Pool"}}`
	source, group := importRuleDocument(t, raw)
	pgs, _ := source.store.EffectivePolicyGroupsForSub(group.ID)
	prior := source.store.Settings()
	if err := source.store.SelectProfileAndPolicySelection(source.groupProfiles(group.ID)[1].ID, group.ID, "Pool", pgs[0].MemberRefs[1], group.ID); err != nil {
		t.Fatal(err)
	}
	if err := source.store.RestorePolicySelection(pgs[0], &prior); err != nil {
		t.Fatal(err)
	}
	got := source.store.Settings()
	if got.SelectedProfileId != prior.SelectedProfileId || got.LastProfileByGroup[group.ID] != prior.LastProfileByGroup[group.ID] {
		t.Fatal("failed switch changed the selected profile")
	}
	backup, err := source.store.ExportBackupJSON()
	if err != nil || !strings.Contains(backup, "selectedByDefault") {
		t.Fatalf("rollback lost default origin: %v", err)
	}
	for _, legacy := range []bool{true, false} {
		restore := backup
		if legacy {
			// v1.0.5 only wrote a selection after an explicit selection/repair.
			// Simulate that schema by omitting the optional provenance field.
			restore = strings.ReplaceAll(backup, `"selectedByDefault": true,`, "")
			if strings.Contains(restore, "selectedByDefault") {
				t.Fatal("legacy fixture still has provenance")
			}
		}
		s := newTestRPCServer(t)
		if err := s.store.ImportBackupJSON(restore); err != nil {
			t.Fatal(err)
		}
		g, ok := s.store.GetGroup(group.ID)
		if !ok {
			t.Fatal("group not restored")
		}
		next := strings.Replace(raw, `"default":"B"`, `"default":"A"`, 1)
		if _, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, next, 0, true, nil); err != nil {
			t.Fatal(err)
		}
		want := 0
		if legacy {
			want = 1
		}
		updated, _ := s.store.EffectivePolicyGroupsForSub(g.ID)
		if len(updated) != 1 || updated[0].Selected != updated[0].MemberRefs[want] || updated[0].SelectedByDefault == legacy {
			t.Fatalf("legacy=%v, selection=%+v", legacy, updated)
		}
	}
}
