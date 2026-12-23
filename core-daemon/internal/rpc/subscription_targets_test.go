package rpc

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

const targetDocument = `{"outbounds":[
 {"type":"selector","tag":"First","outbounds":["A","local-net"]},
 {"type":"selector","tag":"Second","outbounds":["A"]},
 {"type":"socks","tag":"A","server":"192.0.2.11","server_port":1080},
 {"type":"socks","tag":"B","server":"192.0.2.12","server_port":1080},
 {"type":"direct","tag":"direct"},
 {"type":"direct","tag":"local-net"}],
 "route":{"final":"local-net","rules":[{"domain":"alias.example","outbound":"local-net"}]}}`

func checkSubscriptionFinal(t *testing.T, s *Server, group model.ProxyGroup, mode, override, want string) {
	t.Helper()
	st := s.store.Settings()
	st.OutboundMode, st.TunEnabled = mode, false
	if !st.PolicyGroupsEnabled {
		t.Fatal("full import did not activate policy mode")
	}
	profiles := s.groupProfiles(group.ID)
	if len(profiles) == 0 {
		t.Fatal("missing nodes")
	}
	built, err := s.buildActiveRuntimeWithOverrides(profiles[0].ID, st, override)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
		t.Fatalf("invalid runtime: %v", err)
	}
	var config struct {
		Route struct {
			Final string
			Rules []struct {
				Domain   []string
				Outbound string
			}
		}
		Outbounds []struct{ Tag, Type string }
	}
	if err := json.Unmarshal([]byte(built.ConfigJSON), &config); err != nil {
		t.Fatal(err)
	}
	if config.Route.Final != want {
		t.Fatalf("%s final = %q, want %q", mode, config.Route.Final, want)
	}
	found := false
	for _, ob := range config.Outbounds {
		if ob.Tag == want {
			found = true
			if (want == "direct" || want == "block") && ob.Type != want {
				t.Fatalf("wrong target type %v", ob)
			}
		}
	}
	if !found {
		t.Fatalf("final tag %q does not exist", want)
	}
	if mode != "RULE" {
		return
	}
	rules, _ := s.store.EffectiveRoutingForGroup(group.ID, true, "default")
	if len(rules) == 1 && rules[0].Domains == "alias.example" {
		for _, r := range config.Route.Rules {
			if slices.Contains(r.Domain, "alias.example") && r.Outbound == "direct" {
				return
			}
		}
		t.Fatal("lost direct alias in compiled rules")
	}
}

func TestMacSubscriptionFinalAndDirectAlias(t *testing.T) {
	s, g := importRuleDocument(t, targetDocument)
	rules, final := s.store.EffectiveRoutingForGroup(g.ID, true, "default")
	pg, owned := s.store.EffectivePolicyGroupsForSub(g.ID)
	if len(rules) != 1 || rules[0].Outbound != "direct" || final != "direct" || !owned ||
		len(pg) != 2 || !slices.Contains(pg[0].MemberRefs, "direct") {
		t.Fatalf("wrong alias resolution: rules=%+v, final=%s, groups=%v", rules, final, pg)
	}
	checkSubscriptionFinal(t, s, g, "RULE", "", "direct")
	checkSubscriptionFinal(t, s, g, "GLOBAL", "", "First")
	checkSubscriptionFinal(t, s, g, "DIRECT", "", "direct")
	checkSubscriptionFinal(t, s, g, "RULE", `{"enabled":true,"appendRules":["MATCH,Second"]}`, "Second")
	checkSubscriptionFinal(t, s, g, "RULE", `{"enabled":true,"appendRules":["MATCH,REJECT"]}`, "block")

	refresh := func(target string) error {
		t.Helper()
		raw := strings.Replace(targetDocument, `"final":"local-net"`, `"final":"`+target+`"`, 1)
		_, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), g, raw, 0, true, nil)
		g, _ = s.store.GetGroup(g.ID)
		return err
	}
	if err := refresh("Second"); err != nil || g.DefaultOutbound != "pg:Second" {
		t.Fatalf("final-only refresh: %q, %v", g.DefaultOutbound, err)
	}
	checkSubscriptionFinal(t, s, g, "RULE", "", "Second")
	if err := refresh("B"); err != nil {
		t.Fatal(err)
	}
	node := s.groupProfiles(g.ID)[1]
	if g.DefaultOutbound != fmt.Sprintf("node:%d", node.ID) {
		t.Fatalf("final-only node target not persisted: %q", g.DefaultOutbound)
	}
	checkSubscriptionFinal(t, s, g, "RULE", "", topology.NodeTag(node.ID))
	if err := refresh("B"); err != nil || s.groupProfiles(g.ID)[1].ID != node.ID {
		t.Fatalf("unchanged final remapped IDs: %v", err)
	}
	if err := refresh("missing"); err == nil || s.groupProfiles(g.ID)[1].ID != node.ID {
		t.Fatalf("invalid final did not preserve previous subscription: %v", err)
	}
	g.DefaultOutbound = "" // a stale desktop form must not erase the imported target
	if _, err := s.store.UpdateGroup(g); err != nil {
		t.Fatal(err)
	}
	backup, err := s.store.ExportBackupJSON()
	if err != nil {
		t.Fatal(err)
	}
	snapshot := s.store.Snapshot()
	payload := cloudsync.BuildPayload(snapshot.Settings, snapshot.Groups, snapshot.Profiles, snapshot.Rules, nil, snapshot.PolicyGroups)
	payload.RoutingProfiles = snapshot.RoutingProfiles
	wire, err := cloudsync.EncodeEnvelope(payload, "")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := cloudsync.DecodeEnvelope(wire, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ValidateMacCollections(snapshot.Settings, decoded.Groups, decoded.Profiles, decoded.Rules, decoded.RoutingProfiles, decoded.PolicyGroups); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	dst, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := dst.ReplaceSyncedDataWithRoutingProfiles(snapshot.Settings, decoded.Groups, decoded.Profiles, decoded.Rules, decoded.PolicyGroups, decoded.RoutingProfiles); err != nil {
		t.Fatal(err)
	}
	s.store = dst
	checkSubscriptionFinal(t, s, g, "RULE", "", topology.NodeTag(node.ID))
	for i := range decoded.Groups {
		if decoded.Groups[i].ID == g.ID {
			decoded.Groups[i].DefaultOutbound = "node:999999"
		}
	}
	if err := store.ValidateMacCollections(snapshot.Settings, decoded.Groups, decoded.Profiles, decoded.Rules, decoded.RoutingProfiles, decoded.PolicyGroups); err == nil {
		t.Fatal("cloud validation accepted a missing default node")
	}
	if err := dst.ImportBackupJSON(backup); err != nil {
		t.Fatal(err)
	}
	if s.store, err = store.Open(dir); err != nil {
		t.Fatal(err)
	}
	checkSubscriptionFinal(t, s, g, "RULE", "", topology.NodeTag(node.ID))
}

func TestMacClashMatchWithoutRules(t *testing.T) {
	for target, want := range map[string]string{"DIRECT": "direct", "REJECT": "block", "REJECT-DROP": "block"} {
		t.Run(target, func(t *testing.T) {
			s := newIsolatedRPCServer(t)
			s.rules = engine.NewRuleSetManager(t.TempDir(), "")
			raw := "proxies:\n  - {name: N, type: socks5, server: 192.0.2.1, port: 1080}\nrules:\n  - MATCH," + target
			params, _ := json.Marshal(map[string]string{"name": "match", "importMode": "FULL_CONFIG", "content": raw})
			result, err := s.dispatch("subscription/importRaw", params)
			if err != nil {
				t.Fatal(err)
			}
			g := result.(map[string]any)["group"].(model.ProxyGroup)
			rules, fallback := s.store.EffectiveRoutingForGroup(g.ID, true, "default")
			if len(rules) != 0 || fallback != want {
				t.Fatalf("unexpected rules=%d, final=%q", len(rules), fallback)
			}
			if _, fallback := s.store.EffectiveRoutingForGroup(g.ID, false, "default"); fallback != "proxy" {
				t.Fatalf("subscription leaked into node mode: %s", fallback)
			}
			checkSubscriptionFinal(t, s, g, "RULE", "", want)
		})
	}
}

func TestMacRejectAmbiguousSubscriptionTargets(t *testing.T) {
	for _, raw := range []string{
		strings.Replace(targetDocument, `"tag":"local-net"`, `"tag":"A"`, 1),
		strings.Replace(targetDocument, `"outbound":"local-net"`, `"outbound":"missing"`, 1),
		strings.Replace(targetDocument, `["A","local-net"]`, `["A","missing"]`, 1),
		strings.Replace(targetDocument, `"final":"local-net"`, `"final":"node:1"`, 1),
		"proxies:\n  - {name: N, type: socks5, server: 192.0.2.1, port: 1080}\nrules:\n  - MATCH,missing",
	} {
		s := newIsolatedRPCServer(t)
		params, _ := json.Marshal(map[string]string{"name": "invalid", "importMode": "FULL_CONFIG", "content": raw})
		before := len(s.store.Groups())
		if _, err := s.dispatch("subscription/importRaw", params); err == nil || len(s.store.Groups()) != before || len(s.store.Profiles()) != 0 {
			t.Fatalf("invalid target was accepted or left data: %v", err)
		}
	}
}
