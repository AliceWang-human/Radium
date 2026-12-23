package rpc

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

func importRuleDocument(t *testing.T, raw string) (*Server, model.ProxyGroup) {
	t.Helper()
	s := newIsolatedRPCServer(t)
	s.dataDir = t.TempDir()
	s.rules = engine.NewRuleSetManager(s.dataDir, "")
	if err := s.engine.CheckConfig(raw); err != nil {
		t.Fatalf("invalid fixture: %v", err)
	}
	params, _ := json.Marshal(map[string]string{"name": "test", "content": raw, "importMode": "FULL_CONFIG"})
	reply, err := s.dispatch("subscription/importRaw", params)
	if err != nil {
		t.Fatal(err)
	}
	return s, reply.(map[string]any)["group"].(model.ProxyGroup)
}

func TestImportedSingBoxRulesMatchOriginalConditions(t *testing.T) {
	const raw = `{"outbounds":[
		{"type":"socks","tag":"A","server":"192.0.2.11","server_port":1080},
		{"type":"selector","tag":"Pool","outbounds":["A"]}],
		"route":{"final":"Pool","rules":[
			{"domain":"scalar.example","port":443,"outbound":"Pool"},
			{"domain":"list.example","port":[443],"outbound":"Pool"},
			{"port":8443,"outbound":"Pool"},
			{"domain":"path.example","process_path":"/Applications/Test Editor.app/Contents/MacOS/Editor","action":"reject"},
			{"domain":"regex.example","process_path_regex":["^/Applications/Test Editor.app/Contents/MacOS/Editor$"],"action":"reject","method":"drop"},
			{"domain":"name.example","process_name":"Editor","action":"reject","no_drop":true},
			{"domain":"except.example","invert":true,"action":"reject"}
		]}}`
	s, group := importRuleDocument(t, raw)
	for _, r := range s.store.Rules() {
		if r.Domains == "name.example" && (r.ProcessNames != "Editor" || r.Packages != "") {
			t.Fatalf("cannot clear the process filter without a stale package filter: %+v", r)
		}
	}
	settings := s.store.Settings()
	settings.OutboundMode, settings.BypassLanInCore, settings.TunEnabled = "RULE", false, false
	settings.EnableDnsRouting = true
	built, err := s.buildActiveRuntimeWithOverrides(s.groupProfiles(group.ID)[0].ID, settings, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.engine.CheckConfig(built.ConfigJSON); err != nil {
		t.Fatalf("invalid generated config: %v", err)
	}
	var doc struct {
		Route struct{ Rules []json.RawMessage }
		DNS   struct{ Rules json.RawMessage }
	}
	if err := json.Unmarshal([]byte(built.ConfigJSON), &doc); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"scalar.example", "list.example", "path.example", "regex.example", "name.example", "except.example"} {
		if strings.Contains(string(doc.DNS.Rules), name) {
			t.Fatalf("conditional reject for %s leaked into global DNS", name)
		}
	}
	// Match each generated rule independently so earlier actions cannot mask a
	// broken condition. Do not start listeners or initiate network connections.
	var compiled []adapter.Rule
	for _, entry := range doc.Route.Rules {
		var opt option.Rule
		if err := singjson.UnmarshalContext(t.Context(), entry, &opt); err != nil {
			t.Fatal(err)
		}
		if opt.DefaultOptions.Action != "route" && opt.DefaultOptions.Action != "reject" {
			continue
		}
		if len(compiled) < 3 && opt.DefaultOptions.RouteOptions.Outbound != "Pool" ||
			len(compiled) >= 3 && opt.DefaultOptions.Action != "reject" {
			t.Fatalf("rule action or order changed: %s", entry)
		}
		reject := opt.DefaultOptions.RejectOptions
		if len(compiled) == 4 && reject.Method != "drop" || len(compiled) == 5 && !reject.NoDrop {
			t.Fatalf("reject options changed: %s", entry)
		}
		compiledRule, err := rule.NewRule(t.Context(), nil, opt, true)
		if err != nil {
			t.Fatal(err)
		}
		compiled = append(compiled, compiledRule)
	}
	if len(compiled) != 7 {
		t.Fatalf("got %d policies, want 7", len(compiled))
	}
	for i, domain := range []string{"scalar.example", "list.example", "other.example", "path.example", "regex.example", "name.example", "except.example"} {
		match := func(d string, port uint16, process string) bool {
			return compiled[i].Match(&adapter.InboundContext{
				Destination: M.Socksaddr{Fqdn: d, Port: port},
				ProcessInfo: &adapter.ConnectionOwner{ProcessPath: process},
			})
		}
		switch i {
		case 0, 1:
			if !match(domain, 443, "") || match(domain, 80, "") || match("other.example", 443, "") {
				t.Errorf("lost port/domain matcher at rule %d", i+1)
			}
		case 2:
			if !match(domain, 8443, "") || match(domain, 443, "") {
				t.Error("port-only rule changed")
			}
		case 3, 4, 5:
			if !match(domain, 443, "/Applications/Test Editor.app/Contents/MacOS/Editor") || match(domain, 443, "/bin/Reader") || match("other.example", 443, "/Applications/Test Editor.app/Contents/MacOS/Editor") {
				t.Errorf("process/domain matcher changed at rule %d", i+1)
			}
		case 6:
			if match(domain, 443, "") || !match("other.example", 443, "") {
				t.Error("inverted match changed")
			}
		}
	}
}

func TestRefreshPreservesSingBoxRuleScope(t *testing.T) {
	const raw = `{"outbounds":[
		{"type":"socks","tag":"A","server":"192.0.2.11","server_port":1080},
		{"type":"selector","tag":"Pool","outbounds":["A"]}],
		"route":{"rules":[{"port":80,"outbound":"Pool"},
			{"domain":"site.example","process_path":"/bin/A","action":"reject"}]}}`
	s, group := importRuleDocument(t, raw)
	refresh := func(newRaw string) error {
		current, ok := s.store.GetGroup(group.ID)
		if !ok {
			t.Fatal("missing subscription")
		}
		_, _, _, _, _, err := s.applyFullSubscriptionBody(t.Context(), current, newRaw, 0, true, nil)
		return err
	}
	updated := strings.Replace(raw, "/bin/A", "/bin/B", 1)
	if err := refresh(updated); err != nil {
		t.Fatal(err)
	}
	lastRule := func() model.RoutingRule {
		for _, r := range s.store.Rules() {
			if r.OriginGroupId == group.ID && r.Domains == "site.example" {
				return r
			}
		}
		t.Fatal("missing rule after refresh")
		return model.RoutingRule{}
	}
	if got := lastRule(); got.ProcessPaths != "/bin/B" || got.Invert {
		t.Fatalf("change of process path ignored: %+v", got)
	}
	updated = strings.Replace(updated, `"action":"reject"`, `"invert":true,"action":"reject"`, 1)
	if err := refresh(updated); err != nil || !lastRule().Invert {
		t.Fatalf("invert-only refresh failed: %v", err)
	}
	before, profiles := s.store.Rules(), s.groupProfiles(group.ID)
	invalid := strings.Replace(updated, `"invert":true`, `"source_port":443`, 1)
	if err := refresh(invalid); err == nil || !strings.Contains(err.Error(), "rule #2") {
		t.Fatalf("expected source index on unsupported matcher, got %v", err)
	}
	if !slices.Equal(before, s.store.Rules()) || profiles[0].ID != s.groupProfiles(group.ID)[0].ID {
		t.Fatal("failed refresh modified previous rules or node IDs")
	}
	backup, err := s.store.ExportBackupJSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.store.ImportBackupJSON(backup); err != nil {
		t.Fatal(err)
	}
	if got := lastRule(); got.ProcessPaths != "/bin/B" || !got.Invert {
		t.Fatalf("lost native matchers after backup restore: %+v", got)
	}
}
