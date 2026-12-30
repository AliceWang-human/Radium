//go:build mac_release

package rpc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/routeplan"
)

func TestMacOverrideModeLifecycle(t *testing.T) {
	s, _ := continuityServer(t)
	feed, _ := continuitySubscription(t, s, "FULL_CONFIG")
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.OutboundMode = "RULE"
		st.PolicyGroupsEnabled = true
		st.SystemProxyEnabled = true
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(s.dataDir, "rulesets"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.dataDir, "rulesets/local-news.json"), []byte(`{"version":3,"rules":[{"domain":"news.invalid"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	const patch = `{"enabled":true,"prependRules":["RULE-SET,Local-News,REJECT","DOMAIN,office.invalid,DIRECT"],"appendRules":["MATCH,DIRECT"],"jsonMergePatch":"{\"route\":{\"final\":\"direct\"},\"log\":{\"level\":\"warn\"}}"}`
	check := func(mode, raw string) {
		t.Helper()
		var c struct {
			Route struct{ Final string }
			Log   struct{ Level string }
		}
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			t.Fatal(err)
		}
		want := "direct"
		if mode == "GLOBAL" {
			want = "Main"
		}
		if c.Route.Final != want || c.Log.Level != "warn" || strings.Contains(raw, "office.invalid") != (mode == "RULE") || strings.Contains(raw, "local-news") != (mode == "RULE") {
			t.Fatalf("%s final=%s log=%s override=%t set=%t", mode, c.Route.Final, c.Log.Level, strings.Contains(raw, "office.invalid"), strings.Contains(raw, "local-news"))
		}
	}
	preview := func(mode string, proposed bool) {
		t.Helper()
		params := map[string]any{}
		if proposed {
			params["overrideJson"] = patch
		}
		got, err := auditRPC(t, s, "core/previewConfig", params)
		if err != nil {
			t.Fatal(err)
		}
		res := got.(map[string]any)
		if res["valid"] != true {
			t.Fatalf("preview %s %v", mode, res["error"])
		}
		check(mode, res["configJson"].(string))
	}
	preview("RULE", true)
	if _, err := auditRPC(t, s, "settings/update", map[string]any{"settings": map[string]any{"overrideJson": patch}, "fields": []string{"overrideJson"}, "reloadIfRunning": true}); err != nil {
		t.Fatal(err)
	}
	preview("RULE", false)
	if err := s.startCore(); err != nil {
		t.Fatal(err)
	}
	check("RULE", s.activeConfigJSON)
	for _, mode := range []string{"GLOBAL", "DIRECT", "RULE"} {
		if err := setTestOutbound(s, mode); err != nil {
			t.Fatal(err)
		}
		preview(mode, false)
		check(mode, s.activeConfigJSON)
		if err := s.stopCore(); err != nil {
			t.Fatal(err)
		}
		if err := s.startCore(); err != nil {
			t.Fatal(err)
		}
		check(mode, s.activeConfigJSON)
	}
	explain := func() {
		t.Helper()
		input := routeplan.Input{Host: "news.invalid", Port: 443, Network: "tcp"}
		res, err := auditRPC(t, s, "rule/explain", input)
		if err != nil {
			t.Fatal(err)
		}
		r := res.(routePreview)
		if r.Source != "running" || r.Action != "reject" || r.Rule == 0 || len(r.Observed) != 0 {
			t.Fatalf("override set mismatch %+v", r)
		}
	}
	explain()
	if _, err := s.refreshSubscriptionGroup(feed); err != nil {
		t.Fatal(err)
	}
	explain()
	if err := s.stopCore(); err != nil {
		t.Fatal(err)
	}
	p := s.store.Profiles()[0]
	p.Name = "Local rename"
	if _, err := s.store.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	if err := s.startCore(); err != nil {
		t.Fatal(err)
	}
	check("RULE", s.activeConfigJSON)
	explain()
}

func TestMacRouteObservationsStaySeparate(t *testing.T) {
	tcp := model.ActiveConnection{Network: "tcp", Destination: "192.0.2.90:443", Domain: "Observed.invalid.", Rule: "domain", Outbound: "live", Process: "/Applications/Example"}
	other := tcp
	other.Network = "udp"
	rows := []model.ActiveConnection{tcp, tcp, other}
	in := routeplan.Input{Host: "observed.invalid", Network: "tcp", Port: 443, Process: tcp.Process}
	if got := observations(rows, in); len(got) != 1 || got[0].Outbound != "live" {
		t.Fatalf("lost or duplicated match: %v", got)
	}
	in.Process = "/different"
	if len(observations(rows, in)) != 0 {
		t.Fatal("claimed another app's traffic")
	}
}
