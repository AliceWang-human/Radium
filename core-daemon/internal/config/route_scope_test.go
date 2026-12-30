package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestProcessRulesNeverBecomeGlobalDNSPolicy(t *testing.T) {
	settings := model.DefaultAppSettings()
	settings.EnableDnsRouting, settings.OutboundMode, settings.TunEnabled = true, "RULE", true
	sets := map[string]bool{"geosite-docs": true}
	dns := func(r model.RoutingRule) string {
		t.Helper()
		cfg, err := buildDnsObject(settings, []model.RoutingRule{r}, true, false, sets, nil, false, false)
		if err != nil {
			t.Fatal(err)
		}
		buf, err := json.Marshal(cfg["rules"])
		if err != nil {
			t.Fatal(err)
		}
		return string(buf)
	}
	for _, tc := range []struct {
		key   string
		scope model.RoutingRule
	}{
		{"process_name", model.RoutingRule{ProcessNames: "Editor"}},
		{"process_path", model.RoutingRule{ProcessPaths: "/bin/Editor"}},
		{"process_path_regex", model.RoutingRule{ProcessPathRegexes: "^/bin/Editor$"}},
	} {
		t.Run(tc.key, func(t *testing.T) {
			for _, outbound := range []string{"block", "direct", "proxy"} {
				for _, target := range []string{"docs.example", "geosite-docs"} {
					r := tc.scope
					r.Enabled, r.Outbound = true, outbound
					if target == "geosite-docs" {
						r.RuleSets = target
					} else {
						r.Domains = target
					}
					if got := dns(r); strings.Contains(got, target) {
						t.Errorf("%s policy escaped process scope in DNS: %s", outbound, got)
					}
					routes := buildRouteRules(r, sets)
					if len(routes) != 1 || routes[0].(map[string]any)[tc.key] == nil {
						t.Fatalf("lost process-scoped route: %v", routes)
					}
					// Dropping the process constraint must restore ordinary DNS
					// routing. Rebuilding the scoped version must not retain it.
					unscoped := r
					unscoped.ProcessNames, unscoped.ProcessPaths, unscoped.ProcessPathRegexes = "", "", ""
					if got := dns(unscoped); !strings.Contains(got, target) || strings.Contains(dns(r), target) {
						t.Errorf("incorrect DNS after changing process scope: %s", got)
					}
				}
			}
		})
	}
}

func TestInvertedRulesAvoidGlobalShortcuts(t *testing.T) {
	quic := model.RoutingRule{Enabled: true, Network: "udp", Ports: "443", Outbound: "block", Invert: true}
	if isGlobalQuicBlockRule(quic) {
		t.Fatal("inverse UDP 443 rule promoted to global QUIC rejection")
	}
	if !rulesCanOverlap(quic, model.RoutingRule{Network: "tcp", Ports: "80"}) {
		t.Fatal("inverted rule cannot be ruled out by a different port or network")
	}
	r := model.RoutingRule{Enabled: true, Invert: true, RuleSets: "geosite-docs,missing", Outbound: "direct"}
	sets := map[string]bool{"geosite-docs": true}
	if _, err := validateRuleSetDependencies([]model.RoutingRule{r}, sets, "proxy", "proxy", nil); err == nil {
		t.Fatal("partial rule set would broaden an inverted direct route")
	}
	r.RuleSets = "geosite-docs"
	r.Domains = "site.example"
	if _, err := validateRuleSetDependencies([]model.RoutingRule{r}, sets, "proxy", "proxy", nil); err == nil {
		t.Fatal("splitting an inverted rule into two separate matches would broaden it")
	}
	r.Domains = ""
	built := buildRouteRulesWithDirectResolve(r, sets, "", true)
	if len(built) != 2 {
		t.Fatalf("expected pre-resolution and direct route: %v", built)
	}
	for _, entry := range built {
		if entry.(map[string]any)["invert"] != true {
			t.Fatalf("lost inversion in route %v", entry)
		}
	}
}

func TestUnmatchedDNSProbeCanBeDisabled(t *testing.T) {
	s := model.DefaultAppSettings()
	s.OutboundMode, s.EnableDnsRouting, s.BypassLanInCore = "RULE", true, true
	for _, skip := range []bool{false, true} {
		s.SkipDirectDnsProbe = skip
		cfg, err := buildDnsObject(s, []model.RoutingRule{{Enabled: true, Domains: "office.test", Outbound: "direct"}}, true, false, map[string]bool{"geoip-cn": true}, nil, false, false)
		if err != nil {
			t.Fatal(err)
		}
		probe, explicit := false, false
		for _, raw := range cfg["rules"].([]any) {
			r := raw.(map[string]any)
			if r["server"] != "dns-direct" {
				continue
			}
			if r["action"] == "evaluate" && r["domain"] == nil {
				probe = true
			}
			if names, _ := r["domain"].([]string); len(names) == 1 && names[0] == "office.test" {
				explicit = true
			}
		}
		if probe == skip || !explicit || cfg["final"] != "dns-remote" {
			t.Errorf("skip=%v probe=%v explicit=%v final=%v", skip, probe, explicit, cfg["final"])
		}
	}
}
