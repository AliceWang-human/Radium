package config_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func assertTailscaleRoutes(t *testing.T, raw, endpointTag string) {
	t.Helper()
	var doc struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	rules := doc.Route.Rules
	for i, rule := range rules {
		if rule["preferred_by"] != endpointTag || i == 0 {
			continue
		}
		local := rules[i-1]
		inbounds, _ := local["inbound"].([]any)
		cidrs, _ := local["ip_cidr"].([]any)
		if !slices.Equal(inbounds, []any{endpointTag}) || !slices.Equal(cidrs, []any{"127.0.0.1/32", "::1/128"}) ||
			local["action"] != "route" || local["outbound"] != "direct" || rule["outbound"] != endpointTag {
			t.Fatalf("unexpected Tailscale routes: %v, %v", local, rule)
		}
		return
	}
	t.Fatalf("missing Tailscale routes for %q", endpointTag)
}

func TestTailscaleRuntimeConfigGeneration(t *testing.T) {
	cfg := model.ProxyConfig{
		Protocol:   model.ProtocolVLESS,
		Server:     "203.0.113.10",
		ServerPort: 443,
		UUID:       "11111111-1111-1111-1111-111111111111",
		TlsEnabled: true,
		Sni:        "example.com",
	}

	t.Run("disabled excludes 100.64 and skips tailscale rule", func(t *testing.T) {
		settings := model.DefaultAppSettings()
		settings.TunEnabled = true
		settings.BypassLan = true
		settings.Tailscale = model.DefaultTailscaleConfig()
		rules := []model.RoutingRule{
			{ID: 1, Name: "TS Exit", Enabled: true, DomainSuffixes: "corp.example", Outbound: "tailscale"},
		}
		raw, err := buildSingleNodeRuntimeConfig(cfg, settings, rules, nil, "")
		if err != nil {
			t.Fatalf("buildSingleNodeRuntimeConfig failed: %v", err)
		}
		if strings.Contains(raw, `"tailscale"`) {
			t.Fatalf("unexpected tailscale endpoint when disabled")
		}
		if !strings.Contains(raw, `"100.64.0.0/10"`) {
			t.Fatalf("expected 100.64.0.0/10 excluded in TUN when tailscale disabled")
		}
		if strings.Contains(raw, `"corp.example"`) {
			t.Fatalf("expected tailscale-bound rule skipped when tailscale disabled")
		}
	})

	t.Run("enabled injects endpoint, dns, route, keeps 100.64 in TUN, and excludes from URL test", func(t *testing.T) {
		settings := model.DefaultAppSettings()
		settings.TunEnabled = true
		settings.BypassLan = true
		settings.OutboundMode = "RULE"
		settings.Tailscale = model.TailscaleConfig{
			Enabled:                true,
			Hostname:               "hacbox-dev",
			ControlUrl:             "https://headscale.example.com",
			AuthKey:                "example-local-auth-key",
			Ephemeral:              true,
			AcceptRoutes:           true,
			ExitNode:               "100.64.0.9",
			ExitNodeAllowLanAccess: true,
			DetourMode:             "PROXY",
		}
		rules := []model.RoutingRule{
			{ID: 1, Name: "Via Tailscale", Enabled: true, DomainSuffixes: "corp.example", Outbound: "tailscale"},
		}
		raw, err := buildSingleNodeRuntimeConfig(cfg, settings, rules, nil, "")
		if err != nil {
			t.Fatalf("buildSingleNodeRuntimeConfig failed: %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatalf("unmarshal generated config: %v", err)
		}
		if strings.Contains(raw, `"100.64.0.0/10"`) {
			t.Fatalf("100.64.0.0/10 must NOT be excluded from TUN when Tailscale is enabled")
		}
		if !strings.Contains(raw, `"preferred_by": "dns-tailscale"`) {
			t.Fatalf("missing dns-tailscale preferred_by rule")
		}
		if !strings.Contains(raw, `"preferred_by": "tailscale"`) {
			t.Fatalf("missing tailscale route preferred_by rule")
		}
		if !strings.Contains(raw, `"detour": "proxy"`) {
			t.Fatalf("expected detour=proxy on tailscale endpoint in PROXY detour mode")
		}
		if !strings.Contains(raw, `"corp.example"`) {
			t.Fatalf("expected tailscale-bound routing rule preserved when enabled")
		}

		// Verify URL-test config does NOT leak dns-tailscale without endpoint!
		urlTestJSON, err := config.BuildBatchUrlTestConfig([]model.ProxyProfile{{ID: 1, Config: cfg}}, settings)
		if err != nil {
			t.Fatalf("BuildBatchUrlTestConfig failed: %v", err)
		}
		if strings.Contains(urlTestJSON, "dns-tailscale") || strings.Contains(urlTestJSON, `"type":"tailscale"`) {
			t.Fatalf("URL test config must not include tailscale endpoint/dns: %s", urlTestJSON)
		}
	})

	t.Run("global mode delivers tailnet connections locally without LAN bypass", func(t *testing.T) {
		settings := model.DefaultAppSettings()
		settings.OutboundMode = "GLOBAL"
		settings.BypassLanInCore = false
		settings.Tailscale.Enabled = true
		raw, err := buildSingleNodeRuntimeConfig(cfg, settings, nil, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		assertTailscaleRoutes(t, raw, config.TailscaleEndpointTag)
	})

	t.Run("direct mode omits proxy detour and keeps dns-tailscale", func(t *testing.T) {
		settings := model.DefaultAppSettings()
		settings.OutboundMode = "DIRECT"
		settings.Tailscale = model.TailscaleConfig{
			Enabled:    true,
			DetourMode: "PROXY",
		}
		raw, err := buildSingleNodeRuntimeConfig(cfg, settings, nil, nil, "")
		if err != nil {
			t.Fatalf("buildSingleNodeRuntimeConfig DIRECT failed: %v", err)
		}
		if strings.Contains(raw, `"detour": "proxy"`) {
			t.Fatalf("DIRECT mode must not emit detour=proxy on tailscale endpoint")
		}
		if !strings.Contains(raw, `"preferred_by": "dns-tailscale"`) {
			t.Fatalf("DIRECT mode must still include dns-tailscale preferred_by rule")
		}
	})

	t.Run("invalid controlUrl rejected", func(t *testing.T) {
		settings := model.DefaultAppSettings()
		settings.Tailscale = model.TailscaleConfig{
			Enabled:    true,
			ControlUrl: "ftp://bad.example.com",
		}
		if _, err := buildSingleNodeRuntimeConfig(cfg, settings, nil, nil, ""); err == nil {
			t.Fatalf("expected invalid controlUrl error")
		}
	})

	t.Run("topology policy-group mode keeps tailscale outbound rule", func(t *testing.T) {
		settings := model.DefaultAppSettings()
		settings.PolicyGroupsEnabled = true
		settings.OutboundMode = "RULE"
		settings.Tailscale = model.TailscaleConfig{
			Enabled:    true,
			DetourMode: "PROXY",
		}
		profiles := []model.ProxyProfile{{ID: 1, GroupID: 1, Name: "HK 1", Protocol: model.ProtocolVLESS, Config: cfg}}
		groups := []model.PolicyGroup{
			{ID: 1, Tag: "Proxy", Type: "selector", IncludeAllNodes: true, Selected: "node:1"},
		}
		rules := []model.RoutingRule{
			{ID: 1, Name: "Corp Exit", Enabled: true, DomainSuffixes: "internal.example", Outbound: "tailscale"},
		}
		out, err := config.BuildRuntimeConfigWithTopology(1, profiles, groups, settings, rules, nil, "")
		if err != nil {
			t.Fatalf("BuildRuntimeConfigWithTopology failed: %v", err)
		}
		var doc struct {
			Route struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		if err := json.Unmarshal([]byte(out.ConfigJSON), &doc); err != nil {
			t.Fatalf("unmarshal topology config: %v", err)
		}
		foundTailscaleRule := false
		for _, r := range doc.Route.Rules {
			if ob, _ := r["outbound"].(string); ob == "tailscale" {
				if suffixes, ok := r["domain_suffix"].([]any); ok {
					strs := make([]string, 0, len(suffixes))
					for _, s := range suffixes {
						if str, ok := s.(string); ok {
							strs = append(strs, str)
						}
					}
					if slices.Contains(strs, "internal.example") {
						foundTailscaleRule = true
					}
				}
			}
		}
		if !foundTailscaleRule {
			t.Fatalf("expected internal.example routed to tailscale in topology mode, got:\n%s", out.ConfigJSON)
		}
	})

	t.Run("policy group named tailscale allocates collision-free internal endpoint tag", func(t *testing.T) {
		settings := model.DefaultAppSettings()
		settings.PolicyGroupsEnabled = true
		settings.OutboundMode = "RULE"
		settings.Tailscale = model.TailscaleConfig{
			Enabled:    true,
			DetourMode: "PROXY",
		}
		profiles := []model.ProxyProfile{{ID: 1, GroupID: 1, Name: "HK 1", Protocol: model.ProtocolVLESS, Config: cfg}}
		groups := []model.PolicyGroup{
			{ID: 1, Tag: "tailscale", Type: "selector", IncludeAllNodes: true, Selected: "node:1"},
		}
		rules := []model.RoutingRule{
			{ID: 1, Name: "Built-in TS", Enabled: true, DomainSuffixes: "corp.example", Outbound: "tailscale"},
			{ID: 2, Name: "User Group TS", Enabled: true, DomainSuffixes: "group.example", Outbound: "pg:tailscale"},
		}
		out, err := config.BuildRuntimeConfigWithTopology(1, profiles, groups, settings, rules, nil, "")
		if err != nil {
			t.Fatalf("BuildRuntimeConfigWithTopology failed: %v", err)
		}
		var doc struct {
			Endpoints []struct {
				Type   string `json:"type"`
				Tag    string `json:"tag"`
				Detour string `json:"detour"`
			} `json:"endpoints"`
			Route struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		if err := json.Unmarshal([]byte(out.ConfigJSON), &doc); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if len(doc.Endpoints) != 1 || doc.Endpoints[0].Tag == "tailscale" || doc.Endpoints[0].Tag == "" {
			t.Fatalf("expected collision-free tailscale endpoint tag, got %+v", doc.Endpoints)
		}
		epTag := doc.Endpoints[0].Tag
		assertTailscaleRoutes(t, out.ConfigJSON, epTag)
		if doc.Endpoints[0].Detour != "tailscale" {
			t.Fatalf("expected endpoint detour to still target primary group 'tailscale', got %q", doc.Endpoints[0].Detour)
		}
		var corpOb, groupOb string
		for _, r := range doc.Route.Rules {
			if suffixes, ok := r["domain_suffix"].([]any); ok && len(suffixes) > 0 {
				if suffixes[0] == "corp.example" {
					corpOb, _ = r["outbound"].(string)
				}
				if suffixes[0] == "group.example" {
					groupOb, _ = r["outbound"].(string)
				}
			}
		}
		if corpOb != epTag {
			t.Fatalf("expected corp.example routed to %q, got %q", epTag, corpOb)
		}
		if groupOb != "tailscale" {
			t.Fatalf("expected group.example routed to user policy group 'tailscale', got %q", groupOb)
		}
	})
}
