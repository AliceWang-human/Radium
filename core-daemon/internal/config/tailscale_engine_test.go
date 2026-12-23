//go:build with_tailscale

package config_test

import (
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestTailscaleSingBoxEngineValidation(t *testing.T) {
	cfg := model.ProxyConfig{
		Protocol:   model.ProtocolVLESS,
		Server:     "203.0.113.10",
		ServerPort: 443,
		UUID:       "11111111-1111-1111-1111-111111111111",
		TlsEnabled: true,
		Sni:        "example.com",
	}
	eng := engine.New(t.TempDir(), t.TempDir())

	t.Run("rule mode with tailscale endpoint and url-test", func(t *testing.T) {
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
		checkDesktopConfig(t, eng, raw, settings)
		urlTestJSON, err := config.BuildBatchUrlTestConfig([]model.ProxyProfile{{ID: 1, Config: cfg}}, settings)
		if err != nil {
			t.Fatalf("BuildBatchUrlTestConfig failed: %v", err)
		}
		if err := eng.CheckConfig(urlTestJSON); err != nil {
			t.Fatalf("real sing-box CheckConfig rejected URL test config with Tailscale enabled: %v", err)
		}
	})

	t.Run("direct mode with tailscale endpoint", func(t *testing.T) {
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
		if err := eng.CheckConfig(raw); err != nil {
			t.Fatalf("real sing-box CheckConfig rejected DIRECT Tailscale config: %v", err)
		}
	})

	t.Run("topology mode with conflicting policy group tag named tailscale", func(t *testing.T) {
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
			{ID: 1, Name: "Corp Exit", Enabled: true, DomainSuffixes: "internal.example", Outbound: "tailscale"},
			{ID: 2, Name: "User Group", Enabled: true, DomainSuffixes: "user.example", Outbound: "pg:tailscale"},
		}
		out, err := config.BuildRuntimeConfigWithTopology(1, profiles, groups, settings, rules, nil, "")
		if err != nil {
			t.Fatalf("BuildRuntimeConfigWithTopology failed: %v", err)
		}
		if err := eng.CheckConfig(out.ConfigJSON); err != nil {
			t.Fatalf("real sing-box CheckConfig rejected colliding policy group + Tailscale config: %v\n%s", err, out.ConfigJSON)
		}
	})
}
