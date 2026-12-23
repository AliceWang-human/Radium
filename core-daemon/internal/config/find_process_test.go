package config_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestFindProcessGating(t *testing.T) {
	vlessCfg := model.DefaultProxyConfig()
	vlessCfg.Protocol = model.ProtocolVLESS
	vlessCfg.Server = "example.com"
	vlessCfg.ServerPort = 443
	vlessCfg.UUID = "11111111-2222-3333-4444-555555555555"
	profiles := []model.ProxyProfile{{ID: 1, GroupID: 1, Name: "Node", Protocol: model.ProtocolVLESS, Config: vlessCfg}}

	cases := []struct {
		name      string
		tun       bool
		mode      string
		rules     []model.RoutingRule
		low, want bool
	}{
		{"default system proxy", false, "RULE", nil, false, true},
		{"default global", false, "GLOBAL", nil, false, true},
		{"default direct", false, "DIRECT", nil, false, true},
		{"low overhead", false, "RULE", nil, true, false},
		{"name", false, "RULE", []model.RoutingRule{{Name: "p", Enabled: true, ProcessNames: "Codex", Outbound: "direct"}}, true, true},
		{"path", false, "RULE", []model.RoutingRule{{Name: "p", Enabled: true, ProcessPaths: "/usr/bin/curl", Outbound: "direct"}}, true, true},
		{"regex", false, "RULE", []model.RoutingRule{{Name: "p", Enabled: true, ProcessPathRegexes: "^/Applications/", Outbound: "direct"}}, true, true},
		{"disabled rule", false, "RULE", []model.RoutingRule{{Name: "p", Enabled: false, ProcessNames: "Codex", Outbound: "direct"}}, true, false},
		{"tun", true, "RULE", nil, true, true},
		{"tun global", true, "GLOBAL", nil, true, true},
		{"global", false, "GLOBAL", nil, true, false},
		{"direct", false, "DIRECT", nil, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			settings := model.DefaultAppSettings()
			settings.TunEnabled = tc.tun
			settings.LowOverheadMode = tc.low
			settings.OutboundMode = tc.mode
			built, err := config.BuildRuntimeConfigWithTopology(1, profiles, nil, settings, tc.rules, nil, os.Args[0])
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			var parsed map[string]any
			if err := json.Unmarshal([]byte(built.ConfigJSON), &parsed); err != nil {
				t.Fatal(err)
			}
			route := parsed["route"].(map[string]any)
			if got := route["find_process"]; got != tc.want {
				t.Fatalf("find_process=%v want %v", got, tc.want)
			}
		})
	}
}
