package config_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// buildAuditConfig builds through the live topology path and returns the
// parsed root object.
func buildAuditConfig(t *testing.T, settings model.AppSettings) map[string]any {
	t.Helper()
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolVLESS
	cfg.Server = "example.com"
	cfg.ServerPort = 443
	cfg.UUID = "11111111-2222-3333-4444-555555555555"
	profiles := []model.ProxyProfile{{ID: 1, GroupID: 1, Name: "Node", Protocol: model.ProtocolVLESS, Config: cfg}}
	built, err := config.BuildRuntimeConfigWithTopology(1, profiles, nil, settings, nil, nil, os.Args[0])
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(built.ConfigJSON), &parsed); err != nil {
		t.Fatal(err)
	}
	return parsed
}

func hasSniffRule(parsed map[string]any) bool {
	route, _ := parsed["route"].(map[string]any)
	rules, _ := route["rules"].([]any)
	for _, r := range rules {
		if rule, _ := r.(map[string]any); rule["action"] == "sniff" {
			return true
		}
	}
	return false
}

// H2: the sniff switch must not be short-circuited by the raw FakeIP switch.
// Sniff is injected iff SniffEnabled or FakeIP is actually in effect
// (TUN + non-DIRECT).
func TestSniffTrigger(t *testing.T) {
	cases := []struct {
		name                string
		tun, sniff, fakeDns bool
		mode                string
		want                bool
	}{
		{"system proxy sniff on fake on", false, true, true, "RULE", true},
		{"system proxy sniff off fake on (was stuck on)", false, false, true, "RULE", false},
		{"system proxy sniff off fake off", false, false, false, "RULE", false},
		{"tun sniff off fake on (fakeip effective)", true, false, true, "RULE", true},
		{"tun sniff off fake off", true, false, false, "RULE", false},
		{"tun direct sniff off fake on (fakeip ineffective)", true, false, true, "DIRECT", false},
		{"global system proxy sniff off fake on", false, false, true, "GLOBAL", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			settings := model.DefaultAppSettings()
			settings.TunEnabled = tc.tun
			settings.SniffEnabled = tc.sniff
			settings.EnableFakeDns = tc.fakeDns
			settings.OutboundMode = tc.mode
			if got := hasSniffRule(buildAuditConfig(t, settings)); got != tc.want {
				t.Fatalf("sniff rule present=%v want %v", got, tc.want)
			}
		})
	}
}

// M1+M2: DNS timeout is pinned to 5s (sing-box default is 10s) and
// reverse_mapping is TUN-only (off in system-proxy mode, where the domain
// already arrives via CONNECT and macOS DNS caching can mis-map).
func TestDnsTimeoutAndReverseMapping(t *testing.T) {
	cases := []struct {
		name        string
		tun         bool
		mode        string
		wantReverse bool
	}{
		{"system proxy rule", false, "RULE", false},
		{"system proxy global", false, "GLOBAL", false},
		{"tun rule", true, "RULE", true},
		{"tun global", true, "GLOBAL", true},
		{"direct", false, "DIRECT", false},
		{"tun direct", true, "DIRECT", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			settings := model.DefaultAppSettings()
			settings.TunEnabled = tc.tun
			settings.OutboundMode = tc.mode
			parsed := buildAuditConfig(t, settings)
			dns, _ := parsed["dns"].(map[string]any)
			if dns == nil {
				t.Fatal("missing dns object")
			}
			if got := dns["timeout"]; got != "5s" {
				t.Fatalf("dns.timeout=%v want 5s", got)
			}
			gotReverse, _ := dns["reverse_mapping"].(bool)
			if gotReverse != tc.wantReverse {
				t.Fatalf("dns.reverse_mapping=%v want %v", dns["reverse_mapping"], tc.wantReverse)
			}
		})
	}
}
