package config

import (
	"slices"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacFakeDNSUsesEffectiveTunPolicy(t *testing.T) {
	for _, hostIPv6 := range []bool{false, true} {
		for _, mode := range []string{"DISABLE", "ENABLE", "PREFER", "ONLY"} {
			s := model.DefaultAppSettings()
			s.TunEnabled, s.EnableFakeDns, s.EnableDnsRouting, s.Ipv6Mode = true, true, true, mode
			tun6 := EffectiveTunIPv6(mode, hostIPv6)
			want := mode == "ONLY" || mode == "PREFER" || (mode == "ENABLE" && hostIPv6)
			for _, outbound := range []string{"GLOBAL", "RULE", "DIRECT"} {
				s.OutboundMode = outbound
				rules := []model.RoutingRule{{Enabled: true, Domains: "resolver.example", Outbound: "proxy"}}
				dns, err := buildDnsObjectWithOptions(s, rules, outbound != "DIRECT", false, nil, nil, true, true,
					"proxy", tun6, EffectiveDirectIPv6(mode, hostIPv6), runtimeClientInbounds(true), false)
				if err != nil {
					t.Fatal(err)
				}
				gotServer, gotRules := false, false
				for _, obj := range dns["servers"].([]any) {
					server := obj.(map[string]any)
					if server["tag"] != "dns-fakeip" {
						continue
					}
					gotServer = true
					if server["inet4_range"] != "198.18.0.0/15" || (server["inet6_range"] == "fc00::/18") != want {
						t.Fatalf("mode=%s hostIPv6=%v outbound=%s: wrong address pools %v", mode, hostIPv6, outbound, server)
					}
				}
				items, _ := dns["rules"].([]any)
				for _, item := range items {
					rule := item.(map[string]any)
					if rule["server"] != "dns-fakeip" {
						continue
					}
					gotRules = true
					types, _ := rule["query_type"].([]string)
					if !slices.Contains(types, "A") || slices.Contains(types, "AAAA") != want {
						t.Fatalf("mode=%s hostIPv6=%v outbound=%s: wrong fake DNS types %v", mode, hostIPv6, outbound, types)
					}
				}
				if gotServer != (outbound != "DIRECT") || gotServer != gotRules {
					t.Fatal("resolver and rules disagree")
				}
			}
		}
	}
}

func TestMacDNSBuildersFailClosed(t *testing.T) {
	s := model.DefaultAppSettings()
	s.OutboundMode, s.PolicyGroupsEnabled = "GLOBAL", false
	node := model.ProxyProfile{ID: 1, GroupID: 1, Name: "Test", Protocol: model.ProtocolSOCKS5,
		Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "node.example", ServerPort: 1080}}
	for _, field := range []string{"direct", "remote", "node", "backup"} {
		n, st := node, s
		bad := "https://dns.example:abc/q?token=private"
		switch field {
		case "direct":
			st.DirectDns = "tcp://"
		case "remote":
			st.RemoteDns = bad
		case "node":
			n.Config.ServerDns = bad
		case "backup":
			n.Config.ServerDns = "https://primary.example/q"
			n.Config.ServerDnsFallbacks = []string{bad}
		}
		for _, build := range []func() error{

			func() error {
				_, err := BuildRuntimeConfigWithTopology(1, []model.ProxyProfile{n}, nil, st, nil, nil, "")
				return err
			},
		} {
			if err := build(); err == nil || strings.Contains(err.Error(), "private") {
				t.Fatalf("runtime accepted or leaked bad %s resolver: %v", field, err)
			}
		}
		if field != "remote" {
			if _, err := BuildUrlTestConfig(n.Config, st); err == nil {
				t.Fatalf("probe accepted bad %s resolver", field)
			}
		}
	}
	cfg, err := buildDnsObject(model.AppSettings{}, nil, true, false, nil, nil, false, false)
	if err != nil {
		t.Fatal(err)
	}
	items := cfg["servers"].([]any)
	if items[0].(map[string]any)["server"] != "1.1.1.1" || items[3].(map[string]any)["server"] != "223.5.5.5" {
		t.Fatal("missing legacy DNS must use the desktop defaults")
	}
}

func TestMacCustomLegacyValidation(t *testing.T) {
	s := model.DefaultAppSettings()
	s.OutboundMode, s.PolicyGroupsEnabled = "GLOBAL", false
	for _, bad := range []string{"", "  ", "[]", "{", `{"a":1,"a":2}`} {
		n := model.ProxyProfile{ID: 42, Config: model.ProxyConfig{Protocol: model.ProtocolCustom, RawSingBoxJson: bad}}
		if _, err := BuildRuntimeConfigWithTopology(n.ID, []model.ProxyProfile{n}, nil, s, nil, nil, ""); err == nil || !strings.Contains(err.Error(), "profile 42: invalid CUSTOM") {
			t.Fatalf("legacy record cannot be located: %v", err)
		}
	}
}

func TestMacDNSOverrideFailureIsAtomic(t *testing.T) {
	const base = `{"dns":{"servers":[{"type":"local","tag":"dns-local"}]}}`
	for _, o := range []string{`{"enabled":true,"remoteDns":"https://resolver.example:bad/path?key=secret"}`, `{"enabled":true,"directDns":"tcp://"}`} {
		built := &RuntimeBuildOutput{ConfigJSON: base, PrimaryTag: "proxy"}
		if err := ApplyOverridesToRuntimeBuild(built, o, ""); err == nil || strings.Contains(err.Error(), "secret") || built.ConfigJSON != base {
			t.Fatalf("invalid override applied or leaked: %v", err)
		}
	}
	built := &RuntimeBuildOutput{ConfigJSON: base, PrimaryTag: "proxy"}
	if err := ApplyOverridesToRuntimeBuild(built, `{"enabled":true,"remoteDns":"https://resolver.example:8443/q?tenant=test"}`, ""); err != nil || !strings.Contains(built.ConfigJSON, "/q?tenant=test") || !strings.Contains(built.ConfigJSON, "8443") {
		t.Fatalf("valid override lost path or port: %v", err)
	}
}
