package config

import (
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func dnsServersByTag(t *testing.T, settings model.AppSettings) map[string]map[string]any {
	t.Helper()
	obj, err := buildDnsObjectWithOptions(settings, nil, true, false, map[string]bool{}, nil, false, false, "proxy", false, false, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, raw := range obj["servers"].([]any) {
		srv := raw.(map[string]any)
		out[srv["tag"].(string)] = srv
	}
	return out
}

func TestCampusDirectDnsGroup(t *testing.T) {
	for _, optIn := range []bool{false, true} {
		settings := model.DefaultAppSettings()
		settings.CampusBootstrapEnabled = optIn
		servers := dnsServersByTag(t, settings)
		for tag, addresses := range map[string][]string{
			"dns-direct": {"223.5.5.5", "223.6.6.6"},
			"dns-remote": {"1.1.1.1", "1.0.0.1"},
		} {
			group := servers[tag]
			members, _ := group["servers"].([]string)
			if group["type"] != "hacbox-doh-fallback" || len(members) != 2 || group["allow_plain"] != nil || group["allow_local"] != nil {
				t.Fatalf("unexpected group: %v", group)
			}
			for i, member := range members {
				m := servers[member]
				if m["type"] != "https" || m["server"] != addresses[i] || (tag == "dns-direct" && m["detour"] != nil) || (tag == "dns-remote" && m["detour"] != "proxy") {
					t.Fatalf("unexpected member: %v", m)
				}
			}
		}
	}
}

func TestCustomDnsNotGrouped(t *testing.T) {
	settings := model.DefaultAppSettings()
	settings.DirectDns = "https://dns.example/dns-query"
	settings.RemoteDns = "tls://dns.example"
	servers := dnsServersByTag(t, settings)
	if servers["dns-direct"]["type"] == "hacbox-doh-fallback" || servers["dns-remote"]["type"] == "hacbox-doh-fallback" {
		t.Fatal("custom DNS must not be auto-grouped")
	}
}

func TestCampusEndpointResolverScope(t *testing.T) {
	st := model.AppSettings{CampusBootstrapEnabled: true, DirectDns: defaultDirectDns, RemoteDns: defaultRemoteDns}
	group := []model.ProxyProfile{{Config: model.ProxyConfig{Protocol: model.ProtocolWireGuard, Server: "Gateway.Example"}}}
	peer := map[string]any{"address": "gateway.example"}
	for _, tc := range []struct {
		ep   map[string]any
		want bool
	}{
		{map[string]any{"type": "wireguard", "peers": []any{peer}}, true},
		{map[string]any{"type": "amneziawg", "peers": []any{peer}}, true},
		{map[string]any{"type": "openconnect", "server": "https://gateway.example:443/path"}, true},
		{map[string]any{"type": "openvpn-client", "server": "gateway.example"}, true},
		{map[string]any{"type": "wireguard", "peers": []any{peer, map[string]any{"address": "other.example"}}}, false},
		{map[string]any{"type": "openvpn-client", "server": "gateway.example", "detour": "proxy"}, false},
		{map[string]any{"type": "tailscale", "server": "gateway.example"}, false},
	} {
		root := map[string]any{"route": map[string]any{"default_domain_resolver": "dns-direct"}, "dns": map[string]any{"servers": []any{}}, "endpoints": []any{tc.ep}}
		applyCampusBootstrap(root, st, group)
		if (tc.ep["domain_resolver"] != nil) != tc.want {
			t.Fatal(tc.ep)
		}
	}
}
