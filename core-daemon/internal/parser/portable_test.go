package parser

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-shared/subscription"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

func TestNetworkOptionsPreserveWireSemantics(t *testing.T) {
	for _, tc := range []struct {
		source    string
		version   int
		transport string
	}{
		{"proxies:\n  - {name: test, type: naive, server: example.net, port: 443, username: u, password: sample, udp-over-tcp: true}", 1, ""},
		{"proxies:\n  - {name: test, type: naive, server: example.net, port: 443, username: u, password: sample, udp-over-tcp: true, udp-over-tcp-version: 2}", 2, ""},
		{"proxies:\n  - {name: test, type: masque, server: example.net, port: 443, network: http2}", 0, "h2"},
		{`{"outbounds":[{"tag":"test","type":"masque","server":"example.net","server_port":443,"transport":"http3"}]}`, 0, "h3"},
		{`{"outbounds":[{"tag":"test","type":"naive","server":"example.net","server_port":443,"udp_over_tcp":true}]}`, 2, ""},
		{`{"outbounds":[{"tag":"test","type":"naive","server":"example.net","server_port":443,"udp_over_tcp":{"enabled":true,"version":1}}]}`, 1, ""},
	} {
		b, err := subscription.ParseFullConfig(tc.source)
		if err != nil || len(b.Proxies) != 1 {
			t.Fatalf("parse: %v", err)
		}
		var cfg topology.ProxyConfig
		buf, _ := json.Marshal(b.Proxies[0].Config)
		if err = json.Unmarshal(buf, &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.NaiveUotVersion != tc.version || cfg.NaiveUot != (tc.version > 0) || cfg.MasqueNetwork != tc.transport {
			t.Fatalf("got %s %d %q", cfg.Protocol, cfg.NaiveUotVersion, cfg.MasqueNetwork)
		}
		ob := topology.BuildProxyOutbound(cfg, cfg.Protocol, "p", "", "", "")
		if tc.version > 0 && ob["udp_over_tcp"].(map[string]any)["version"] != tc.version {
			t.Fatal("version lost")
		}
		if tc.transport != "" && ob["transport"] != tc.transport {
			t.Fatal("transport lost")
		}
	}
	for _, src := range []string{"naive+https://demo:sample@node.example:443/?uot-version=1#demo", "naive+https://demo:sample@node.example:443/?uot-version=2#demo", "masque://198.51.100.14:2408?transport=h2&uri=https://cloudflareaccess.com&mtu=1280#demo"} {
		node, ok := ParseShareLink(src)
		if !ok {
			t.Fatal("fixture")
		}
		link, fields := ShareLinkDetails("demo", node.Config)
		if link == "" {
			t.Errorf("%s lost %v", node.Config.Protocol, fields)
		}
	}
}
func TestShareLinkDetailsNeverContainValues(t *testing.T) {
	p, ok := ParseShareLink("socks5://u:sample@example.net:1080#demo")
	if !ok {
		t.Fatal("fixture")
	}
	p.Config.DetourRef = "another private node"
	link, f := ShareLinkDetails("example", p.Config)
	if link != "" || strings.Join(f, ",") != "detourRef" {
		t.Fatal("detour")
	}
	p.Config.DetourRef = ""
	p.Config.TransportHeaders = map[string][]string{"private-value": {"secret"}}
	link, f = ShareLinkDetails("example", p.Config)
	if link != "" || !strings.Contains(strings.Join(f, ","), "transportHeaders") || strings.Contains(strings.Join(f, ","), "private") {
		t.Fatal("header loss", f)
	}
}
func TestMacLinkParameterRoundTrip(t *testing.T) {
	const uuid = "11111111-2222-4333-8444-555555555555"
	for _, input := range []string{
		"tuic://" + uuid + ":test@lab.example.invalid:443?congestion_control=bbr&alpn=h3#Lab",
		"tuic://" + uuid + ":test@lab.example.invalid:443?alpn=h3,h2&reduce_rtt=1#Lab",
		"vless://" + uuid + "@lab.example.invalid:443?security=tls&type=grpc&serviceName=lab&mode=gun#Lab",
		"hy2://example@lab.example.invalid:443?obfs=salamander&obfs_password=sample#Lab",
	} {
		node, ok := ParseShareLink(input)
		if !ok {
			t.Fatal("parse")
		}
		link, lost := ShareLinkDetails(node.Name, node.Config)
		again, ok := ParseShareLink(link)
		if link == "" || !ok || !configsRoundTripEquivalent(node.Config, again.Config) {
			t.Errorf("%s failed to round-trip %v", node.Config.Protocol, lost)
		}
		if strings.HasPrefix(input, "hy2://") && node.Config.ObfsPassword != "sample" {
			t.Fatal("missing alias")
		}
	}
}

func TestHysteria2PortableBandwidth(t *testing.T) {
	p, ok := ParseShareLink("hy2://password@example.org:443?upmbps=23&downmbps=79")
	if !ok {
		t.Fatal("invalid fixture")
	}
	p.Config.ObfsType = " NONE "
	link, diff := ShareLinkDetails("example", p.Config)
	q, ok := ParseShareLink(link)
	if !ok || len(diff) > 0 || q.Config.UpMbps != 23 || q.Config.DownMbps != 79 || q.Config.ObfsType != "" {
		t.Fatal("lost bandwidth", diff)
	}
	p.Config.ServerDns = "https://dns.example.org/dns-query"
	if link, diff := ShareLinkDetails("example", p.Config); link != "" || len(diff) == 0 {
		t.Fatal("discarded node resolver")
	}
}
