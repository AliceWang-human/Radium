package config

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	coreruntime "github.com/hacrubin/hacbox/core-shared/runtime"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

func TestIsGlobalUnicastIPv6(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"2001:db8:85a3::1", true},
		{"2001:db8:1:2::f", true},
		{"2606:4700:4700::1111", true},
		{"fc00:1234:5678::12", false},
		{"fdfe:dcba:9877::1", false},
		{"fe80::1", false},
		{"::1", false},
		{"::", false},
		{"2001:0:4136:e378::1", false},
		{"2002:c000:204::1", false},
		{"::ffff:192.0.2.1", false},
		{"192.0.2.1", false},
	}
	for _, tc := range cases {
		parsed := netip.MustParseAddr(tc.addr)
		if got := IsGlobalUnicastIPv6(parsed); got != tc.want {
			t.Fatalf("IsGlobalUnicastIPv6(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestEffectiveIPv6Policy(t *testing.T) {
	if EffectiveTunIPv6("ENABLE", false) {
		t.Fatal("ENABLE without host IPv6 must disable TUN IPv6")
	}
	if !EffectiveTunIPv6("ENABLE", true) {
		t.Fatal("ENABLE with host IPv6 must keep TUN IPv6")
	}
	if EffectiveDirectIPv6("PREFER", false) {
		t.Fatal("PREFER without host IPv6 must suppress direct IPv6")
	}
	if !EffectiveTunIPv6("PREFER", false) {
		t.Fatal("PREFER should retain TUN IPv6 for proxied FakeIPv6")
	}
	if !EffectiveDirectIPv6("ONLY", false) {
		t.Fatal("ONLY must force direct IPv6")
	}
	if EffectiveTunIPv6("DISABLE", true) || EffectiveDirectIPv6("DISABLE", true) {
		t.Fatal("DISABLE must turn off both TUN and direct IPv6")
	}
}

func TestIPv4OnlyAdaptedDNSValidatesWithSingBox(t *testing.T) {
	settings := model.DefaultAppSettings()
	settings.TunEnabled = true
	settings.OutboundMode = "RULE"
	settings.Ipv6Mode = "ENABLE"
	settings.EnableFakeDns = true
	settings.EnableDnsRouting = true

	rules := []model.RoutingRule{
		{ID: 1, Name: "CN", Enabled: true, DomainSuffixes: "jd.com,360buyimg.com", Outbound: "direct"},
	}

	dnsObj, err := buildDnsObjectWithOptions(
		settings,
		rules,
		true,
		false,
		map[string]bool{},
		nil,
		true,
		true,
		"proxy",
		false, // tunIPv6 = false (IPv4-only host)
		false, // directIPv6 = false
		[]string{"tun-in", "mixed-in"},
		false,
	)

	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"dns": dnsObj,
		"inbounds": []any{
			map[string]any{"type": "tun", "tag": "tun-in", "address": []string{"172.19.0.1/30"}},
			map[string]any{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890},
		},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "proxy"},
			map[string]any{
				"type": "direct",
				"tag":  "direct",
				"domain_resolver": map[string]any{
					"server":   "dns-direct",
					"strategy": "ipv4_only",
				},
			},
		},
		"route": map[string]any{
			"final":                   "proxy",
			"default_domain_resolver": "dns-direct",
		},
	}

	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal doc: %v", err)
	}
	ctx := box.Context(context.Background(), include.InboundRegistry(), include.OutboundRegistry(),
		include.EndpointRegistry(), coreruntime.WrapDNSTransportRegistry(include.DNSTransportRegistry()),
		include.ServiceRegistry(), include.CertificateProviderRegistry())
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		t.Fatalf("sing-box failed to parse IPv4-adapted DNS config: %v\n%s", err, string(raw))
	}
	if opts.DNS == nil || len(opts.DNS.Rules) == 0 {
		t.Fatal("expected non-empty DNS rules")
	}
}
