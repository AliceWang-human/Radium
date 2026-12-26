package parser

import (
	"github.com/hacrubin/hacbox/core-shared/subscription"
	"testing"
)

func TestReviewShareNameDecodedOnce(t *testing.T) {
	for _, raw := range []string{
		"socks5://example.invalid:1080", "ssh://alice@example.invalid:22",
		"trojan://sample@example.invalid:443", "vless://test@example.invalid:443",
		"http://alice:sample@example.invalid:3128",
	} {
		const want = "A+B %20 线路"
		uri := raw + "#A%2BB+%2520%20%E7%BA%BF%E8%B7%AF"
		p, ok := ParseShareLink(uri)
		if !ok || p.Name != want {
			t.Errorf("unexpected name for %s", raw)
			continue
		}
		if raw[:4] != "http" {
			other, ok := subscription.ParseProviderLink(uri)
			if !ok || other.Name != want {
				t.Errorf("unexpected provider name for %s", raw)
			}
		}
		saved := ExportShareLink(want, p.Config)
		again, ok := ParseShareLink(saved)
		if !ok || again.Name != want {
			t.Errorf("name not preserved on export for %s", raw)
		}
	}
}

func TestReviewShareTransportRoundTrip(t *testing.T) {
	for _, uri := range []string{
		"vless://test@example.invalid:443?security=tls&alpn=h2%2Chttp%2F1.1&packetEncoding=packetaddr&type=ws&path=%2Fchannel&ed=2048#one",
		"trojan://sample%3A@example.invalid:443?alpn=http%2F1.1&type=ws&host=example.invalid&path=%2Fchannel&ed=16#two",
		"anytls://sample%3A@example.invalid:443?alpn=h2#three",
	} {
		node, ok := ParseShareLink(uri)
		if !ok {
			t.Fatal("expected valid share fixture")
		}
		link := ExportShareLink(node.Name, node.Config)
		after, ok := ParseShareLink(link)
		if !ok || after.Name != node.Name || !configsRoundTripEquivalent(node.Config, after.Config) {
			t.Errorf("lost %s transport or credentials on export", node.Config.Protocol)
		}
	}
}
