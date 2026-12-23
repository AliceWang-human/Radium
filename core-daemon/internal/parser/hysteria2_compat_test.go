package parser

import (
	"slices"
	"testing"

	"github.com/hacrubin/hacbox/core-shared/subscription"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

func TestHysteria2HoppingAndTLS(t *testing.T) {
	link := "hy2://user:p%2B%2F@[2001:db8::1]:443,8000-8010/?sni=hy.example&alpn=h3#test"
	node, ok := ParseShareLink(link)
	if !ok || node.Config.ServerPort != 443 || node.Config.Password != "user:p+/" {
		t.Fatal("invalid Hysteria2 address or authentication")
	}
	next, ok := ParseShareLink(ExportShareLink(node.Name, node.Config))
	if !ok || !slices.Equal(next.Config.ServerPorts, []string{"443", "8000-8010"}) ||
		!slices.Equal(next.Config.Alpn, []string{"h3"}) {
		t.Fatal("lost port hopping or ALPN on reimport")
	}
	for _, spec := range []string{"443,0", "9000-8000", "1-65536", "443,"} {
		if _, ok := ParseShareLink("hy2://pass@host:" + spec); ok {
			t.Fatalf("accepted malformed port list %q", spec)
		}
	}
	cfg := topology.ProxyConfig{Server: "hy.example", UtlsFingerprint: "chrome", Sni: "hy.example"}
	ob := topology.BuildProxyOutbound(cfg, "HYSTERIA2", "proxy", "", "", "")
	tls := ob["tls"].(map[string]any)
	if tls["utls"] != nil || tls["server_name"] != cfg.Sni || tls["enabled"] != true {
		t.Fatal("Hysteria2 needs QUIC TLS without uTLS")
	}
}

func TestHysteria2ServerPortsWithoutSinglePort(t *testing.T) {
	raw := `{"outbounds":[{"type":"hysteria2","tag":"hy","server":"hy.example",
		"server_ports":["8000:8010","443:443"],"password":"demo","tls":{"enabled":true}}]}`
	nodes := ParseSubscriptionContent(raw)
	if len(nodes) != 1 || nodes[0].Config.ServerPort != 8000 || len(nodes[0].Config.ServerPorts) != 2 {
		t.Fatal("lost server_ports during node import")
	}
	bundle, err := subscription.ParseFullConfig(raw)
	if err != nil || len(bundle.Proxies) != 1 || bundle.Proxies[0].Config.ServerPort != 8000 {
		t.Fatalf("lost server_ports during full import: %v", err)
	}
}
