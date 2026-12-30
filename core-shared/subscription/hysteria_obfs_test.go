package subscription

import (
	"fmt"
	"github.com/hacrubin/hacbox/core-shared/topology"
	"testing"
)

func TestHysteria2ObfsFormatsAndExistingProfiles(t *testing.T) {
	for _, v := range []struct {
		kind, pass string
		rejected   bool
	}{
		{"", "", false}, {"none", "", false}, {"NONE", "", false}, {"salamander", "demo", false}, {"Salamander", "demo", false}, {"gecko", "demo", false}, {"Gecko", "demo", false}, {"salamander", "", true}, {"unknown", "demo", true},
	} {
		uri := fmt.Sprintf("hy2://demo@node.example:443?obfs=%s&obfs-password=%s#demo", v.kind, v.pass)
		link, ok := ParseProviderLink(uri)
		if !ok {
			t.Fatalf("link parse: %q", v.kind)
		}
		yaml := fmt.Sprintf("proxies:\n  - { name: demo, type: hysteria2, server: node.example, port: 443, password: demo, obfs: '%s', obfs-password: '%s' }\n", v.kind, v.pass)
		clash, err := ParseNodesConfig(yaml)
		if err != nil || len(clash.Proxies) != 1 {
			t.Fatalf("yaml parse: %q %v", v.kind, err)
		}
		raw := fmt.Sprintf(`{"outbounds":[{"type":"hysteria2","tag":"demo","server":"node.example","server_port":443,"password":"demo","obfs":{"type":%q,"password":%q}}]}`, v.kind, v.pass)
		box, err := ParseNodesConfig(raw)
		if err != nil || len(box.Proxies) != 1 {
			t.Fatalf("json parse: %q %v", v.kind, err)
		}
		for _, p := range []ParsedProxy{*link, clash.Proxies[0], box.Proxies[0]} {
			want := topology.Hysteria2Obfs(v.kind)
			if p.Config.ObfsType != want {
				t.Fatalf("raw obfs survived import: %q", v.kind)
			}
			p.Config.ObfsType = " " + v.kind + " " // saved profile
			err := topology.CompatibilityError(p.Config)
			if (err != nil) != v.rejected {
				t.Errorf("unexpected: %q %v", v.kind, err)
			}
			out := topology.BuildProxyOutbound(p.Config, p.Config.Protocol, "demo", "", "", "")
			if obfs, _ := out["obfs"].(map[string]any); (want == "" && obfs != nil) || (want != "" && obfs["type"] != want) {
				t.Errorf("missing field: %q", v.kind)
			}
		}
		t.Logf("link/YAML/JSON obfs=%q hasPassword=%t rejected=%t", v.kind, v.pass != "", v.rejected)
	}
}

func TestNaiveQUICFingerprintCompatibility(t *testing.T) {
	n, ok := ParseProviderLink("naive+quic://demo:demo@node.example:443/?fp=chrome")
	if !ok || topology.CompatibilityError(n.Config) == nil {
		t.Fatal("accepted unsupported QUIC options")
	}
	n.Config.NaiveQuic = false
	if err := topology.CompatibilityError(n.Config); err != nil {
		t.Fatal(err)
	}
	n.Config.NaiveQuic = true
	n.Config.UtlsFingerprint = ""
	if err := topology.CompatibilityError(n.Config); err != nil {
		t.Fatal(err)
	}
}
