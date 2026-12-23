package parser

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/subscription"
	"github.com/hacrubin/hacbox/core-shared/xhttp"
)

func TestExtendedSubscriptionRoundTrip(t *testing.T) {
	for _, link := range []string{
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=mlkem768x25519plus.native.1rtt.test&type=ws&ed=1024&eh=Sec-WebSocket-Protocol#ws",
		"hysteria2+realm://a%3Ab@example.com/cabin?auth=p%2Bq&stun=a:3478&stun=b:3478#lab",
		"openconnect://a:p%2Bq@example.com:443/staff?flavor=gp&auth_group=dev&no_udp=1#oc",
	} {
		node, ok := ParseShareLink(link)
		if !ok {
			t.Fatal("cannot parse test link")
		}
		next, ok := ParseShareLink(ExportShareLink(node.Name, node.Config))
		if !ok {
			t.Fatal("cannot reimport", node.Name)
		}
		c := next.Config
		switch node.Config.Protocol {
		case model.ProtocolVLESS:
			if !strings.HasPrefix(c.VlessEncryption, "mlkem768") || c.WsEarlyData != 1024 || c.WsEarlyDataHeader != "Sec-WebSocket-Protocol" {
				t.Fatal("lost VLESS or WS parameters")
			}
		case model.ProtocolHysteria2:
			if c.RealmToken != "a:b" || c.Password != "p+q" || c.RealmId != "cabin" || len(c.RealmStun) != 2 {
				t.Fatal("realm credentials or repeated STUN parameters changed")
			}
		case model.ProtocolOpenConnect:
			if c.OcFlavor != "gp" || c.OcPath != "/staff" || c.OcAuthGroup != "dev" || c.Password != "p+q" || !c.OcNoUdp {
				t.Fatal("lost OpenConnect options")
			}
			c.OcKey = "private"
			if ExportShareLink(node.Name, c) != "" {
				t.Fatal("private client keys must stay local")
			}
		}
	}
}

func TestAmneziaWireGuardImport(t *testing.T) {
	raw := `[Interface]
Address = 10.0.0.2/32
PrivateKey = example
Jc = 4
S4 = 10
H1 = 1100-1199
[Peer]
PublicKey = peer
Endpoint = example.com:51820`
	items := ParseSubscriptionContent(raw)
	if len(items) != 1 || items[0].Config.WgAmnezia["h1"] != "1100-1199" {
		t.Fatal("AmneziaWG was silently reduced to WireGuard")
	}
	next, ok := ParseShareLink(ExportShareLink(items[0].Name, items[0].Config))
	if !ok || next.Config.WgAmnezia["s4"] != "10" {
		t.Fatal("AWG 2.0 configuration lost on share")
	}
}

func TestExtendedJSONSubscription(t *testing.T) {
	raw := `{
	  "endpoints":[{"type":"openconnect","server":"https://gateway.example/staff","username":"test","flavor":"anyconnect","tls":{"peer_fingerprint":["pin"]}}],
	  "outbounds":[
	    {"type":"hysteria2","password":"pw","realm":{"server_url":"https://coord.example","realm_id":"lab","stun_servers":["a:3478"]},"tls":{"enabled":true}},
	    {"type":"vless","server":"example.org","server_port":443,"uuid":"abc","encryption":"test","transport":{"type":"xhttp","xmux":{"maxConcurrency":2}}}
	  ]
	}`
	items := ParseSubscriptionContentWithOptions(raw, true)
	bundle, err := subscription.ParseFullConfig(raw)
	if err != nil || len(items) != 3 || len(bundle.Proxies) != 3 {
		t.Fatalf("subscription mismatch: %d nodes, %v", len(items), err)
	}
	for i, item := range items {
		c, full := item.Config, bundle.Proxies[i].Config
		if c.Server != full.Server || c.OcPath != full.OcPath || c.RealmId != full.RealmId || c.XhttpExtra != full.XhttpExtra || c.VlessEncryption != full.VlessEncryption {
			t.Errorf("full and nodes-only imports differ for %s", c.Protocol)
		}
	}
}

func TestM3M5ParserRegressionGuards(t *testing.T) {
	// 1. pinSHA256 must be rejected explicitly (Option A) rather than silently dropped.
	if node, ok := ParseShareLink("hy2://pw@hy.example:443?insecure=1&pinSHA256=" + strings.Repeat("11", 32) + "#Pin"); ok || node != nil {
		t.Fatalf("pinSHA256 link must be rejected, got ok=%v node=%+v", ok, node)
	}

	// 2. Realm URL with embedded userinfo must not leak credentials on export; IPv6 host keeps brackets.
	badRealm := model.DefaultProxyConfig()
	badRealm.Protocol = model.ProtocolHysteria2
	badRealm.RealmUrl = "https://demo:synthetic@coord.example:443"
	badRealm.RealmId = "lab"
	badRealm.RealmToken = "tok"
	if exported := ExportShareLink("RealmLeak", badRealm); exported != "" {
		t.Fatalf("realm URL with embedded userinfo must be rejected on export, got %q", exported)
	}
	v6Realm := model.DefaultProxyConfig()
	v6Realm.Protocol = model.ProtocolHysteria2
	v6Realm.RealmUrl = "https://[2001:db8::1]:8443"
	v6Realm.RealmId = "lab"
	v6Realm.RealmToken = "tok"
	v6Exported := ExportShareLink("RealmV6", v6Realm)
	if !strings.Contains(v6Exported, "@[2001:db8::1]:8443/lab") {
		t.Fatalf("IPv6 realm export lost brackets/port: %s", v6Exported)
	}

	// 2. OpenConnect without credentials or path must export cleanly without ":@" or trailing "/".
	ocBare, ok := ParseShareLink("openconnect://oc.example:443?flavor=anyconnect#BareOC")
	if !ok || ocBare.Config.OcPath != "" {
		t.Fatalf("bare openconnect parse failed: ok=%v cfg=%+v", ok, ocBare)
	}
	exportedOC := ExportShareLink(ocBare.Name, ocBare.Config)
	if strings.Contains(exportedOC, ":@") || strings.Contains(exportedOC, ":443/?") {
		t.Fatalf("openconnect export produced dirty empty auth/path: %s", exportedOC)
	}
	reOC, ok := ParseShareLink(exportedOC)
	if !ok || reOC.Config.OcPath != "" || reOC.Config.Username != "" || reOC.Config.Password != "" {
		t.Fatalf("bare openconnect round-trip mismatch: ok=%v cfg=%+v", ok, reOC)
	}

	// 3. WireGuard share link amnezia query param accepts numeric JSON values (matching Android).
	wgNum, ok := ParseShareLink(`wireguard://PRIV@198.51.100.1:51820?publickey=PUB&amnezia=%7B%22jc%22%3A5%2C%22h1%22%3A%22100-200%22%7D#AWGNum`)
	if !ok || wgNum.Config.WgAmnezia["jc"] != "5" || wgNum.Config.WgAmnezia["h1"] != "100-200" {
		t.Fatalf("numeric amnezia query JSON failed: ok=%v cfg=%+v", ok, wgNum)
	}

	// 4. Negative wsEarlyData is clamped to 0 without injecting default header.
	vlNeg, ok := ParseShareLink("vless://11111111-2222-3333-4444-555555555555@example.com:443?type=ws&ed=-5#NegED")
	if !ok || vlNeg.Config.WsEarlyData != 0 || vlNeg.Config.WsEarlyDataHeader != "" {
		t.Fatalf("negative ed was not clamped: ok=%v cfg=%+v", ok, vlNeg)
	}
}

func TestXhttpTLSAcrossLevelsFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name         string
		outer, inner bool
	}{
		{"outer_strict", false, true},
		{"inner_strict", true, false},
		{"both_strict", false, false},
		{"both_allow", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := subscription.NormalizeClashXhttpExtra(map[string]any{
				"download-settings": map[string]any{
					"security":         "tls",
					"skip-cert-verify": tc.outer,
					"tls-settings":     map[string]any{"allow-insecure": tc.inner},
				},
			})
			opts := xhttp.Options{Extra: json.RawMessage(raw)}
			if err := opts.ApplyExtra(); err != nil {
				t.Fatal(err)
			}
			if opts.Download == nil {
				t.Fatal("missing download settings")
			}
			want := tc.outer && tc.inner
			if opts.Download.TLS.AllowInsecure != want {
				t.Fatalf("outer=%v inner=%v yielded allowInsecure=%v, want %v", tc.outer, tc.inner, opts.Download.TLS.AllowInsecure, want)
			}
		})
	}
}

func TestAWGCaseDuplicateRejected(t *testing.T) {
	rawLink := "wireguard://PRIV@198.51.100.1:51820?publickey=PUB&amnezia=%7B%22Jc%22%3A4%2C%22jc%22%3A5%7D"
	for range 512 {
		if item, ok := ParseShareLink(rawLink); ok {
			t.Fatalf("duplicate AWG share-link keys were accepted: %+v", item.Config.WgAmnezia)
		}
	}

	rawConf := "[Interface]\nPrivateKey = PRIV\nJc = 4\njc = 5\n[Peer]\nPublicKey = PUB\nEndpoint = 198.51.100.1:51820\n"
	if items := ParseSubscriptionContent(rawConf); len(items) != 0 {
		t.Fatalf("duplicate AWG .conf keys were accepted: %+v", items)
	}

	rawJSON := `{"endpoints":[{"type":"amneziawg","tag":"dup","private_key":"PRIV","amnezia":{"Jc":"4","jc":"5"},"peers":[{"address":"198.51.100.1","port":51820,"public_key":"PUB"}]}],"outbounds":[{"type":"socks","tag":"ok","server":"198.51.100.2","server_port":1080}]}`
	items := ParseSubscriptionContentWithOptions(rawJSON, true)
	if len(items) != 1 || items[0].Name != "ok" {
		t.Fatalf("duplicate AWG JSON keys were not rejected in nodesOnly: %+v", items)
	}
	bundle, err := subscription.ParseFullConfig(rawJSON)
	if err != nil || len(bundle.Proxies) != 1 || bundle.Proxies[0].Name != "ok" {
		t.Fatalf("duplicate AWG JSON keys were not rejected in full config: err=%v proxies=%+v", err, bundle.Proxies)
	}

	rawClash := "proxies:\n  - name: dup\n    type: wireguard\n    server: 198.51.100.1\n    port: 51820\n    private-key: PRIV\n    public-key: PUB\n    amnezia-wg-option:\n      Jc: 4\n      jc: 5\n"
	if items := ParseSubscriptionContent(rawClash); len(items) != 0 {
		t.Fatalf("duplicate AWG Clash YAML keys were accepted: %+v", items)
	}
}

func TestRealmGatewayPathRefusesLossyExport(t *testing.T) {
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolHysteria2
	cfg.Server = "coord.example"
	cfg.RealmUrl = "https://coord.example/gateway"
	cfg.RealmId = "lab"
	cfg.RealmToken = "unit"
	cfg.Password = "unit"
	if exported := ExportShareLink("realm", cfg); exported != "" {
		t.Fatalf("expected empty export for realm gateway with path, got %q", exported)
	}

	cfg.RealmUrl = "https://coord.example/"
	exported := ExportShareLink("realm", cfg)
	if exported == "" {
		t.Fatal("trailing slash root realm URL should still export cleanly")
	}
	restored, ok := ParseShareLink(exported)
	if !ok || restored.Config.RealmUrl != "https://coord.example" {
		t.Fatalf("root realm export round-trip failed: ok=%v cfg=%+v", ok, restored)
	}
}

func TestGoAllPinSHA256ValuesRejected(t *testing.T) {
	pin := strings.Repeat("11", 32)
	for _, q := range []string{
		"pinSHA256=" + pin + "&pinSHA256=",
		"pinSHA256=&pinSHA256=" + pin,
		"PINSHA256=" + pin + "&pinsha256=",
	} {
		if _, ok := ParseShareLink("hy2://pw@hy.example:443?insecure=1&" + q); ok {
			t.Fatalf("accepted pinSHA256 query %q", q)
		}
	}
}

func TestInvalidOnlyJSONDoesNotFallBackToCustom(t *testing.T) {
	invalidCases := []struct{ name, raw string }{
		{"realm", `{"outbounds":[{"type":"hysteria2","tag":"bad","password":"pw","realm":{"server_url":"https://demo:synthetic@coord.example","realm_id":"lab","stun_servers":["stun.example:3478"]},"tls":{"enabled":true}}]}`},
		{"awg", `{"endpoints":[{"type":"amneziawg","tag":"dup","private_key":"PRIV","amnezia":{"Jc":"4","jc":"5"},"peers":[{"address":"198.51.100.1","port":51820,"public_key":"PUB"}]}]}`},
		{"openconnect", `{"endpoints":[{"type":"openconnect","tag":"bad-oc","server":"http://gateway.example/staff"}]}`},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if !IsRejectedOnlySingBoxJSON(tc.raw) {
				t.Fatalf("expected IsRejectedOnlySingBoxJSON=true for %s", tc.name)
			}
			if nodes := ParseSubscriptionContentWithOptions(tc.raw, true); len(nodes) != 0 {
				t.Fatalf("nodesOnly accepted rejected-only JSON as %+v", nodes)
			}
			if nodes := ParseSubscriptionContent(tc.raw); len(nodes) != 0 {
				t.Fatalf("default parse wrapped rejected-only JSON as %+v", nodes)
			}
		})
	}
	// Unknown native sing-box custom outbound/endpoint types must still keep CUSTOM fallback.
	for _, raw := range []string{
		`{"outbounds":[{"type":"tor","tag":"proxy"}]}`,
		`{"outbounds":[{"type":"direct"}],"endpoints":[{"type":"tailscale"}]}`,
	} {
		if IsRejectedOnlySingBoxJSON(raw) {
			t.Fatalf("custom sing-box config misclassified as rejected: %s", raw)
		}
		nodes := ParseSubscriptionContentWithOptions(raw, true)
		if len(nodes) != 1 || nodes[0].Config.Protocol != model.ProtocolCustom {
			t.Fatalf("custom sing-box config lost CUSTOM fallback: %+v", nodes)
		}
	}
}

func TestAWGConfOptionalBlankTemplateAndDuplicate(t *testing.T) {
	rawBlankI1 := "[Interface]\nPrivateKey = PRIV\nJc = 4\nJmin = 12\nJmax = 42\nI1 =\n[Peer]\nPublicKey = PUB\nEndpoint = 198.51.100.1:51820\n"
	nodes := ParseSubscriptionContentWithOptions(rawBlankI1, true)
	if len(nodes) != 1 {
		t.Fatalf("expected blank optional I1 to import cleanly, got %d nodes", len(nodes))
	}
	if _, hasI1 := nodes[0].Config.WgAmnezia["i1"]; hasI1 {
		t.Fatalf("blank optional I1 should be omitted, got %+v", nodes[0].Config.WgAmnezia)
	}
	if nodes[0].Config.WgAmnezia["jc"] != "4" || nodes[0].Config.WgAmnezia["jmax"] != "42" {
		t.Fatalf("valid AWG params lost: %+v", nodes[0].Config.WgAmnezia)
	}

	rawDupI1 := "[Interface]\nPrivateKey = PRIV\nJc = 4\nI1 =\ni1 = <c>\n[Peer]\nPublicKey = PUB\nEndpoint = 198.51.100.1:51820\n"
	if dupNodes := ParseSubscriptionContentWithOptions(rawDupI1, true); len(dupNodes) != 0 {
		t.Fatalf("duplicate I1/i1 across blank line was accepted: %+v", dupNodes)
	}

	rawBlankJc := "[Interface]\nPrivateKey = PRIV\nJc =\n[Peer]\nPublicKey = PUB\nEndpoint = 198.51.100.1:51820\n"
	if badNodes := ParseSubscriptionContentWithOptions(rawBlankJc, true); len(badNodes) != 0 {
		t.Fatalf("blank required numeric Jc was accepted: %+v", badNodes)
	}
}
