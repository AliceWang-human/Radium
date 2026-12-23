package parser

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestParseV2RayXrayJSONOutbounds(t *testing.T) {
	xrayConfig := `{
		"log": { "loglevel": "warning" },
		"inbounds": [
			{ "tag": "socks", "protocol": "socks", "port": 10808, "listen": "127.0.0.1" }
		],
		"outbounds": [
			{
				"tag": "us-reality",
				"protocol": "vless",
				"settings": {
					"vnext": [{
						"address": "us.example.com",
						"port": 443,
						"users": [{ "id": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision", "encryption": "none" }]
					}]
				},
				"streamSettings": {
					"network": "tcp",
					"security": "reality",
					"realitySettings": {
						"serverName": "www.microsoft.com",
						"fingerprint": "chrome",
						"publicKey": "PUBKEY123",
						"shortId": "abcd"
					}
				}
			},
			{
				"tag": "jp-ws",
				"protocol": "vmess",
				"settings": {
					"vnext": [{
						"address": "jp.example.com",
						"port": 8443,
						"users": [{ "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "security": "auto", "alterId": 0 }]
					}]
				},
				"streamSettings": {
					"network": "ws",
					"security": "tls",
					"tlsSettings": { "serverName": "cdn.example.com", "alpn": ["http/1.1"] },
					"wsSettings": { "path": "/ray", "headers": { "Host": "cdn.example.com" } }
				}
			},
			{ "tag": "direct", "protocol": "freedom" },
			{ "tag": "block", "protocol": "blackhole" }
		],
		"routing": { "rules": [] }
	}`

	nodes := ParseSubscriptionContent(xrayConfig)
	if len(nodes) != 2 {
		t.Fatalf("expected 2 extracted nodes from Xray JSON, got %d: %+v", len(nodes), nodes)
	}

	vless := nodes[0]
	if vless.Name != "us-reality" || vless.Config.Protocol != model.ProtocolVLESS {
		t.Fatalf("unexpected vless node: %+v", vless)
	}
	if !vless.Config.RealityEnabled || vless.Config.RealityPublicKey != "PUBKEY123" || vless.Config.RealityShortId != "abcd" || vless.Config.Sni != "www.microsoft.com" || vless.Config.Flow != "xtls-rprx-vision" {
		t.Fatalf("vless reality fields mismatch: %+v", vless.Config)
	}

	vmess := nodes[1]
	if vmess.Name != "jp-ws" || vmess.Config.Protocol != model.ProtocolVMESS {
		t.Fatalf("unexpected vmess node: %+v", vmess)
	}
	if vmess.Config.Transport != "ws" || vmess.Config.TransportPath != "/ray" || vmess.Config.TransportHost != "cdn.example.com" || !vmess.Config.TlsEnabled {
		t.Fatalf("vmess ws/tls fields mismatch: %+v", vmess.Config)
	}
}

func TestRejectIncompatibleV2RayJSONWithoutProxyOutbounds(t *testing.T) {
	v2rayOnlyDirect := `{
		"log": { "loglevel": "warning" },
		"inbounds": [{ "protocol": "socks", "port": 10808 }],
		"outbounds": [{ "tag": "direct", "protocol": "freedom" }],
		"routing": { "rules": [] }
	}`

	nodes := ParseSubscriptionContent(v2rayOnlyDirect)
	if len(nodes) != 0 {
		t.Fatalf("expected 0 nodes for incompatible V2Ray JSON with no proxy outbounds (must not wrap as Custom sing-box), got %d: %+v", len(nodes), nodes)
	}
}

func TestValidSingBoxCustomJSONStillAccepted(t *testing.T) {
	singBoxCustom := `{
		"log": { "level": "warn" },
		"inbounds": [{ "type": "mixed", "listen": "127.0.0.1", "listen_port": 2080 }],
		"outbounds": [{ "type": "direct", "tag": "direct" }],
		"route": { "final": "direct" }
	}`

	nodes := ParseSubscriptionContent(singBoxCustom)
	if len(nodes) != 1 || nodes[0].Config.Protocol != model.ProtocolCustom {
		t.Fatalf("expected valid sing-box JSON fallback as ProtocolCustom, got %+v", nodes)
	}
}

func TestFetchSubscriptionUAFallbackAndClashProxyServerDNS(t *testing.T) {
	if strings.Contains(strings.ToLower(DefaultSubscriptionUA), "sing-box") {
		t.Fatalf("DefaultSubscriptionUA must not include sing-box token: %q", DefaultSubscriptionUA)
	}

	var seenUAs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua := r.Header.Get("User-Agent")
		seenUAs = append(seenUAs, ua)
		if strings.Contains(strings.ToLower(ua), "sing-box") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"outbounds":[{"type":"selector","tag":"proxy","outbounds":["auto"]},{"type":"urltest","tag":"auto","outbounds":[]},{"type":"direct","tag":"direct"}]}`))
			return
		}
		w.Header().Set("Content-Type", "text/yaml")
		_, _ = w.Write([]byte(`
dns:
  proxy-server-nameserver:
    - dhcp://system
    - https://dns-entry.example:44443/dns-query/abc?token=1#DIRECT
  proxy-server-nameserver-policy:
    "+.override.example": "h3://override-dns.example/dns-query"
proxies:
  - name: AnyTLS-1
    type: anytls
    server: node1.carrier.example
    port: 443
    password: secret
  - name: AnyTLS-Override
    type: anytls
    server: edge.override.example
    port: 443
    password: secret
  - name: VLESS-XHTTP
    type: vless
    server: xh.carrier.example
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    xhttp-opts:
      path: /xh
      mode: packet-up
      x-padding-bytes: "100-300"
`))
	}))
	defer srv.Close()

	// 1. Default UA succeeds immediately without triggering sing-box skeleton branch.
	res, err := FetchSubscriptionWithOptions(context.Background(), srv.URL, 0, "", false)
	if err != nil {
		t.Fatalf("FetchSubscriptionWithOptions default UA failed: %v", err)
	}
	if len(seenUAs) != 1 {
		t.Fatalf("expected 1 request with default ClashMeta UA, got %d: %v", len(seenUAs), seenUAs)
	}
	if len(res.Proxies) != 3 {
		t.Fatalf("expected 3 proxies, got %d", len(res.Proxies))
	}
	if res.Proxies[0].Config.ServerDns != "https://dns-entry.example:44443/dns-query/abc?token=1" {
		t.Fatalf("expected proxy-server-nameserver on AnyTLS-1, got %q", res.Proxies[0].Config.ServerDns)
	}
	if res.Proxies[1].Config.ServerDns != "h3://override-dns.example/dns-query" {
		t.Fatalf("expected proxy-server-nameserver-policy on AnyTLS-Override, got %q", res.Proxies[1].Config.ServerDns)
	}
	if res.Proxies[2].Config.Transport != "xhttp" || !strings.Contains(res.Proxies[2].Config.XhttpExtra, `"xPaddingBytes":"100-300"`) {
		t.Fatalf("expected inferred xhttp transport + extra, got %+v", res.Proxies[2].Config)
	}

	// 2. Explicit custom sing-box UA that yields routing-only skeleton must fall back to ClashMeta UA.
	seenUAs = nil
	res2, err := FetchSubscriptionWithOptions(context.Background(), srv.URL, 0, "sing-box/1.14.6", false)
	if err != nil {
		t.Fatalf("FetchSubscriptionWithOptions fallback failed: %v", err)
	}
	if len(seenUAs) != 2 || len(res2.Proxies) != 3 {
		t.Fatalf("expected fallback from sing-box skeleton to ClashMeta UA, seenUAs=%v proxies=%d", seenUAs, len(res2.Proxies))
	}
}

func TestParseV2RayJSONArraySubscription(t *testing.T) {
	arrJSON := `[
		{"outbounds":[{"tag":"n1","protocol":"vless","settings":{"vnext":[{"address":"v1.example","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555"}]}]},"streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"path":"/p1","mode":"auto"}}}]},
		{"outbounds":[{"tag":"n2","protocol":"shadowsocks","settings":{"servers":[{"address":"s2.example","port":8188,"method":"aes-256-gcm","password":"pw"}]}}]}
	]`
	nodes := ParseSubscriptionContentWithOptions(arrJSON, true)
	if len(nodes) != 2 || nodes[0].Config.Transport != "xhttp" || nodes[1].Config.Protocol != model.ProtocolShadowsocks {
		t.Fatalf("unexpected V2Ray JSON array parse result: %+v", nodes)
	}
}

func TestFetchSubscriptionFullConfigRejectsRoutingOnlySkeletonAndFallsBack(t *testing.T) {
	var seenUAs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua := r.Header.Get("User-Agent")
		seenUAs = append(seenUAs, ua)
		if strings.Contains(strings.ToLower(ua), "sing-box") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"outbounds":[{"type":"selector","tag":"proxy","outbounds":["auto"]},{"type":"direct","tag":"direct"}]}`))
			return
		}
		_, _ = w.Write([]byte(`
proxies:
  - name: Real-Node
    type: socks5
    server: 198.51.100.20
    port: 1080
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - Real-Node
`))
	}))
	defer srv.Close()

	// FULL_CONFIG mode must NOT wrap a routing-only sing-box JSON as a placeholder CUSTOM node;
	// it must fall back to the next User-Agent and fetch real proxies.
	res, err := FetchSubscriptionWithOptions(context.Background(), srv.URL, 0, "sing-box/1.14.6", true)
	if err != nil {
		t.Fatalf("FetchSubscriptionWithOptions(allowFullConfig=true) failed: %v", err)
	}
	if len(seenUAs) < 2 {
		t.Fatalf("expected fallback UA request in FULL_CONFIG mode, got %v", seenUAs)
	}
	if len(res.Proxies) != 1 || res.Proxies[0].Config.Protocol != model.ProtocolSOCKS5 {
		t.Fatalf("expected real SOCKS5 node, not CUSTOM placeholder, got %+v", res.Proxies)
	}
}

func TestClashXhttpExtraMergesSiblingHeadersInDaemonParser(t *testing.T) {
	yamlDoc := `
proxies:
  - name: XHTTP-Merge
    type: vless
    server: xh.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    network: xhttp
    xhttp-opts:
      path: /xh
      x-padding-bytes: "100-200"
      headers:
        Host: cdn.example.com
        X-Sibling: "yes"
      extra:
        scMaxEachPostBytes: "250000"
`
	nodes := ParseSubscriptionContent(yamlDoc)
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(nodes))
	}
	ex := nodes[0].Config.XhttpExtra
	if !strings.Contains(ex, `"xPaddingBytes":"100-200"`) ||
		!strings.Contains(ex, `"X-Sibling":"yes"`) ||
		!strings.Contains(ex, `"scMaxEachPostBytes":"250000"`) {
		t.Fatalf("expected merged XhttpExtra preserving sibling fields + headers, got %q", ex)
	}
}

func TestSingBoxRouteRefreshSurfacesLossyRuleBeforeUAFallback(t *testing.T) {
	const valid = `{"outbounds":[{"type":"socks","tag":"A","server":"192.0.2.1","server_port":1080}],
		"route":{"rules":[{"domain":"first.example","outbound":"A"}]}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.UserAgent() {
		case "placeholder":
			_, _ = w.Write([]byte(`{"outbounds":[{"type":"selector","tag":"proxy","outbounds":["missing"]}]}`))
		case "lossy":
			_, _ = w.Write([]byte(strings.Replace(valid, `"domain"`, `"source_port":443,"domain"`, 1)))
		default:
			_, _ = w.Write([]byte(valid))
		}
	}))
	defer srv.Close()
	if res, err := FetchSubscriptionForGroup(t.Context(), srv.URL, 0, "placeholder", true, true); err != nil || len(res.Proxies) != 1 {
		t.Fatalf("expected fallback for placeholder payload: %+v, %v", res, err)
	}
	if res, err := FetchSubscriptionForGroup(t.Context(), srv.URL, 0, "lossy", true, true); res != nil || err == nil || !strings.Contains(err.Error(), "rule #1") {
		t.Fatalf("expected original rule error, got %+v, %v", res, err)
	}
}
