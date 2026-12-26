package parser

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/subscription"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

func TestClashCompatibilityAcrossImportModes(t *testing.T) {
	const yaml = `proxies:
  - {name: Edge, type: ss, server: 192.0.2.8, port: 12345, cipher: chacha20-poly1305, password: 00123456, plugin: obfs, plugin-opts: {mode: tls, host: cdn.example.org}, udp-over-tcp: true}
  - {name: WS, type: ss, server: 192.0.2.8, port: 12345, cipher: aes-128-gcm, password: sample, plugin: v2ray-plugin, plugin-opts: {mode: ws, tls: true, host: cdn.example.org, path: '/edge;a=b', mux: false}}
  - {name: Hop, type: hysteria2, server: 192.0.2.8, port: 443, password: sample, ports: '20000-20100', hop-interval: 15-30}
  - {name: HTTP, type: vless, server: 192.0.2.8, port: 443, uuid: 11111111-2222-3333-4444-555555555555, network: http, http-opts: {method: GET, path: [/edge], headers: {Host: [cdn.example.org], X-Test: [a, b]}}, reality-opts: {public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, short-id: 00123456}}
proxy-groups:
  - {name: Pick, type: select, proxies: [Edge, WS, Hop, HTTP]}
`
	for _, raw := range []string{yaml, base64.StdEncoding.EncodeToString([]byte(yaml))} {
		full, err := subscription.ParseFullConfig(raw)
		if err != nil || len(full.Proxies) != 4 || len(full.PolicyGroups) != 1 {
			t.Fatalf("full subscription: %v", err)
		}
		nodes := ParseSubscriptionContentWithOptions(raw, true)
		if len(nodes) != 4 {
			t.Fatalf("nodes-only count: %d", len(nodes))
		}
		for i, node := range nodes {
			for _, c := range []topology.ProxyConfig{node.Config, full.Proxies[i].Config} {
				if err := topology.CompatibilityError(c); err != nil {
					t.Fatalf("node %d: %v", i, err)
				}
				ob := topology.BuildProxyOutbound(c, c.Protocol, "test", "", "", "")
				switch i {
				case 0:
					if c.Password != "00123456" || c.Method != "chacha20-ietf-poly1305" || c.SsUotVersion != 1 ||
						ob["plugin"] != "obfs-local" || ob["plugin_opts"] != "obfs=tls;obfs-host=cdn.example.org" {
						t.Fatalf("incorrect obfs translation: %v", ob)
					}
				case 1:
					if c.PluginOpts != `mode=websocket;tls;host=cdn.example.org;path=/edge\;a\=b;mux=0` {
						t.Fatalf("incorrect SIP003 escaping: %s", c.PluginOpts)
					}
				case 2:
					if ob["hop_interval"] != "15s" || ob["hop_interval_max"] != "30s" {
						t.Fatalf("lost hop range: %v", ob)
					}
				case 3:
					if c.RealityShortId != "00123456" || c.HttpMethod != "GET" || c.TransportHost != "cdn.example.org" ||
						!reflect.DeepEqual(c.TransportHeaders["X-Test"], []string{"a", "b"}) {
						t.Fatalf("lost transport settings: %v", ob)
					}
				}
			}
		}
	}
}

func TestSSSharingAndProviderConversion(t *testing.T) {
	const sip008 = `{"version":1,"servers":[{"server":"192.0.2.8","server_port":12345,"method":"aes-128-gcm","password":"sample","plugin":"obfs","plugin_opts":"obfs=http;obfs-host=cdn.example.org"}]}`
	nodes := ParseSubscriptionContentWithOptions(sip008, true)
	if len(nodes) != 1 || nodes[0].Config.Plugin != "obfs-local" {
		t.Fatal("SIP008 object not recognized")
	}
	cfg := nodes[0].Config
	for i := 0; i < 2; i++ {
		if i == 1 {
			cfg.Method = "2022-blake3-aes-128-gcm"
			cfg.Password = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
		}
		link := ExportShareLink("Edge", cfg)
		back, ok := ParseShareLink(link)
		if !ok || back.Config.ServerPort != 12345 || back.Config.Plugin != cfg.Plugin ||
			back.Config.PluginOpts != cfg.PluginOpts || back.Config.Password != cfg.Password || back.Config.Method != cfg.Method {
			t.Fatal("SIP002 round trip changed credentials, plugin or port")
		}
		body := "# Nodes\n" + link + "\n" + ExportShareLink("Other", cfg)
		for _, raw := range []string{body, base64.RawURLEncoding.EncodeToString([]byte(body))} {
			bundle := new(subscription.ParsedBundle)
			count := subscription.MergeProviderProxies(bundle, subscription.ProxyProviderSpec{Name: "Test", Filter: "^Edge$"}, raw)
			if count != 1 || bundle.Proxies[0].Config.PluginOpts != cfg.PluginOpts {
				t.Fatalf("provider URI list returned %d filtered nodes", count)
			}
		}
	}
	if _, ok := ParseShareLink("ss://YWVzLTEyOC1nY206c2FtcGxl@192.0.2.8:70000/"); ok {
		t.Fatal("invalid port was silently replaced")
	}
}

func TestSubscriptionCompatibilityUserAgents(t *testing.T) {
	const bad = "  - {name: Broken, type: ss, server: 192.0.2.8, port: 443, cipher: aes-128-gcm, password: sample, plugin: restls}\n"
	const good = "  - {name: Edge, type: ss, server: 192.0.2.8, port: 443, cipher: aes-128-gcm, password: sample, plugin: obfs, plugin-opts: {mode: tls}}\n"
	for _, mixed := range []bool{false, true} {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			io.WriteString(w, "proxies:\n")
			if r.UserAgent() == "Fixture" {
				io.WriteString(w, bad)
				if !mixed {
					return
				}
			}
			io.WriteString(w, good)
		}))
		got, err := FetchSubscriptionWithOptions(t.Context(), srv.URL, 0, "Fixture", true)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		if mixed && (calls.Load() != 1 || len(got.Proxies) != 2) {
			t.Fatal("mixed response should not cause another request")
		}
		if !mixed && (calls.Load() != 2 || len(got.Proxies) != 1) {
			t.Fatal("did not retry an entirely incompatible response")
		}
	}
}

func TestSubscriptionStreamPluginRoundTrips(t *testing.T) {
	const raw = `proxies:
  - {name: Shadow, type: ss, server: 192.0.2.8, port: 12345, cipher: aes-128-gcm, password: sample, plugin: shadow-tls, plugin-opts: {version: 3, password: 'a;b=c + d', host: cdn.example.org, alpn: [h2, http/1.1]}}
  - {name: Gost, type: ss, server: 192.0.2.8, port: 12345, cipher: aes-128-gcm, password: sample, plugin: gost-plugin, plugin-opts: {mode: websocket, tls: true, mux: false, host: cdn.example.org, path: '/path?test=a=b', headers: {X-Test: 'header;a=b'}}}
  - {name: Restls, type: ss, server: 192.0.2.8, port: 12345, cipher: aes-128-gcm, password: sample, client-fingerprint: chrome, plugin: restls, plugin-opts: {host: cdn.example.org, password: 00123456, version-hint: tls13, restls-script: '300?100<1,400~100'}, udp-over-tcp: true, udp-over-tcp-version: 2}
`
	full, err := subscription.ParseFullConfig(raw)
	if err != nil {
		t.Fatal(err)
	}
	nodes := ParseSubscriptionContentWithOptions(raw, true)
	if len(nodes) != 3 || len(full.Proxies) != 3 {
		t.Fatal("missing plugin profile")
	}
	for i, node := range nodes {
		cfg := node.Config
		if err := topology.CompatibilityError(cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.PluginOpts == "" || cfg.PluginOpts != full.Proxies[i].Config.PluginOpts {
			t.Fatal("inconsistent plugin options")
		}
		if cfg.SsUotVersion > 0 {
			// SIP002 share links cannot represent Shadowsocks UDP-over-TCP losslessly.
			if got := ExportShareLink(node.Name, cfg); got != "" {
				t.Errorf("%s with UoT v%d should refuse lossy SIP002 export, got %q", node.Name, cfg.SsUotVersion, got)
			}
			cfg.SsUotVersion = 0
		}
		link := ExportShareLink(node.Name, cfg)
		back, ok := ParseShareLink(link)
		if !ok || back.Config.Password != cfg.Password || back.Config.Plugin != cfg.Plugin || back.Config.PluginOpts != cfg.PluginOpts {
			t.Errorf("%s link lost the SIP003 options", node.Name)
		}
	}
	if !strings.Contains(nodes[2].Config.PluginOpts, "client-fingerprint=chrome") {
		t.Fatal("lost the top-level plugin client fingerprint")
	}
	if nodes[2].Config.SsUotVersion != 2 || !strings.Contains(nodes[2].Config.PluginOpts, "password=00123456") {
		t.Fatal("explicit UoT version or plugin key was lost")
	}
	const json = `{"outbounds":[{"type":"shadowsocks","server":"192.0.2.8","server_port":443,"method":"aes-128-gcm","password":"sample","udp_over_tcp":true}]}`
	if got := ParseSubscriptionContentWithOptions(json, true); len(got) != 1 || got[0].Config.SsUotVersion != 2 {
		t.Fatal("native sing-box UoT must default to v2")
	}
}

func TestSubscriptionShadowsocksExportAliases(t *testing.T) {
	cfg := model.ProxyConfig{
		Protocol: model.ProtocolShadowsocks, Server: "192.0.2.8", ServerPort: 443,
		Method: "chacha20-poly1305", Password: "sample", Plugin: "v2ray-plugin", PluginOpts: "mux=false",
	}
	link := ExportShareLink("Edge", cfg)
	user := strings.SplitN(strings.TrimPrefix(link, "ss://"), "@", 2)[0]
	raw, err := base64.RawURLEncoding.DecodeString(user)
	if err != nil || string(raw) != "chacha20-ietf-poly1305:sample" || !strings.Contains(link, "mux%3D0") {
		t.Fatal("noncanonical Shadowsocks cipher or plugin options")
	}
}

func TestReviewImportModeNodeParity(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		check     func(*testing.T, model.ProxyConfig)
	}{
		{"clash-naive", `proxies:
  - {name: Edge, type: naive, server: edge.example, port: 443, username: user, password: sample, insecure-concurrency: 4, alpn: "h2,http/1.1"}
proxy-groups:
  - {name: Pick, type: select, proxies: [Edge]}`, func(t *testing.T, cfg model.ProxyConfig) {
			if cfg.NaiveInsecureConcurrency != 4 || !reflect.DeepEqual(cfg.Alpn, []string{"h2", "http/1.1"}) {
				t.Errorf("Naive concurrency = %d, ALPN = %v", cfg.NaiveInsecureConcurrency, cfg.Alpn)
			}
		}},
		{"singbox-ssh", `{"outbounds":[{"type":"ssh","tag":"Edge","server":"edge.example","user":"tester","password":"sample"}]}`, func(t *testing.T, cfg model.ProxyConfig) {
			if cfg.ServerPort != 22 {
				t.Errorf("default SSH port = %d", cfg.ServerPort)
			}
		}},
		{"singbox-naive", `{"outbounds":[{"type":"naive","tag":"Edge","server":"edge.example","server_port":443,"username":"tester","password":"sample","insecure_concurrency":3}]}`, func(t *testing.T, cfg model.ProxyConfig) {
			if cfg.NaiveInsecureConcurrency != 3 {
				t.Errorf("concurrency = %d", cfg.NaiveInsecureConcurrency)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			full, err := subscription.ParseFullConfig(tc.raw)
			if err != nil || full == nil || len(full.Proxies) != 1 {
				t.Fatalf("full import failed: %v", err)
			}
			nodes := ParseSubscriptionContentWithOptions(tc.raw, true)
			if len(nodes) != 1 {
				t.Fatalf("got %d nodes", len(nodes))
			}
			for _, cfg := range []model.ProxyConfig{full.Proxies[0].Config, nodes[0].Config} {
				tc.check(t, cfg)
			}
			// Only full imports keep the original label for policy filters.
			if full.Proxies[0].Config.SourceName != nodes[0].Name {
				t.Error("missing reference name for policy filter")
			}
			cfg := full.Proxies[0].Config
			cfg.SourceName = ""
			if full.Proxies[0].Name != nodes[0].Name || !reflect.DeepEqual(cfg, nodes[0].Config) {
				t.Error("different node fields between import modes")
			}
		})
	}
}

func TestReviewStandaloneNodeImportKeepsLegacyDefaults(t *testing.T) {
	const raw = `proxies:
  - {type: http, server: edge.example, port: 8080}`
	nodes := ParseSubscriptionContentWithOptions(raw, true)
	if len(nodes) != 1 || nodes[0].Name != "HTTP edge.example:8080" {
		t.Fatal("unnamed standalone node must receive a display name")
	}
	// An inferred label must never introduce a target for full policy references.
	if full, err := subscription.ParseFullConfig(raw); err == nil && full != nil && len(full.Proxies) != 0 {
		t.Fatal("unexpected named policy target")
	}
	const noPort = `{"outbounds":[{"type":"trojan","tag":"Edge","server":"edge.example","password":"sample"}]}`
	if nodes := ParseSubscriptionContentWithOptions(noPort, true); len(nodes) != 1 || nodes[0].Config.ServerPort != 443 {
		t.Fatal("standalone port fallback was lost")
	}
}
