package parser

import (
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestPhase2ProtocolShareLinksAndRoundTrip(t *testing.T) {
	links := []struct {
		raw  string
		want model.ProxyProtocol
	}{
		{"anytls://pw123@example.com:443?sni=a.example.com&fp=chrome&idle_session_check_interval=30s&min_idle_session=2#AnyTLS-HK", model.ProtocolAnyTLS},
		{"shadowtls://stlspw@example.com:443?version=3&sni=www.bing.com&fp=chrome#STLS-JP", model.ProtocolShadowTLS},
		{"ssh://root:topsecret@198.51.100.2:2222#SSH-US", model.ProtocolSSH},
		{"snell://psk-token@198.51.100.3:8443?version=4&obfs=http&obfs-host=bing.com&reuse=1#Snell-v4", model.ProtocolSnell},
		{"snell://psk-v6@198.51.100.4:8443?version=6&mode=unshaped#Snell-v6", model.ProtocolSnell},
		{"hysteria://198.51.100.5:443?protocol=udp&auth=hy1pw&peer=hy.example.com&upmbps=30&downmbps=150&obfs=xplus&obfsParam=xp&mport=20000-20010#HY1-SG", model.ProtocolHysteria},
		{"hy2://hy2pw@198.51.100.6:443?sni=hy2.example.com&mport=30000-30050&hop-interval=30s#HY2-Hop", model.ProtocolHysteria2},
	}

	for _, tc := range links {
		parsed, ok := ParseShareLink(tc.raw)
		if !ok || parsed == nil {
			t.Fatalf("failed to parse %s", tc.raw)
		}
		if parsed.Config.Protocol != tc.want {
			t.Fatalf("protocol mismatch for %s: got %s want %s", tc.raw, parsed.Config.Protocol, tc.want)
		}
		exported := ExportShareLink(parsed.Name, parsed.Config)
		reparsed, ok := ParseShareLink(exported)
		if !ok || reparsed == nil || reparsed.Config.Protocol != tc.want {
			t.Fatalf("round-trip failed for %s -> %s", tc.raw, exported)
		}
		if reparsed.Config.Server != parsed.Config.Server || reparsed.Config.ServerPort != parsed.Config.ServerPort {
			t.Fatalf("host/port mismatch after round-trip for %s", tc.raw)
		}
	}
}

func TestPhase2ProtocolClashYAMLAndSingBoxJSON(t *testing.T) {
	yamlSub := `
proxies:
  - name: any-1
    type: anytls
    server: 198.51.100.1
    port: 443
    password: pw
    sni: example.com
    idle-session-check-interval: 30
    min-idle-session: 1
  - name: stls-1
    type: shadowtls
    server: 198.51.100.2
    port: 443
    version: 3
    password: pw2
    sni: www.bing.com
  - name: ssh-1
    type: ssh
    server: 198.51.100.3
    port: 22
    username: alice
    password: secret
  - name: snell-6
    type: snell
    server: 198.51.100.4
    port: 443
    version: 6
    psk: mypsk
    mode: default
  - name: hy-1
    type: hysteria
    server: 198.51.100.5
    port: 443
    ports: 20000-20010
    auth-str: auth1
    up: 40 Mbps
    down: 200 Mbps
    obfs: xpluspw
    sni: example.com
`
	items := ParseSubscriptionContent(yamlSub)
	if len(items) != 5 {
		t.Fatalf("expected 5 Clash YAML proxies, got %d", len(items))
	}
	if items[0].Config.Protocol != model.ProtocolAnyTLS ||
		items[1].Config.Protocol != model.ProtocolShadowTLS ||
		items[2].Config.Protocol != model.ProtocolSSH ||
		items[3].Config.Protocol != model.ProtocolSnell || items[3].Config.ProtocolVersion != 6 ||
		items[4].Config.Protocol != model.ProtocolHysteria || len(items[4].Config.ServerPorts) != 1 {
		t.Fatalf("unexpected Clash YAML parsed protocols: %+v", items)
	}

	sbJson := `{"outbounds":[
		{"type":"anytls","tag":"sb-any","server":"198.51.100.10","server_port":443,"password":"p","tls":{"enabled":true,"server_name":"ex.com"}},
		{"type":"shadowtls","tag":"sb-stls","server":"198.51.100.11","server_port":443,"version":2,"password":"p","tls":{"enabled":true,"server_name":"ex.com"}},
		{"type":"ssh","tag":"sb-ssh","server":"198.51.100.12","server_port":22,"user":"u","password":"p"},
		{"type":"snell","tag":"sb-snell","server":"198.51.100.13","server_port":443,"version":4,"psk":"p","obfs_mode":"tls","obfs_host":"bing.com"},
		{"type":"hysteria","tag":"sb-hy","server":"198.51.100.14","server_port":443,"up_mbps":50,"down_mbps":100,"auth_str":"a","tls":{"enabled":true,"server_name":"ex.com"}}
	]}`
	sbItems := ParseSubscriptionContent(sbJson)
	if len(sbItems) != 5 {
		t.Fatalf("expected 5 sing-box JSON proxies, got %d", len(sbItems))
	}
}

func TestOrdinaryImportNaiveXhttpEchMuxSocksAndShareLinkRoundTrip(t *testing.T) {
	// 1. Mixed Naive + SOCKS4a sing-box JSON must retain BOTH nodes (never drop Naive or collapse to CUSTOM).
	mixedJson := `{"outbounds":[
		{
			"type":"naive","tag":"Naive-H3","server":"198.51.100.20","server_port":443,
			"username":"u","password":"p","quic":true,"insecure_concurrency":2,
			"udp_over_tcp":{"enabled":true},
			"tls":{"enabled":true,"server_name":"naive.example","insecure":true}
		},
		{
			"type":"socks","tag":"Socks4a-Node","server":"198.51.100.21","server_port":1080,
			"version":"4a","username":"su"
		}
	]}`
	mixed := ParseSubscriptionContent(mixedJson)
	if len(mixed) != 2 {
		t.Fatalf("expected 2 proxies from mixed Naive+SOCKS JSON, got %d", len(mixed))
	}
	if mixed[0].Config.Protocol != model.ProtocolNaive || !mixed[0].Config.NaiveQuic || !mixed[0].Config.NaiveUot || mixed[0].Config.NaiveInsecureConcurrency != 2 || !mixed[0].Config.AllowInsecure {
		t.Fatalf("naive fields mismatch: %+v", mixed[0].Config)
	}
	if mixed[1].Config.Protocol != model.ProtocolSOCKS5 || mixed[1].Config.SocksVersion != "4a" {
		t.Fatalf("socks4a version mismatch: %+v", mixed[1].Config)
	}

	// Standalone Naive JSON must import as NAIVE, NOT CUSTOM.
	standaloneNaive := `{"outbounds":[{"type":"naive","tag":"Solo-Naive","server":"198.51.100.22","server_port":443,"username":"u","password":"p","tls":{"enabled":true,"server_name":"solo.example"}}]}`
	solo := ParseSubscriptionContent(standaloneNaive)
	if len(solo) != 1 || solo[0].Config.Protocol != model.ProtocolNaive {
		t.Fatalf("expected standalone Naive JSON to parse as NAIVE, got %+v", solo)
	}

	// 2. XHTTP mode/extra + ECH + Multiplex + SOCKS4 in sing-box JSON.
	richJson := `{"outbounds":[
		{
			"type":"vless","tag":"VL-XHTTP","server":"198.51.100.30","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555",
			"tls":{"enabled":true,"server_name":"x.example","alpn":["h2"],"ech":{"enabled":true,"config":["-----BEGIN ECH CONFIGS-----\nAAA\n-----END ECH CONFIGS-----"],"query_server_name":"dns.example"}},
			"transport":{"type":"xhttp","host":"cdn.example","path":"/xh","mode":"stream-one","extra":{"noGRPCHeader":true}},
			"multiplex":{"enabled":true,"protocol":"yamux","max_connections":3,"min_streams":2,"max_streams":16,"padding":true}
		},
		{
			"type":"vmess","tag":"VM-XHTTP","server":"198.51.100.31","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","security":"aes-128-gcm",
			"tls":{"enabled":true,"server_name":"vm.example","alpn":["h2"]},
			"transport":{"type":"xhttp","path":"/vm","mode":"stream-one"},
			"multiplex":{"enabled":true,"protocol":"smux"}
		},
		{
			"type":"trojan","tag":"TR-XHTTP","server":"198.51.100.32","server_port":443,"password":"trpw",
			"tls":{"enabled":true,"server_name":"tr.example","alpn":["h2"]},
			"transport":{"type":"xhttp","path":"/tr","mode":"stream-up"}
		}
	]}`
	rich := ParseSubscriptionContent(richJson)
	if len(rich) != 3 {
		t.Fatalf("expected 3 rich JSON proxies, got %d", len(rich))
	}
	if rich[0].Config.Transport != "xhttp" || rich[0].Config.XhttpMode != "stream-one" || rich[0].Config.XhttpExtra == "" ||
		!rich[0].Config.EchEnabled || rich[0].Config.EchQueryServerName != "dns.example" ||
		!rich[0].Config.MuxEnabled || rich[0].Config.MuxProtocol != "yamux" || rich[0].Config.MuxMaxConnections != 3 || !rich[0].Config.MuxPadding {
		t.Fatalf("VLESS XHTTP/ECH/Mux fields lost: %+v", rich[0].Config)
	}
	if rich[1].Config.XhttpMode != "stream-one" || !rich[1].Config.MuxEnabled || rich[1].Config.MuxProtocol != "smux" {
		t.Fatalf("VMess XHTTP/Mux fields lost: %+v", rich[1].Config)
	}
	if rich[2].Config.XhttpMode != "stream-up" {
		t.Fatalf("Trojan XHTTP mode lost: %+v", rich[2].Config)
	}

	// 3. Mixed Clash YAML: Naive + VLESS XHTTP stream-one + SOCKS4 + ECH + smux.
	mixedYaml := `
proxies:
  - name: Y-Naive
    type: naive
    server: 198.51.100.40
    port: 443
    username: alice
    password: secret
    quic: true
    udp: true
    sni: naive.example
  - name: Y-VLESS-XHTTP
    type: vless
    server: 198.51.100.41
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: x.example
    network: xhttp
    xhttp-opts:
      path: /xh
      host: cdn.example
      mode: stream-one
      extra:
        noGRPCHeader: true
    smux:
      enabled: true
      protocol: h2mux
      padding: true
    ech-opts:
      enable: true
      config: ECHCFG
      query-server-name: q.example
  - name: Y-Socks4
    type: socks4
    server: 198.51.100.42
    port: 1080
`
	yItems := ParseSubscriptionContent(mixedYaml)
	if len(yItems) != 3 {
		t.Fatalf("expected 3 Clash YAML proxies, got %d", len(yItems))
	}
	if yItems[0].Config.Protocol != model.ProtocolNaive || !yItems[0].Config.NaiveQuic || !yItems[0].Config.NaiveUot {
		t.Fatalf("Clash Naive lost fields: %+v", yItems[0].Config)
	}
	if yItems[1].Config.Transport != "xhttp" || yItems[1].Config.XhttpMode != "stream-one" || yItems[1].Config.XhttpExtra == "" ||
		!yItems[1].Config.MuxEnabled || yItems[1].Config.MuxProtocol != "h2mux" || !yItems[1].Config.EchEnabled || yItems[1].Config.EchQueryServerName != "q.example" {
		t.Fatalf("Clash VLESS XHTTP/smux/ech lost fields: %+v", yItems[1].Config)
	}
	if yItems[2].Config.Protocol != model.ProtocolSOCKS5 || yItems[2].Config.SocksVersion != "4" {
		t.Fatalf("Clash SOCKS4 lost version: %+v", yItems[2].Config)
	}

	// 4. VMess & Trojan XHTTP share-link parse & round-trip (preserving allowInsecure ONLY when explicitly set).
	vmStrictCfg := model.DefaultProxyConfig()
	vmStrictCfg.Protocol = model.ProtocolVMESS
	vmStrictCfg.Server = "198.51.100.50"
	vmStrictCfg.ServerPort = 443
	vmStrictCfg.UUID = "11111111-2222-3333-4444-555555555555"
	vmStrictCfg.Security = "aes-128-gcm"
	vmStrictCfg.Transport = "xhttp"
	vmStrictCfg.TransportPath = "/vmx"
	vmStrictCfg.XhttpMode = "stream-one"
	vmStrictCfg.XhttpExtra = `{"noGRPCHeader":true}`
	vmStrictCfg.TlsEnabled = true
	vmStrictCfg.Sni = "vm.example"
	vmStrictCfg.Alpn = []string{"h2"}
	vmStrictCfg.AllowInsecure = true
	vmStrictCfg.EchEnabled = true
	vmStrictCfg.EchConfig = "ECH_BASE64"

	vmExported := ExportShareLink("VM-Strict", vmStrictCfg)
	vmParsed, ok := ParseShareLink(vmExported)
	if !ok || vmParsed == nil {
		t.Fatalf("failed to reparse exported VMess XHTTP link: %s", vmExported)
	}
	if vmParsed.Config.XhttpMode != "stream-one" || vmParsed.Config.XhttpExtra != `{"noGRPCHeader":true}` ||
		!vmParsed.Config.AllowInsecure || !vmParsed.Config.EchEnabled || vmParsed.Config.EchConfig != "ECH_BASE64" ||
		len(vmParsed.Config.Alpn) != 1 || vmParsed.Config.Alpn[0] != "h2" {
		t.Fatalf("VMess share-link round-trip lost fields: %+v", vmParsed.Config)
	}

	// Default AllowInsecure=false must stay false across round-trip.
	vmSafeCfg := vmStrictCfg
	vmSafeCfg.AllowInsecure = false
	vmSafeParsed, ok := ParseShareLink(ExportShareLink("VM-Safe", vmSafeCfg))
	if !ok || vmSafeParsed == nil || vmSafeParsed.Config.AllowInsecure {
		t.Fatalf("expected AllowInsecure to stay false by default, got %+v", vmSafeParsed)
	}

	trLink := "trojan://trpw@198.51.100.51:443?type=xhttp&path=%2Ftrx&mode=stream-up&extra=%7B%22noGRPCHeader%22%3Atrue%7D&sni=tr.example&alpn=h2&ech=TRECH&allowInsecure=1#TR-Strict"
	trParsed, ok := ParseShareLink(trLink)
	if !ok || trParsed == nil {
		t.Fatalf("failed to parse Trojan XHTTP link")
	}
	if trParsed.Config.Transport != "xhttp" || trParsed.Config.XhttpMode != "stream-up" || trParsed.Config.XhttpExtra != `{"noGRPCHeader":true}` ||
		!trParsed.Config.EchEnabled || trParsed.Config.EchConfig != "TRECH" || !trParsed.Config.AllowInsecure {
		t.Fatalf("Trojan XHTTP link lost fields: %+v", trParsed.Config)
	}
	trReparsed, ok := ParseShareLink(ExportShareLink(trParsed.Name, trParsed.Config))
	if !ok || trReparsed == nil || trReparsed.Config.XhttpMode != "stream-up" || len(trReparsed.Config.Alpn) != 1 || trReparsed.Config.Alpn[0] != "h2" {
		t.Fatalf("Trojan XHTTP round-trip lost fields: %+v", trReparsed)
	}

	// 5. VMess REALITY imported from sing-box JSON must round-trip cleanly through ExportShareLink -> ParseShareLink.
	vmRealityJson := `{"outbounds":[{"type":"vmess","tag":"VM-Reality","server":"198.51.100.55","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","security":"aes-128-gcm","tls":{"enabled":true,"server_name":"real.example","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"PUBKEY123","short_id":"abcd"}}}]}`
	vmRealItems := ParseSubscriptionContent(vmRealityJson)
	if len(vmRealItems) != 1 || !vmRealItems[0].Config.RealityEnabled || vmRealItems[0].Config.RealityPublicKey != "PUBKEY123" || vmRealItems[0].Config.RealityShortId != "abcd" {
		t.Fatalf("VMess REALITY JSON parse failed: %+v", vmRealItems)
	}
	vmRealLink := ExportShareLink(vmRealItems[0].Name, vmRealItems[0].Config)
	vmRealReparsed, ok := ParseShareLink(vmRealLink)
	if !ok || vmRealReparsed == nil || !vmRealReparsed.Config.TlsEnabled || !vmRealReparsed.Config.RealityEnabled ||
		vmRealReparsed.Config.RealityPublicKey != "PUBKEY123" || vmRealReparsed.Config.RealityShortId != "abcd" {
		t.Fatalf("VMess REALITY share-link round-trip lost fields: %+v", vmRealReparsed)
	}

	// 6. VMess gRPC imported via URI serviceName must preserve GrpcServiceName across export -> re-import.
	vmGrpcUri := "vmess://11111111-2222-3333-4444-555555555555@198.51.100.56:443?type=grpc&serviceName=my-grpc-svc&tls=tls&sni=grpc.example#VM-gRPC-URI"
	vmGrpcParsed, ok := ParseShareLink(vmGrpcUri)
	if !ok || vmGrpcParsed == nil || vmGrpcParsed.Config.GrpcServiceName != "my-grpc-svc" {
		t.Fatalf("VMess gRPC URI parse failed: %+v", vmGrpcParsed)
	}
	vmGrpcReparsed, ok := ParseShareLink(ExportShareLink(vmGrpcParsed.Name, vmGrpcParsed.Config))
	if !ok || vmGrpcReparsed == nil || vmGrpcReparsed.Config.Transport != "grpc" || vmGrpcReparsed.Config.GrpcServiceName != "my-grpc-svc" {
		t.Fatalf("VMess gRPC share-link round-trip lost serviceName: %+v", vmGrpcReparsed)
	}

	// 7. Conflicting insecure-TLS aliases must fail closed (preserve certificate verification) regardless of order.
	conflictLinks := []string{
		"vmess://11111111-2222-3333-4444-555555555555@198.51.100.57:443?tls=tls&allowInsecure=0&skip-cert-verify=true#Conflict-1",
		"vmess://11111111-2222-3333-4444-555555555555@198.51.100.57:443?tls=tls&allowInsecure=1&skip-cert-verify=false#Conflict-2",
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.57:443?security=tls&allowInsecure=0&insecure=1#Conflict-3",
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.57:443?security=tls&allowInsecure=1&insecure=0#Conflict-4",
		"tuic://11111111-2222-3333-4444-555555555555:pw@198.51.100.57:443?allow_insecure=0&insecure=1#Conflict-5",
	}
	for _, raw := range conflictLinks {
		p, ok := ParseShareLink(raw)
		if !ok || p == nil {
			t.Fatalf("failed to parse conflict link %s", raw)
		}
		if p.Config.AllowInsecure {
			t.Fatalf("expected fail-closed AllowInsecure=false for conflicting aliases in %s", raw)
		}
	}
	// VMess Base64 JSON with conflicting allowInsecure=0 and skip-cert-verify=true must also fail closed.
	vmConflictB64 := "vmess://eyJ2IjoiMiIsInBzIjoiQ29uZmxpY3RCb2R5IiwiYWRkIjoiMTk4LjUxLjEwMC41NyIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1NSIsInRscyI6InRscyIsImFsbG93SW5zZWN1cmUiOiIwIiwic2tpcC1jZXJ0LXZlcmlmeSI6InRydWUifQ=="
	if p, ok := ParseShareLink(vmConflictB64); !ok || p == nil || p.Config.AllowInsecure {
		t.Fatalf("expected fail-closed AllowInsecure=false for conflicting VMess Base64 JSON, got %+v", p)
	}
	// Non-conflicting single truthy alias still works.
	if p, ok := ParseShareLink("vmess://11111111-2222-3333-4444-555555555555@198.51.100.57:443?tls=tls&skip-cert-verify=true#SingleTrue"); !ok || p == nil || !p.Config.AllowInsecure {
		t.Fatalf("expected non-conflicting skip-cert-verify=true to set AllowInsecure=true, got %+v", p)
	}
}
