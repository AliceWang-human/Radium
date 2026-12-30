package subscription

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseFullConfigClashProxyServerNameserverAndXHTTP(t *testing.T) {
	yamlDoc := `
dns:
  proxy-server-nameserver:
    - system
    - https://doh-proxy.example:44443/dns-query/tok#DIRECT
    - https://doh-backup.example:44443/dns-query
  proxy-server-nameserver-policy:
    "+.special.example": "https://special-dns.example/dns-query?k=1#PROXY"
  nameserver-policy:
    "+.mid.example": "tls://mid-dns.example:853"
proxies:
  - name: Node-Default
    type: anytls
    server: node1.carrier.example
    port: 443
    password: secret
  - name: Node-Special
    type: anytls
    server: edge.special.example
    port: 443
    password: secret
  - name: Node-Mid
    type: anytls
    server: edge.mid.example
    port: 443
    password: secret
  - name: Node-IP
    type: anytls
    server: 198.51.100.10
    port: 443
    password: secret
  - name: Node-XHTTP
    type: vless
    server: xhttp.carrier.example
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    xhttp-opts:
      path: /xh
      mode: stream-one
      headers:
        Host: cdn.carrier.example
        X-Test: "1"
      x-padding-bytes: "100-200"
      no-grpc-header: true
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - Node-Default
rules:
  - MATCH,Proxy
`
	bundle, err := ParseFullConfig(yamlDoc)
	if err != nil {
		t.Fatalf("ParseFullConfig failed: %v", err)
	}
	if len(bundle.Proxies) != 5 {
		t.Fatalf("expected 5 proxies, got %d", len(bundle.Proxies))
	}
	if backups := bundle.Proxies[0].Config.ServerDnsFallbacks; len(backups) != 1 || backups[0] != "https://doh-backup.example:44443/dns-query" {
		t.Fatalf("backup DoH not preserved: %v", backups)
	}
	if bundle.Proxies[0].Config.ServerDns != "https://doh-proxy.example:44443/dns-query/tok" {
		t.Fatalf("Node-Default ServerDns mismatch: %q", bundle.Proxies[0].Config.ServerDns)
	}
	if bundle.Proxies[1].Config.ServerDns != "https://special-dns.example/dns-query?k=1" {
		t.Fatalf("Node-Special ServerDns mismatch: %q", bundle.Proxies[1].Config.ServerDns)
	}
	if bundle.Proxies[2].Config.ServerDns != "tls://mid-dns.example:853" {
		t.Fatalf("Node-Mid ServerDns mismatch: %q", bundle.Proxies[2].Config.ServerDns)
	}
	if bundle.Proxies[3].Config.ServerDns != "" {
		t.Fatalf("IP literal server must not receive ServerDns, got %q", bundle.Proxies[3].Config.ServerDns)
	}
	xh := bundle.Proxies[4].Config
	if xh.Transport != "xhttp" || xh.TransportPath != "/xh" || xh.TransportHost != "cdn.carrier.example" || xh.XhttpMode != "stream-one" {
		t.Fatalf("Node-XHTTP fields mismatch: %+v", xh)
	}
	if !strings.Contains(xh.XhttpExtra, `"xPaddingBytes":"100-200"`) || !strings.Contains(xh.XhttpExtra, `"noGRPCHeader":true`) {
		t.Fatalf("Node-XHTTP extra mismatch: %q", xh.XhttpExtra)
	}
}

func TestParseFullConfigRejectsRoutingOnlySingBoxSkeleton(t *testing.T) {
	skeleton := `{
  "outbounds": [
    {"type": "selector", "tag": "proxy", "outbounds": ["auto"]},
    {"type": "urltest", "tag": "auto", "outbounds": []},
    {"type": "direct", "tag": "direct"}
  ]
}`
	if bundle, err := ParseFullConfig(skeleton); err == nil || bundle != nil {
		t.Fatalf("expected routing-only sing-box skeleton to fail ParseFullConfig, got bundle=%+v err=%v", bundle, err)
	}
}

func TestMergeProviderProxiesInheritsParentDNSConfig(t *testing.T) {
	mainYAML := `
dns:
  proxy-server-nameserver:
    - https://parent-doh.example:8443/dns-query?k=parent#DIRECT
  proxy-server-nameserver-policy:
    "+.special.example": "https://policy-doh.example/dns-query?tenant=1"
proxy-providers:
  subA:
    type: http
    url: https://provider.example/nodes.yaml
proxy-groups:
  - name: Proxy
    type: select
    use:
      - subA
rules:
  - MATCH,Proxy
`
	bundle, err := ParseFullConfig(mainYAML)
	if err != nil {
		t.Fatalf("ParseFullConfig failed: %v", err)
	}
	providerYAML := `
proxies:
  - name: Provider-Default
    type: anytls
    server: node.general.example
    port: 443
    password: secret
  - name: Provider-Policy
    type: anytls
    server: edge.special.example
    port: 443
    password: secret
`
	added := MergeProviderProxies(bundle, bundle.ProxyProviders[0], providerYAML)
	if added != 2 || len(bundle.Proxies) != 2 {
		t.Fatalf("expected 2 merged provider proxies, added=%d len=%d", added, len(bundle.Proxies))
	}
	if bundle.Proxies[0].Config.ServerDns != "https://parent-doh.example:8443/dns-query?k=parent" {
		t.Fatalf("provider node did not inherit parent proxy-server-nameserver: %q", bundle.Proxies[0].Config.ServerDns)
	}
	if bundle.Proxies[1].Config.ServerDns != "https://policy-doh.example/dns-query?tenant=1" {
		t.Fatalf("provider node did not inherit parent policy DNS: %q", bundle.Proxies[1].Config.ServerDns)
	}
}

func TestFetchAndMergeProxyProvidersRecordsFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream overloaded", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	mainYAML := `
proxy-providers:
  brokenSub:
    type: http
    url: ` + srv.URL + `
proxy-groups:
  - name: Proxy
    type: select
    use:
      - brokenSub
`
	bundle, err := ParseFullConfig(mainYAML)
	if err != nil {
		t.Fatalf("ParseFullConfig failed: %v", err)
	}
	FetchAndMergeProxyProviders(context.Background(), bundle, 0, "", srv.URL)
	if len(bundle.ProviderFetchFailures) != 1 || bundle.ProviderFetchFailures[0] != "brokenSub" {
		t.Fatalf("expected ProviderFetchFailures=[brokenSub], got %v (warnings=%v)", bundle.ProviderFetchFailures, bundle.Warnings)
	}
}

func TestExtractClashXhttpExtraMergesSiblingFields(t *testing.T) {
	yamlDoc := `
proxies:
  - name: XHTTP-MapExtra
    type: vless
    server: xh.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    network: xhttp
    xhttp-opts:
      path: /xh
      mode: packet-up
      x-padding-bytes: "100-200"
      no-grpc-header: true
      headers:
        Host: cdn.example.com
        X-Sibling: "keep-me"
        X-Overlap: "from-sibling"
      extra:
        scMaxEachPostBytes: "500000"
        headers:
          X-Overlap: "from-extra"
          X-Extra-Only: "extra-val"
  - name: XHTTP-StringExtra
    type: vless
    server: xh2.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    network: xhttp
    xhttp-opts:
      path: /xh2
      x-padding-bytes: "200-400"
      headers:
        Host: cdn2.example.com
        X-Custom: "hello"
      extra: '{"scMinPostsIntervalMs":"30"}'
`
	bundle, err := ParseFullConfig(yamlDoc)
	if err != nil || len(bundle.Proxies) != 2 {
		t.Fatalf("ParseFullConfig failed: err=%v len=%d", err, len(bundle.Proxies))
	}
	var ex1 map[string]any
	if err := json.Unmarshal([]byte(bundle.Proxies[0].Config.XhttpExtra), &ex1); err != nil {
		t.Fatalf("unmarshal XhttpExtra[0] failed: %v raw=%q", err, bundle.Proxies[0].Config.XhttpExtra)
	}
	if bundle.Proxies[0].Config.TransportHost != "cdn.example.com" {
		t.Fatalf("expected Host in TransportHost, got %q", bundle.Proxies[0].Config.TransportHost)
	}
	if ex1["xPaddingBytes"] != "100-200" || ex1["noGRPCHeader"] != true || ex1["scMaxEachPostBytes"] != "500000" {
		t.Fatalf("merged fields mismatch: %+v", ex1)
	}
	hdrs1, _ := ex1["headers"].(map[string]any)
	if hdrs1["X-Sibling"] != "keep-me" || hdrs1["X-Overlap"] != "from-extra" || hdrs1["X-Extra-Only"] != "extra-val" {
		t.Fatalf("merged headers mismatch: %+v", hdrs1)
	}
	if _, hasHost := hdrs1["Host"]; hasHost {
		t.Fatalf("Host header must not leak into XhttpExtra.headers: %+v", hdrs1)
	}

	var ex2 map[string]any
	if err := json.Unmarshal([]byte(bundle.Proxies[1].Config.XhttpExtra), &ex2); err != nil {
		t.Fatalf("unmarshal XhttpExtra[1] failed: %v raw=%q", err, bundle.Proxies[1].Config.XhttpExtra)
	}
	if ex2["xPaddingBytes"] != "200-400" || ex2["scMinPostsIntervalMs"] != "30" {
		t.Fatalf("string extra merge mismatch: %+v", ex2)
	}
	hdrs2, _ := ex2["headers"].(map[string]any)
	if hdrs2["X-Custom"] != "hello" {
		t.Fatalf("sibling header lost when extra was JSON string: %+v", hdrs2)
	}
}

func TestClashXhttpKebabCaseXmuxAndDownloadSettings(t *testing.T) {
	yamlDoc := `
proxies:
  - name: XHTTP-Kebab
    type: vless
    server: up.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    network: xhttp
    xhttp-opts:
      path: /up
      mode: packet-up
      xmux:
        max-concurrency: "16-32"
        c-max-reuse-times: 64
        h-max-request-times: "600-900"
        h-max-reusable-secs: "1800-3000"
        h-keep-alive-period: 30
      download-settings:
        server: down.example.com
        port: 8443
        network: xhttp
        tls: true
        servername: dl.example.com
        skip-cert-verify: true
        client-fingerprint: chrome
        xhttp-opts:
          path: /dl
          x-padding-bytes: "100-200"
          xmux:
            max-connections: 4
`
	bundle, err := ParseFullConfig(yamlDoc)
	if err != nil || len(bundle.Proxies) != 1 {
		t.Fatalf("ParseFullConfig failed: err=%v len=%d", err, len(bundle.Proxies))
	}
	var ex map[string]any
	if err := json.Unmarshal([]byte(bundle.Proxies[0].Config.XhttpExtra), &ex); err != nil {
		t.Fatalf("unmarshal XhttpExtra failed: %v raw=%q", err, bundle.Proxies[0].Config.XhttpExtra)
	}
	xmux, _ := ex["xmux"].(map[string]any)
	if xmux["maxConcurrency"] != "16-32" || xmux["cMaxReuseTimes"] != float64(64) ||
		xmux["hMaxRequestTimes"] != "600-900" || xmux["hMaxReusableSecs"] != "1800-3000" || xmux["hKeepAlivePeriod"] != float64(30) {
		t.Fatalf("xmux kebab normalization mismatch: %+v", xmux)
	}
	dl, _ := ex["downloadSettings"].(map[string]any)
	if dl["address"] != "down.example.com" || dl["port"] != float64(8443) || dl["security"] != "tls" {
		t.Fatalf("downloadSettings top-level normalization mismatch: %+v", dl)
	}
	tlsSettings, _ := dl["tlsSettings"].(map[string]any)
	if tlsSettings["serverName"] != "dl.example.com" || tlsSettings["allowInsecure"] != true || tlsSettings["fingerprint"] != "chrome" {
		t.Fatalf("downloadSettings tlsSettings mismatch: %+v", tlsSettings)
	}
	dlXhttp, _ := dl["xhttpSettings"].(map[string]any)
	if dlXhttp["path"] != "/dl" || dlXhttp["xPaddingBytes"] != "100-200" {
		t.Fatalf("downloadSettings xhttpSettings mismatch: %+v", dlXhttp)
	}
	dlXmux, _ := dlXhttp["xmux"].(map[string]any)
	if dlXmux["maxConnections"] != float64(4) {
		t.Fatalf("downloadSettings nested xmux mismatch: %+v", dlXmux)
	}
}

func TestClashXhttpAliasConsistencyAndFailClosedTLS(t *testing.T) {
	// Conflicting TLS verification aliases must produce a 100% deterministic fail-closed result (false).
	m := map[string]any{
		"download-settings": map[string]any{
			"security": "tls",
			"tls-settings": map[string]any{
				"allow-insecure":   false,
				"skip-cert-verify": true,
				"server-name":      "primary.example",
				"sni":              "fallback.example",
			},
		},
	}
	seen := map[string]int{}
	for range 512 {
		seen[NormalizeClashXhttpExtra(m)]++
	}
	if len(seen) != 1 {
		t.Fatalf("same input produced nondeterministic outputs: %v", seen)
	}
	var parsed map[string]any
	for raw := range seen {
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			t.Fatal(err)
		}
	}
	tlsObj := parsed["downloadSettings"].(map[string]any)["tlsSettings"].(map[string]any)
	if tlsObj["allowInsecure"] != false {
		t.Fatalf("conflicting allow-insecure/skip-cert-verify must fail closed to false, got %v", tlsObj["allowInsecure"])
	}
	if tlsObj["serverName"] != "primary.example" {
		t.Fatalf("server-name must take deterministic precedence over sni, got %v", tlsObj["serverName"])
	}
}

func TestValidateBundleDependencies(t *testing.T) {
	// 1. Valid direct, multi-hop, policy-group, nested-group, include-all, and built-in DIRECT.
	valid := &ParsedBundle{
		Proxies: []ParsedProxy{
			{Name: "entry"},
			{Name: "mid", DialerProxyName: "entry"},
			{Name: "exit", DialerProxyName: "mid"},
			{Name: "via-group", DialerProxyName: "entry-group"},
			{Name: "via-nested", DialerProxyName: "outer-group"},
			{Name: "via-all", DialerProxyName: "all-group"},
			{Name: "direct-hop", DialerProxyName: "DIRECT"},
		},
		PolicyGroups: []ParsedPolicyGroup{
			{Tag: "entry-group", Type: "selector", Members: []string{"entry"}},
			{Tag: "outer-group", Type: "selector", Members: []string{"entry-group"}},
			{Tag: "all-group", Type: "urltest", IncludeAllNodes: true, IncludeRegex: "^entry$"},
		},
	}
	if err := ValidateBundleDependencies(valid); err != nil {
		t.Fatalf("valid dependency graph rejected: %v", err)
	}

	// 2. Missing direct dependency.
	missingDirect := &ParsedBundle{
		Proxies: []ParsedProxy{{Name: "office", DialerProxyName: "entry"}},
	}
	if err := ValidateBundleDependencies(missingDirect); err == nil {
		t.Fatal("expected error for missing direct detour target")
	}

	// 3. Multi-hop chain with missing root entry.
	brokenChain := &ParsedBundle{
		Proxies: []ParsedProxy{
			{Name: "mid", DialerProxyName: "missing-entry"},
			{Name: "exit", DialerProxyName: "mid"},
		},
	}
	if err := ValidateBundleDependencies(brokenChain); err == nil {
		t.Fatal("expected error for broken multi-hop detour chain")
	}

	// 4. Policy group whose only member was rejected/dropped.
	emptyGroup := &ParsedBundle{
		Proxies:      []ParsedProxy{{Name: "office", DialerProxyName: "entry-group"}},
		PolicyGroups: []ParsedPolicyGroup{{Tag: "entry-group", Type: "selector", Members: []string{"dropped-entry"}}},
	}
	if err := ValidateBundleDependencies(emptyGroup); err == nil {
		t.Fatal("expected error for detour policy group with no resolvable members")
	}

	// 5. Direct cycle and policy-group self-cycle.
	directCycle := &ParsedBundle{
		Proxies: []ParsedProxy{
			{Name: "a", DialerProxyName: "b"},
			{Name: "b", DialerProxyName: "a"},
		},
	}
	if err := ValidateBundleDependencies(directCycle); err == nil {
		t.Fatal("expected error for direct detour cycle")
	}
	groupCycle := &ParsedBundle{
		Proxies:      []ParsedProxy{{Name: "office", DialerProxyName: "self-group"}},
		PolicyGroups: []ParsedPolicyGroup{{Tag: "self-group", Type: "selector", Members: []string{"office"}}},
	}
	if err := ValidateBundleDependencies(groupCycle); err == nil {
		t.Fatal("expected error for self-cycle through policy group")
	}

	// 6. Valid sibling in a policy group MUST NOT mask an explicit proxy cycle or group self-cycle.
	for _, tc := range []struct {
		name    string
		members []string
	}{
		{"entry_then_office", []string{"entry", "office"}},
		{"office_then_entry", []string{"office", "entry"}},
		{"entry_then_self_group", []string{"entry", "entry-group"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &ParsedBundle{
				Proxies: []ParsedProxy{
					{Name: "entry"},
					{Name: "office", DialerProxyName: "entry-group"},
				},
				PolicyGroups: []ParsedPolicyGroup{
					{Tag: "entry-group", Type: "selector", Members: tc.members},
				},
			}
			if err := ValidateBundleDependencies(b); err == nil {
				t.Fatalf("%s: expected explicit cycle error despite valid sibling", tc.name)
			}
		})
	}

	// 7. Malformed policy-group IncludeRegex / ExcludeRegex must fail validation upfront.
	for _, tc := range []struct {
		name, inc, exc string
	}{
		{"bad_include", "[", ""},
		{"bad_exclude", "", "("},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &ParsedBundle{
				Proxies: []ParsedProxy{
					{Name: "entry"},
					{Name: "office", DialerProxyName: "entry-group"},
				},
				PolicyGroups: []ParsedPolicyGroup{
					{Tag: "entry-group", Type: "selector", IncludeAllNodes: true, IncludeRegex: tc.inc, ExcludeRegex: tc.exc},
				},
			}
			if err := ValidateBundleDependencies(b); err == nil {
				t.Fatalf("%s: expected regex error", tc.name)
			}
		})
	}

	// 8. Dynamic include-all group with no explicit cycle still accepts valid non-cyclic candidates.
	dynamicValid := &ParsedBundle{
		Proxies: []ParsedProxy{
			{Name: "office", DialerProxyName: "entry-group"},
			{Name: "entry"},
		},
		PolicyGroups: []ParsedPolicyGroup{
			{Tag: "entry-group", Type: "selector", IncludeAllNodes: true},
		},
	}
	if err := ValidateBundleDependencies(dynamicValid); err != nil {
		t.Fatalf("valid dynamic include-all group was falsely rejected: %v", err)
	}
}

func TestFetchAndMergeProxyProvidersStreamingAndCancelLifecycle(t *testing.T) {
	// 1. Chunked delayed body, fixed-length delayed body, and fast buffered body all succeed.
	for _, tc := range []struct {
		name         string
		split, sized bool
	}{
		{"buffered", false, true},
		{"chunked_delayed", true, false},
		{"fixed_length_delayed", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body := "proxies:\n  - {name: stable, type: socks5, server: ok.example, port: 1080}\n"
				if tc.sized {
					w.Header().Set("Content-Length", fmt.Sprint(len(body)))
				}
				if tc.split {
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
					time.Sleep(75 * time.Millisecond)
				}
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()

			bundle, err := ParseFullConfig(fmt.Sprintf("proxy-providers:\n  p: {type: http, url: %s/p}\nproxy-groups:\n  - {name: g, type: select, use: [p]}\n", srv.URL))
			if err != nil {
				t.Fatal(err)
			}
			FetchAndMergeProxyProviders(context.Background(), bundle, 0, "", srv.URL)
			if len(bundle.ProviderFetchFailures) != 0 || len(bundle.Proxies) != 1 || bundle.Proxies[0].Config.Server != "ok.example" {
				t.Fatalf("%s failed: failures=%v warnings=%v proxies=%+v", tc.name, bundle.ProviderFetchFailures, bundle.Warnings, bundle.Proxies)
			}
		})
	}

	// 2. Truncated fixed-length read error is recorded in ProviderFetchFailures.
	t.Run("truncated_read_error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "500")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("proxies:\n  - {name: half"))
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
				}
			}
		}))
		defer srv.Close()

		bundle, err := ParseFullConfig(fmt.Sprintf("proxy-providers:\n  p: {type: http, url: %s/p}\nproxy-groups:\n  - {name: g, type: select, use: [p]}\n", srv.URL))
		if err != nil {
			t.Fatal(err)
		}
		FetchAndMergeProxyProviders(context.Background(), bundle, 0, "", srv.URL)
		if len(bundle.ProviderFetchFailures) != 1 || bundle.ProviderFetchFailures[0] != "p" {
			t.Fatalf("expected provider failure on truncated read, got failures=%v warnings=%v", bundle.ProviderFetchFailures, bundle.Warnings)
		}
	})

	// 3. Parent context timeout aborts stalled provider cleanly.
	t.Run("parent_timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
		}))
		defer srv.Close()

		bundle, err := ParseFullConfig(fmt.Sprintf("proxy-providers:\n  p: {type: http, url: %s/p}\nproxy-groups:\n  - {name: g, type: select, use: [p]}\n", srv.URL))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()
		FetchAndMergeProxyProviders(ctx, bundle, 0, "", srv.URL)
		if len(bundle.ProviderFetchFailures) != 1 || bundle.ProviderFetchFailures[0] != "p" {
			t.Fatalf("expected timeout failure, got failures=%v warnings=%v", bundle.ProviderFetchFailures, bundle.Warnings)
		}
	})
}

func TestResolveBundleDetoursPolicyGroupPrecedenceOverProviderNode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "proxies:\n  - {name: gateway, type: socks5, server: new.example, port: 1080}\n  - {name: office, type: socks5, server: office.example, port: 1080, dialer-proxy: gateway}\n")
	}))
	defer srv.Close()

	// 1. When a policy group named "gateway" exists, provider node "office" referencing "gateway"
	// must resolve to the policy group (DialerProxyIndex == nil), not the colliding provider node.
	withGroupYAML := fmt.Sprintf(`proxies:
  - {name: old-entry, type: socks5, server: old.example, port: 1080}
proxy-providers:
  b: {type: http, url: %s/b}
proxy-groups:
  - {name: gateway, type: select, proxies: [old-entry]}
  - {name: B-only, type: select, use: [b]}
`, srv.URL)
	bundle, err := ParseFullConfig(withGroupYAML)
	if err != nil {
		t.Fatal(err)
	}
	FetchAndMergeProxyProviders(context.Background(), bundle, 0, "", srv.URL)
	if err := ValidateBundleDependencies(bundle); err != nil {
		t.Fatalf("ValidateBundleDependencies failed: %v", err)
	}
	var office *ParsedProxy
	for i := range bundle.Proxies {
		if bundle.Proxies[i].Name == "office" {
			office = &bundle.Proxies[i]
		}
	}
	if office == nil {
		t.Fatalf("office proxy missing: %+v", bundle.Proxies)
	}
	if office.DialerProxyIndex != nil {
		t.Fatalf("expected policy group precedence (DialerProxyIndex == nil), got %d (%s)", *office.DialerProxyIndex, bundle.Proxies[*office.DialerProxyIndex].Config.Server)
	}

	// 2. When NO policy group named "gateway" exists, provider node "office" still prefers its own
	// provider's "gateway" node over a colliding inline "gateway" node.
	noGroupYAML := fmt.Sprintf(`proxies:
  - {name: gateway, type: socks5, server: inline.example, port: 1080}
proxy-providers:
  b: {type: http, url: %s/b}
proxy-groups:
  - {name: B-only, type: select, use: [b]}
`, srv.URL)
	bundle2, err := ParseFullConfig(noGroupYAML)
	if err != nil {
		t.Fatal(err)
	}
	FetchAndMergeProxyProviders(context.Background(), bundle2, 0, "", srv.URL)
	if err := ValidateBundleDependencies(bundle2); err != nil {
		t.Fatalf("ValidateBundleDependencies(noGroup) failed: %v", err)
	}
	var office2 *ParsedProxy
	for i := range bundle2.Proxies {
		if bundle2.Proxies[i].Name == "office" {
			office2 = &bundle2.Proxies[i]
		}
	}
	if office2 == nil || office2.DialerProxyIndex == nil {
		t.Fatalf("expected same-provider node binding when no policy group exists, got %+v", office2)
	}
	if got := bundle2.Proxies[*office2.DialerProxyIndex].Config.Server; got != "new.example" {
		t.Fatalf("expected same-provider gateway new.example, got %q", got)
	}
}

func TestSharedGroupDependenciesAndDynamicExit(t *testing.T) {
	b := &ParsedBundle{Proxies: []ParsedProxy{{Name: "office", DialerProxyName: "pg:g0"}}}
	for i := 0; i < 80; i++ {
		next := fmt.Sprintf("pg:g%d", i+1)
		b.PolicyGroups = append(b.PolicyGroups, ParsedPolicyGroup{Tag: fmt.Sprintf("g%d", i), Members: []string{next, next}})
	}
	b.PolicyGroups = append(b.PolicyGroups, ParsedPolicyGroup{Tag: "g80", IncludeAllNodes: true})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := ValidateBundleDependenciesContext(ctx, b); err != context.Canceled {
		t.Fatalf("cancel: %v", err)
	}
	if err := ValidateBundleDependencies(b); err == nil {
		t.Fatal("cycle without independent exit")
	}
	b.Proxies = append(b.Proxies, ParsedProxy{Name: "entry"})
	if err := ValidateBundleDependencies(b); err != nil {
		t.Fatal(err)
	}
	b.PolicyGroups[80].ExcludeRegex = "entry"
	if err := ValidateBundleDependencies(b); err == nil {
		t.Fatal("reused result from a different filter")
	}
	b.PolicyGroups[80].Members = []string{"DIRECT", "pg:g0"}
	if err := ValidateBundleDependencies(b); err == nil || !strings.Contains(err.Error(), "circular") {
		t.Fatalf("sibling masked explicit cycle: %v", err)
	}
}

func TestPrivateGeoIPUsesAddressConditions(t *testing.T) {
	for _, token := range []string{"LAN", "private"} {
		b := new(ParsedBundle)
		r := compactMihomoRules([]any{"GEOIP," + token + ",REJECT,no-resolve", "GEOSITE," + token + ",DIRECT"}, b)
		if len(b.Warnings) > 0 || len(r) != 2 || r[0].RuleSets != "" || r[0].Outbound != "REJECT" ||
			r[1].RuleSets != "geosite-private" || r[1].IpCidrs != "" {
			t.Fatal(r, b.Warnings)
		}
		for ip, want := range map[string]bool{"10.1.2.3": true, "192.168.1.1": true, "::1": true, "fd00::5": true, "fe80::1": true, "8.8.8.8": false, "2001:db8::1": false} {
			found := false
			for _, prefix := range strings.Split(r[0].IpCidrs, ",") {
				if netip.MustParsePrefix(prefix).Contains(netip.MustParseAddr(ip)) {
					found = true
				}
			}
			if found != want {
				t.Errorf("%s: got %t", ip, found)
			}
		}
	}
}
