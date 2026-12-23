package config_test

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

// Use the same local network policy as the daemon, including Lab's explicit
// rejection of TUN requests. Checking with the switch always off masks this.
func checkDesktopConfig(t *testing.T, eng *engine.Engine, raw string, st model.AppSettings) {
	t.Helper()
	err := eng.CheckConfigWithNetworkMode(raw, st.ExternalController, st.TunEnabled)
	if policy := model.DesktopNetwork(); st.TunEnabled && policy != nil && !policy.TUN {
		if !errors.Is(err, model.ErrLabTUN) {
			t.Fatalf("expected Lab to reject TUN, got %v", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("sing-box CheckConfig rejected config: %v", err)
	}
}

// buildSingleNodeRuntimeConfig builds through the live topology entry point
// (the only production path, rpc/fullsub.go) with a single active profile.
// It replaces the removed dead-code builder.BuildRuntimeConfig, whose
// semantics had diverged from the shipped path.
func buildSingleNodeRuntimeConfig(cfg model.ProxyConfig, settings model.AppSettings, rules []model.RoutingRule, ruleSetPaths map[string]string, selfExecPath string) (string, error) {
	profiles := []model.ProxyProfile{{ID: 1, GroupID: 1, Name: "Node", Protocol: cfg.Protocol, Config: cfg}}
	built, err := config.BuildRuntimeConfigWithTopology(1, profiles, nil, settings, rules, ruleSetPaths, selfExecPath)
	if err != nil {
		return "", err
	}
	return built.ConfigJSON, nil
}

func bundledTestRulesets() string {
	if dir := os.Getenv("BARIUM_TEST_RULESETS"); dir != "" {
		return dir
	}
	return filepath.Join("..", "..", "..", "app", "src", "main", "assets", "rulesets")
}

func TestSingBox1146DesktopConfigsAndPerAppRules(t *testing.T) {
	tmpDir := t.TempDir()
	eng := engine.New(filepath.Join(tmpDir, "work"), filepath.Join(tmpDir, "tmp"))

	bundledRulesets := bundledTestRulesets()
	rsm := engine.NewRuleSetManager(tmpDir, bundledRulesets)
	if err := rsm.EnsureBundled(); err != nil {
		t.Fatalf("ensure bundled rulesets: %v", err)
	}
	rsPaths := rsm.ResolvePaths(engine.BundledRuleSetTags)
	if len(rsPaths) != len(engine.BundledRuleSetTags) {
		t.Fatalf("expected %d rulesets, got %d", len(engine.BundledRuleSetTags), len(rsPaths))
	}

	rules := store.DefaultRoutingRules()

	vlessCfg := model.DefaultProxyConfig()
	vlessCfg.Protocol = model.ProtocolVLESS
	vlessCfg.Server = "example.com"
	vlessCfg.ServerPort = 443
	vlessCfg.UUID = "11111111-2222-3333-4444-555555555555"
	vlessCfg.Flow = "xtls-rprx-vision"
	vlessCfg.RealityEnabled = true
	vlessCfg.RealityPublicKey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	vlessCfg.RealityShortId = "01234567"
	vlessCfg.Sni = "www.microsoft.com"

	wgCfg := model.DefaultProxyConfig()
	wgCfg.Protocol = model.ProtocolWireGuard
	wgCfg.Server = "1.2.3.4"
	wgCfg.ServerPort = 51820
	wgCfg.WgPrivateKey = "gAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA="
	wgCfg.WgPeerPublicKey = "hAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA="

	hy2Cfg := model.DefaultProxyConfig()
	hy2Cfg.Protocol = model.ProtocolHysteria2
	hy2Cfg.Server = "hy2.example.com"
	hy2Cfg.ServerPort = 8443
	hy2Cfg.Password = "secret"

	cases := []struct {
		name     string
		cfg      model.ProxyConfig
		settings func() model.AppSettings
	}{
		{
			name: "VLESS Reality + System Proxy + Rule Mode",
			cfg:  vlessCfg,
			settings: func() model.AppSettings {
				s := model.DefaultAppSettings()
				s.TunEnabled = false
				return s
			},
		},
		{
			name: "VLESS + TUN + FakeIP + Per-App Bypass",
			cfg:  vlessCfg,
			settings: func() model.AppSettings {
				s := model.DefaultAppSettings()
				s.TunEnabled = true
				s.PerAppEnabled = true
				s.PerAppBypassMode = true
				s.PerAppEntries = []model.PerAppEntry{
					{ID: "1", Name: "WeChat", ExecPath: `C:\Program Files\Tencent\WeChat\WeChat.exe`, MatchMode: model.MatchModeDirPrefix, Enabled: true},
					{ID: "2", Name: "Safari", ExecPath: `/Applications/Safari.app/Contents/MacOS/Safari`, MatchMode: model.MatchModeBundlePrefix, Enabled: true},
				}
				return s
			},
		},
		{
			name: "WireGuard Endpoint + TUN + Per-App Allowlist (Logical Invert)",
			cfg:  wgCfg,
			settings: func() model.AppSettings {
				s := model.DefaultAppSettings()
				s.TunEnabled = true
				s.PerAppEnabled = true
				s.PerAppBypassMode = false
				s.PerAppEntries = []model.PerAppEntry{
					{ID: "1", Name: "Chrome", ExecPath: `C:\Program Files\Google\Chrome\Application\chrome.exe`, MatchMode: model.MatchModeExactPath, Enabled: true},
					{ID: "2", Name: "git", Pattern: "git.exe", MatchMode: model.MatchModeProcessName, Enabled: true},
				}
				return s
			},
		},
		{
			name: "Hysteria2 + Global Mode + Empty Allowlist",
			cfg:  hy2Cfg,
			settings: func() model.AppSettings {
				s := model.DefaultAppSettings()
				s.OutboundMode = "GLOBAL"
				s.TunEnabled = true
				s.PerAppEnabled = true
				s.PerAppBypassMode = false
				s.PerAppEntries = nil
				return s
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := tc.settings()
			cfgJson, err := buildSingleNodeRuntimeConfig(tc.cfg, st, rules, rsPaths, os.Args[0])
			if err != nil {
				t.Fatalf("buildSingleNodeRuntimeConfig error: %v", err)
			}
			checkDesktopConfig(t, eng, cfgJson, st)
		})
	}
}

func TestPerAppScopeInRuntimeBuilders(t *testing.T) {
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolVLESS
	cfg.Server = "example.com"
	cfg.ServerPort = 443
	cfg.UUID = "11111111-2222-3333-4444-555555555555"
	profiles := []model.ProxyProfile{{ID: 1, GroupID: 1, Name: "Demo", Config: cfg}}
	entry := model.PerAppEntry{MatchMode: model.MatchModeProcessName, Pattern: "demo", Enabled: true}

	for _, tc := range []struct {
		name        string
		tun, bypass bool
		entries     []model.PerAppEntry
		wantFilter  bool
	}{
		{"system proxy only", false, false, []model.PerAppEntry{entry}, false},
		{"empty allowlist", true, false, nil, false},
		{"disabled entry", true, false, []model.PerAppEntry{{Pattern: "demo"}}, false},
		{"bypass", true, true, []model.PerAppEntry{entry}, true},
		{"allowlist", true, false, []model.PerAppEntry{entry}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := model.DefaultAppSettings()
			st.TunEnabled, st.PerAppEnabled = tc.tun, true
			st.PerAppBypassMode, st.PerAppEntries = tc.bypass, tc.entries
			single, err := buildSingleNodeRuntimeConfig(cfg, st, nil, nil, "")
			if err != nil {
				t.Fatal(err)
			}
			st.PolicyGroupsEnabled = true
			groups := []model.PolicyGroup{{ID: 1, Tag: "Main", Type: "selector", IncludeAllNodes: true}}
			multi, err := config.BuildRuntimeConfigWithTopology(1, profiles, groups, st, nil, nil, "")
			if err != nil {
				t.Fatal(err)
			}
			for _, raw := range []string{single, multi.ConfigJSON} {
				var root struct {
					Route struct{ Rules []map[string]any }
				}
				if err := json.Unmarshal([]byte(raw), &root); err != nil {
					t.Fatal(err)
				}
				found := false
				for _, rule := range root.Route.Rules {
					if rule["outbound"] != "direct" {
						continue
					}
					if _, ok := rule["network"]; ok {
						t.Fatalf("unconditional direct rule: %v", rule)
					}
					if rule["type"] != "logical" {
						continue
					}
					children := rule["rules"].([]any)
					scope := children[0].(map[string]any)
					match := children[1].(map[string]any)
					if rule["mode"] != "and" || fmt.Sprint(scope["inbound"]) != "[tun-in]" ||
						match["mode"] != "or" || match["invert"] != !tc.bypass {
						t.Fatalf("incorrect TUN scope: %v", rule)
					}
					found = true
				}
				if found != tc.wantFilter {
					t.Fatalf("per-app filter present = %t, want %t", found, tc.wantFilter)
				}
			}
		})
	}
}

func TestShareLinksAndClashYamlParsing(t *testing.T) {
	links := []string{
		"vless://11111111-2222-3333-4444-555555555555@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=abc123&sid=01#TestVLESS",
		"trojan://pass123@tr.example.com:443?sni=tr.example.com#TestTrojan",
		"hysteria2://mysecret@hy.example.com:8443?sni=hy.example.com&insecure=1#TestHY2",
		"ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@ss.example.com:8388#TestSS",
	}
	parsed := parser.ParseSubscriptionContent(strings.Join(links, "\n"))
	if len(parsed) != 4 {
		t.Fatalf("expected 4 parsed links, got %d", len(parsed))
	}
	for _, p := range parsed {
		exported := parser.ExportShareLink(p.Name, p.Config)
		if exported == "" {
			t.Fatalf("empty export link for %s", p.Name)
		}
	}

	clashYaml := `
proxies:
  - name: "HK 01"
    type: vless
    server: hk.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: hk.example.com
  - name: "JP 02"
    type: hysteria2
    server: jp.example.com
    port: 443
    password: secret
    sni: jp.example.com
`
	yamlNodes := parser.ParseSubscriptionContent(clashYaml)
	if len(yamlNodes) != 2 {
		t.Fatalf("expected 2 Clash YAML nodes, got %d", len(yamlNodes))
	}
}

func TestReplaceGroupProfilesRemapsChainAndPolicyRefs(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	sub, err := st.CreateGroup(model.ProxyGroup{Name: "SubA", Type: model.GroupSubscription, SubscriptionUrl: "https://example.com/sub"})
	if err != nil {
		t.Fatalf("SaveGroup sub: %v", err)
	}
	manual, err := st.CreateGroup(model.ProxyGroup{Name: "Manual", Type: model.GroupManual})
	if err != nil {
		t.Fatalf("SaveGroup manual: %v", err)
	}
	p1Cfg := model.DefaultProxyConfig()
	p1Cfg.Protocol = model.ProtocolShadowsocks
	p1Cfg.Server = "us.example.com"
	p1Cfg.ServerPort = 8388
	p2Cfg := model.DefaultProxyConfig()
	p2Cfg.Protocol = model.ProtocolVMESS
	p2Cfg.Server = "jp.example.com"
	p2Cfg.ServerPort = 443
	added, err := st.ReplaceGroupProfiles(sub.ID, []model.ProxyProfile{
		{Name: "US-1", Protocol: model.ProtocolShadowsocks, Config: p1Cfg},
		{Name: "JP-1", Protocol: model.ProtocolVMESS, Config: p2Cfg},
	})
	if err != nil || len(added) != 2 {
		t.Fatalf("initial ReplaceGroupProfiles: %v len=%d", err, len(added))
	}
	oldUS, oldJP := added[0].ID, added[1].ID
	chainCfg := model.DefaultProxyConfig()
	chainCfg.Protocol = model.ProtocolChain
	chainCfg.ChainHops = []string{
		"node:" + strings.TrimSpace(formatInt64(oldUS)),
		"node:" + strings.TrimSpace(formatInt64(oldJP)),
	}
	chain, err := st.SaveProfile(model.ProxyProfile{
		GroupID:  manual.ID,
		Name:     "MyChain",
		Protocol: model.ProtocolChain,
		Config:   chainCfg,
	})
	if err != nil {
		t.Fatalf("SaveProfile chain: %v", err)
	}
	_, err = st.SavePolicyGroup(model.PolicyGroup{
		Tag:        "Main",
		Type:       "selector",
		Selected:   "node:" + formatInt64(oldUS),
		MemberRefs: []string{"node:" + formatInt64(oldJP)},
	})
	if err != nil {
		t.Fatalf("SavePolicyGroup: %v", err)
	}

	// Refresh subscription: US-1 unchanged, JP-1 moved server keeping name
	p2Moved := p2Cfg
	p2Moved.Server = "jp2.example.com"
	refreshed, err := st.ReplaceGroupProfiles(sub.ID, []model.ProxyProfile{
		{Name: "US-1", Protocol: model.ProtocolShadowsocks, Config: p1Cfg},
		{Name: "JP-1", Protocol: model.ProtocolVMESS, Config: p2Moved},
	})
	if err != nil || len(refreshed) != 2 {
		t.Fatalf("refresh ReplaceGroupProfiles: %v", err)
	}
	newUS, newJP := refreshed[0].ID, refreshed[1].ID
	if newUS == oldUS || newJP == oldJP {
		t.Fatalf("expected new IDs after refresh")
	}
	var gotChain *model.ProxyProfile
	for _, p := range st.Profiles() {
		if p.ID == chain.ID {
			cp := p
			gotChain = &cp
		}
	}
	if gotChain == nil || len(gotChain.Config.ChainHops) != 2 ||
		gotChain.Config.ChainHops[0] != "node:"+formatInt64(newUS) ||
		gotChain.Config.ChainHops[1] != "node:"+formatInt64(newJP) {
		t.Fatalf("chain hops not remapped: %+v (want %d -> %d)", gotChain, newUS, newJP)
	}
	pgs := st.PolicyGroups()
	if len(pgs) != 1 || pgs[0].Selected != "node:"+formatInt64(newUS) || pgs[0].MemberRefs[0] != "node:"+formatInt64(newJP) {
		t.Fatalf("policy group refs not remapped: %+v", pgs)
	}
}

func TestSplitHorizonDirectDNSAndRuleOrderValidation(t *testing.T) {
	tmpDir := t.TempDir()
	eng := engine.New(filepath.Join(tmpDir, "work"), filepath.Join(tmpDir, "tmp"))
	bundledRulesets := bundledTestRulesets()
	rsm := engine.NewRuleSetManager(tmpDir, bundledRulesets)
	if err := rsm.EnsureBundled(); err != nil {
		t.Fatalf("ensure bundled rulesets: %v", err)
	}
	rsPaths := rsm.ResolvePaths(engine.BundledRuleSetTags)

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	// Newly added custom rule must be inserted at top (orderIndex 0), ahead of built-in presets.
	saved, err := st.SaveRule(model.RoutingRule{
		Name:           "Intranet Direct",
		Enabled:        true,
		DomainSuffixes: "bbs.example.org, campus.example.edu.cn",
		Outbound:       "direct",
	})
	if err != nil {
		t.Fatalf("SaveRule: %v", err)
	}
	rules := st.Rules()
	if len(rules) < 2 || rules[0].ID != saved.ID || rules[0].OrderIndex != 0 {
		t.Fatalf("expected custom rule at top (orderIndex=0), got first=%+v", rules[0])
	}

	vlessCfg := model.DefaultProxyConfig()
	vlessCfg.Protocol = model.ProtocolVLESS
	vlessCfg.Server = "example.com"
	vlessCfg.ServerPort = 443
	vlessCfg.UUID = "11111111-2222-3333-4444-555555555555"

	settings := model.DefaultAppSettings()
	settings.TunEnabled = false
	settings.OutboundMode = "RULE"

	built, err := config.BuildRuntimeConfigWithTopology(
		1,
		[]model.ProxyProfile{{ID: 1, GroupID: 1, Name: "Node", Protocol: model.ProtocolVLESS, Config: vlessCfg}},
		nil,
		settings,
		rules,
		rsPaths,
		os.Args[0],
	)
	if err != nil {
		t.Fatalf("BuildRuntimeConfigWithTopology: %v", err)
	}
	if err := eng.CheckConfig(built.ConfigJSON); err != nil {
		t.Fatalf("sing-box CheckConfig rejected split-horizon config:\n%v\nConfig:\n%s", err, built.ConfigJSON)
	}

	// Verify custom direct rule emits both pre-route resolve action and dns-local evaluate + dns-direct fallback.
	var parsed map[string]any
	if err := json.Unmarshal([]byte(built.ConfigJSON), &parsed); err != nil {
		t.Fatalf("unmarshal built config: %v", err)
	}
	if !strings.Contains(built.ConfigJSON, `"server": "dns-local"`) {
		t.Fatalf("expected dns-local split-horizon evaluation in DNS rules")
	}
	if !strings.Contains(built.ConfigJSON, `"action": "resolve"`) {
		t.Fatalf("expected pre-route resolve action for direct domain rules")
	}

	// Also verify DIRECT mode validates cleanly with sing-box.
	settings.OutboundMode = "DIRECT"
	directBuilt, err := config.BuildRuntimeConfigWithTopology(
		-1,
		nil,
		nil,
		settings,
		rules,
		rsPaths,
		os.Args[0],
	)
	if err != nil {
		t.Fatalf("BuildRuntimeConfigWithTopology DIRECT: %v", err)
	}
	if err := eng.CheckConfig(directBuilt.ConfigJSON); err != nil {
		t.Fatalf("sing-box CheckConfig rejected DIRECT config:\n%v\nConfig:\n%s", err, directBuilt.ConfigJSON)
	}
}

func formatInt64(v int64) string {
	return strconv.FormatInt(v, 10)
}

func TestBatchUrlTestTopologyReuseAndZeroGroupParity(t *testing.T) {
	const count = 300
	nodes := make([]model.ProxyProfile, count)
	for i := range nodes {
		name := fmt.Sprintf("r%02d-node-%04d", i%12, i)
		nodes[i] = model.ProxyProfile{
			ID: int64(i + 1), GroupID: 1, Name: name, Protocol: model.ProtocolSOCKS5,
			Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: name + ".example", ServerPort: 1080},
		}
	}
	nodes[count-1].Config.DetourRef = "node:1"
	var groups []model.PolicyGroup
	for i := 0; i < 24; i++ {
		groups = append(groups, model.PolicyGroup{
			ID: int64(i + 1), Tag: fmt.Sprintf("region-%02d", i), OriginGroupId: 1,
			Type: "selector", IncludeAllNodes: true, SourceGroupIds: []int64{1},
			IncludeRegex: fmt.Sprintf("^r%02d-node-[0-9]+$", i%12),
		})
	}
	settings := model.AppSettings{SelectedGroupId: 1}
	cfgZero, errsZero, err := config.BuildBatchUrlTestConfigWithTopologyDetailed(nodes, nodes, nil, settings)
	if err != nil || len(errsZero) != 0 {
		t.Fatalf("zero-group batch failed: err=%v errs=%v", err, errsZero)
	}
	start := time.Now()
	cfgWithGroups, errsGroups, err := config.BuildBatchUrlTestConfigWithTopologyDetailed(nodes, nodes, groups, settings)
	elapsed := time.Since(start)
	if err != nil || len(errsGroups) != 0 {
		t.Fatalf("24-group batch failed: err=%v errs=%v", err, errsGroups)
	}
	if sha256.Sum256([]byte(cfgZero)) != sha256.Sum256([]byte(cfgWithGroups)) {
		t.Fatal("batch URLTest config digest diverged between 0 and 24 unrelated dynamic groups")
	}
	t.Logf("N=%d groups=24 elapsed=%v", count, elapsed)
}

func TestBatchUrlTestMixedDnsTagIsolationAndOrderIndependence(t *testing.T) {
	tmpDir := t.TempDir()
	eng := engine.New(filepath.Join(tmpDir, "work"), filepath.Join(tmpDir, "tmp"))
	resolverServerByTag := func(t *testing.T, raw string) (map[string]string, map[string]string) {
		t.Helper()
		var doc struct {
			DNS struct {
				Servers []struct {
					Tag    string `json:"tag"`
					Server string `json:"server"`
				} `json:"servers"`
			} `json:"dns"`
			Outbounds []map[string]any `json:"outbounds"`
			Endpoints []map[string]any `json:"endpoints"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatal(err)
		}
		dnsAddrByTag := map[string]string{}
		for _, s := range doc.DNS.Servers {
			dnsAddrByTag[s.Tag] = s.Server
		}
		extractDR := func(obj map[string]any) string {
			switch dr := obj["domain_resolver"].(type) {
			case string:
				return dnsAddrByTag[dr]
			case map[string]any:
				if srv, ok := dr["server"].(string); ok {
					return dnsAddrByTag[srv]
				}
			}
			return ""
		}
		resolved := map[string]string{}
		for _, ob := range doc.Outbounds {
			if tag, _ := ob["tag"].(string); tag != "" {
				resolved[tag] = extractDR(ob)
			}
		}
		for _, ep := range doc.Endpoints {
			if tag, _ := ep["tag"].(string); tag != "" {
				resolved[tag] = extractDR(ep)
			}
		}
		return dnsAddrByTag, resolved
	}

	nodeA := model.ProxyProfile{
		ID: 1, GroupID: 1, Name: "A", Protocol: model.ProtocolSOCKS5,
		Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "a.example", ServerPort: 1080, ServerDns: "192.0.2.1"},
	}
	nodeB := model.ProxyProfile{
		ID: 2, GroupID: 1, Name: "B", Protocol: model.ProtocolSOCKS5,
		Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "b.example", ServerPort: 1080, ServerDns: "192.0.2.2"},
	}
	nodeC := model.ProxyProfile{
		ID: 3, GroupID: 1, Name: "C", Protocol: model.ProtocolSOCKS5,
		Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "c.example", ServerPort: 1080, DetourRef: "node:1"},
	}
	wgD := model.ProxyProfile{
		ID: 4, GroupID: 1, Name: "WG-D", Protocol: model.ProtocolWireGuard,
		Config: model.ProxyConfig{
			Protocol:         model.ProtocolWireGuard,
			Server:           "wg-d.example",
			ServerPort:       51820,
			ServerDns:        "192.0.2.3",
			WgPrivateKey:     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			WgPeerPublicKey:  "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
			WgLocalAddresses: []string{"10.0.0.2/32"},
		},
	}
	all := []model.ProxyProfile{nodeA, nodeB, nodeC, wgD}

	orders := []struct {
		name    string
		targets []model.ProxyProfile
	}{
		{"AB", []model.ProxyProfile{nodeA, nodeB}},
		{"ABC", []model.ProxyProfile{nodeA, nodeB, nodeC}},
		{"CAB", []model.ProxyProfile{nodeC, nodeA, nodeB}},
		{"BCAD", []model.ProxyProfile{nodeB, nodeC, nodeA, wgD}},
	}

	for _, strat := range []string{"", "PREFER_IPV4"} {
		for _, ord := range orders {
			t.Run(fmt.Sprintf("strat_%s_%s", strat, ord.name), func(t *testing.T) {
				settings := model.AppSettings{
					SelectedGroupId:      1,
					DirectDns:            "192.0.2.254",
					ServerDomainStrategy: strat,
				}
				cfg, errs, err := config.BuildBatchUrlTestConfigWithTopologyDetailed(ord.targets, all, nil, settings)
				if err != nil || len(errs) != 0 {
					t.Fatalf("build failed: err=%v errs=%v", err, errs)
				}
				if err := eng.CheckConfig(cfg); err != nil {
					t.Fatalf("CheckConfig failed: %v\n%s", err, cfg)
				}
				_, resolved := resolverServerByTag(t, cfg)
				if got := resolved["node-1"]; got != "192.0.2.1" {
					t.Fatalf("node-1 (A) resolver=%q, want 192.0.2.1", got)
				}
				if got := resolved["node-2"]; got != "192.0.2.2" {
					t.Fatalf("node-2 (B) resolver=%q, want 192.0.2.2", got)
				}
				if ord.name != "AB" {
					if got := resolved["node_1"]; got != "192.0.2.1" {
						t.Fatalf("node_1 (C detour -> A) resolver=%q, want 192.0.2.1", got)
					}
				}
				if ord.name == "BCAD" {
					if got := resolved["node-4"]; got != "192.0.2.3" {
						t.Fatalf("node-4 (WG-D endpoint) resolver=%q, want 192.0.2.3", got)
					}
				}
			})
		}
	}
}

func TestMissingNonDirectRuleSetFailsClosedUnderDirectFallback(t *testing.T) {
	s := model.DefaultAppSettings()
	s.OutboundMode = "RULE"
	s.ResolvedDefaultOutbound = "direct"
	p := model.ProxyProfile{
		ID:       1,
		GroupID:  1,
		Name:     "Demo",
		Protocol: model.ProtocolSOCKS5,
		Config:   model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "198.51.100.10", ServerPort: 1080},
	}
	rules := []model.RoutingRule{
		{Name: "Office Proxy", Enabled: true, RuleSets: "office", ProcessNames: "demo.exe", Outbound: "proxy"},
	}
	if _, err := config.BuildRuntimeConfigWithScopedTopology(1, []model.ProxyProfile{p}, nil, nil, s, rules, nil, ""); err == nil {
		t.Fatal("expected missing non-direct rule-set under direct fallback to fail closed")
	}
	if _, err := buildSingleNodeRuntimeConfig(p.Config, s, rules, nil, ""); err == nil {
		t.Fatal("expected single-node build to reject missing non-direct rule-set under direct fallback")
	}

	// Even with final=proxy, a missing proxy rule-set before a lower-priority direct rule must fail closed.
	s.ResolvedDefaultOutbound = "proxy"
	mixedRules := []model.RoutingRule{
		{Name: "Office Proxy", Enabled: true, RuleSets: "office", ProcessNames: "demo.exe", Outbound: "proxy"},
		{Name: "Rest of App Direct", Enabled: true, ProcessNames: "demo.exe", Outbound: "direct"},
	}
	if _, err := config.BuildRuntimeConfigWithScopedTopology(1, []model.ProxyProfile{p}, nil, nil, s, mixedRules, nil, ""); err == nil {
		t.Fatal("expected missing proxy rule-set before lower-priority direct rule to fail closed under final=proxy")
	}

	// Disjoint later rules (e.g. TCP missing rule-set vs UDP direct, or disjoint ports/processes) must NOT be over-rejected.
	disjointNetRules := []model.RoutingRule{
		{Name: "Office TCP Proxy", Enabled: true, RuleSets: "office", Network: "tcp", Outbound: "proxy"},
		{Name: "UDP Direct", Enabled: true, Network: "udp", Outbound: "direct"},
	}
	if _, err := config.BuildRuntimeConfigWithScopedTopology(1, []model.ProxyProfile{p}, nil, nil, s, disjointNetRules, nil, ""); err != nil {
		t.Fatalf("expected disjoint TCP/UDP rules to succeed under final=proxy, got %v", err)
	}
	if _, err := buildSingleNodeRuntimeConfig(p.Config, s, disjointNetRules, nil, ""); err != nil {
		t.Fatalf("expected single-node build disjoint TCP/UDP rules to succeed, got %v", err)
	}
	overlapNetRules := []model.RoutingRule{
		{Name: "Office TCP Proxy", Enabled: true, RuleSets: "office", Network: "tcp", Outbound: "proxy"},
		{Name: "TCP Direct", Enabled: true, Network: "tcp", Outbound: "direct"},
	}
	if _, err := config.BuildRuntimeConfigWithScopedTopology(1, []model.ProxyProfile{p}, nil, nil, s, overlapNetRules, nil, ""); err == nil {
		t.Fatal("expected overlapping TCP direct rule to reject missing TCP proxy rule-set")
	}

	disjointPortRules := []model.RoutingRule{
		{Name: "Office 443 Proxy", Enabled: true, RuleSets: "office", Ports: "443", Outbound: "proxy"},
		{Name: "DNS 53 Direct", Enabled: true, Ports: "53", Outbound: "direct"},
	}
	if _, err := buildSingleNodeRuntimeConfig(p.Config, s, disjointPortRules, nil, ""); err != nil {
		t.Fatalf("expected disjoint port rules to succeed under final=proxy, got %v", err)
	}

	// Android-only package+domain rules synced to desktop must be skipped rather than broadened across all processes.
	androidOnlyRule := []model.RoutingRule{
		{Name: "Android App Direct", Enabled: true, Packages: "com.example.app", Domains: "android-only.example.org", Outbound: "direct"},
	}
	outJSON, err := buildSingleNodeRuntimeConfig(p.Config, s, androidOnlyRule, nil, "")
	if err != nil {
		t.Fatalf("build config with android-only package rule: %v", err)
	}
	if strings.Contains(outJSON, "android-only.example.org") {
		t.Fatalf("expected Android-only package+domain rule not to be broadened on desktop: %s", outJSON)
	}

	// A package/process-scoped UDP:443 block rule must never expand into a global QUIC block in GLOBAL mode.
	globalSettings := s
	globalSettings.OutboundMode = "GLOBAL"
	scopedQuic := []model.RoutingRule{
		{Name: "Single App QUIC", Enabled: true, Packages: "com.example.mobile", Network: "udp", Ports: "443", Outbound: "block"},
	}
	singleGlobal, err := buildSingleNodeRuntimeConfig(p.Config, globalSettings, scopedQuic, nil, "")
	if err != nil {
		t.Fatalf("build GLOBAL single config: %v", err)
	}
	if strings.Contains(singleGlobal, `"action": "reject"`) {
		t.Fatalf("scoped UDP:443 rule must not emit global QUIC reject in single GLOBAL mode: %s", singleGlobal)
	}
	topoGlobal, err := config.BuildRuntimeConfigWithScopedTopology(1, []model.ProxyProfile{p}, nil, nil, globalSettings, scopedQuic, nil, "")
	if err != nil {
		t.Fatalf("build GLOBAL topology config: %v", err)
	}
	if strings.Contains(topoGlobal.ConfigJSON, `"action": "reject"`) {
		t.Fatalf("scoped UDP:443 rule must not emit global QUIC reject in topology GLOBAL mode: %s", topoGlobal.ConfigJSON)
	}

	// PrimarySelectorContainsNode must resolve sourceGroupIds=-1 and explicit source lists identically to topology.Compile.
	p2 := model.ProxyProfile{
		ID:       2,
		GroupID:  2,
		Name:     "Sub2 Node",
		Protocol: model.ProtocolSOCKS5,
		Config:   model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "198.51.100.20", ServerPort: 1080},
	}
	pgSettings := s
	pgSettings.PolicyGroupsEnabled = true
	activeSourcePG := []model.PolicyGroup{
		{ID: 1, Tag: "Main", Type: "selector", Selected: "direct", MemberRefs: []string{"direct"}, SourceGroupIds: []int64{-1}, IncludeAllNodes: true},
	}
	tag, ok, err := config.PrimarySelectorContainsNode(2, 2, []model.ProxyProfile{p, p2}, activeSourcePG, activeSourcePG, pgSettings, 2)
	if err != nil || !ok || tag != "Main" {
		t.Fatalf("expected active-source (-1) selector to contain node 2, got tag=%q ok=%v err=%v", tag, ok, err)
	}
	explicitSourcePG := []model.PolicyGroup{
		{ID: 1, Tag: "Both", Type: "selector", Selected: "node:1", SourceGroupIds: []int64{1, 2}, IncludeAllNodes: false},
	}
	tag, ok, err = config.PrimarySelectorContainsNode(2, 2, []model.ProxyProfile{p, p2}, explicitSourcePG, explicitSourcePG, pgSettings, 2)
	if err != nil || !ok || tag != "Both" {
		t.Fatalf("expected explicit-source selector (IncludeAllNodes=false) to contain node 2, got tag=%q ok=%v err=%v", tag, ok, err)
	}
}
