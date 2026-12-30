package topology_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-shared/outboundgroup"
	coreruntime "github.com/hacrubin/hacbox/core-shared/runtime"
	"github.com/hacrubin/hacbox/core-shared/topology"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

func newTestBoxContext(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ctx = pause.WithDefaultManager(ctx)
	ctx = service.ContextWithPtr(ctx, urltest.NewHistoryStorage())
	ctx = box.Context(
		ctx,
		include.InboundRegistry(),
		outboundgroup.NewOutboundRegistry(),
		include.EndpointRegistry(),
		include.DNSTransportRegistry(),
		include.ServiceRegistry(),
		include.CertificateProviderRegistry(),
	)
	return ctx, cancel
}

func validateWithSingBox(t *testing.T, res *topology.CompileResult) (*box.Box, context.Context, context.CancelFunc) {
	t.Helper()
	outbounds := append([]map[string]any{}, res.Outbounds...)
	outbounds = append(outbounds, map[string]any{
		"type": "direct",
		"tag":  "direct",
	})
	doc := map[string]any{
		"log": map[string]any{"level": "error"},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{"type": "local", "tag": "dns-direct"},
			},
			"final": "dns-direct",
		},
		"outbounds": outbounds,
		"route": map[string]any{
			"default_domain_resolver": "dns-direct",
			"final":                   res.FinalOutbound,
		},
	}
	if len(res.Endpoints) > 0 {
		doc["endpoints"] = res.Endpoints
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	ctx, cancel := newTestBoxContext(t)
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		cancel()
		t.Fatalf("sing-box unmarshal failed: %v\nconfig=%s", err, string(raw))
	}
	inst, err := box.New(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		cancel()
		t.Fatalf("sing-box box.New failed: %v\nconfig=%s", err, string(raw))
	}
	return inst, ctx, cancel
}

func sampleProfiles() []topology.ProfileInput {
	return []topology.ProfileInput{
		{
			ID:       1,
			GroupID:  1,
			Name:     "HK IEPL 01",
			Protocol: "VLESS",
			Config: topology.ProxyConfig{
				Protocol:   "VLESS",
				Server:     "198.51.100.1",
				ServerPort: 443,
				UUID:       "11111111-2222-3333-4444-555555555555",
				TlsEnabled: true,
				Sni:        "hk1.example.com",
			},
		},
		{
			ID:       2,
			GroupID:  1,
			Name:     "JP BGP 02",
			Protocol: "SOCKS5",
			Config: topology.ProxyConfig{
				Protocol:   "SOCKS5",
				Server:     "198.51.100.2",
				ServerPort: 1080,
			},
		},
		{
			ID:       3,
			GroupID:  2,
			Name:     "US Residential",
			Protocol: "SOCKS5",
			Config: topology.ProxyConfig{
				Protocol:   "SOCKS5",
				Server:     "198.51.100.3",
				ServerPort: 1080,
				Username:   "user",
				Password:   "pass",
			},
		},
		{
			ID:       4,
			GroupID:  1,
			Name:     "剩余流量: 99GB",
			Protocol: "SOCKS5",
			Config: topology.ProxyConfig{
				Protocol:   "SOCKS5",
				Server:     "198.51.100.4",
				ServerPort: 1080,
			},
		},
		{
			ID:       5,
			GroupID:  2,
			Name:     "HK -> US Res Chain",
			Protocol: "CHAIN",
			Config: topology.ProxyConfig{
				Protocol:  "CHAIN",
				ChainHops: []string{"node:1", "node:2", "node:3"},
			},
		},
		{
			ID:       6,
			GroupID:  2,
			Name:     "WARP WG",
			Protocol: "WIREGUARD",
			Config: topology.ProxyConfig{
				Protocol:         "WIREGUARD",
				Server:           "162.159.192.1",
				ServerPort:       2408,
				WgPrivateKey:     "oK2V2f/4f3x4n4x4n4x4n4x4n4x4n4x4n4x4n4x4n1E=",
				WgPeerPublicKey:  "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
				WgLocalAddresses: []string{"172.16.0.2/32"},
				WgMtu:            1280,
				DetourRef:        "node:1",
			},
		},
	}
}

func TestMultiGroupCompileHotSwitchAndFallback(t *testing.T) {
	profiles := sampleProfiles()
	groups := []topology.PolicyGroupInput{
		{
			ID:              1,
			Tag:             "主选择",
			Type:            "selector",
			Selected:        "pg:自动优选",
			MemberRefs:      []string{"pg:自动优选", "pg:故障转移", "node:5", "direct"},
			IncludeAllNodes: true,
			ExcludeRegex:    topology.DefaultInfoExcludeRegex,
			OrderIndex:      0,
		},
		{
			ID:              2,
			Tag:             "自动优选",
			Type:            "urltest",
			IncludeAllNodes: true,
			SourceGroupIds:  []int64{1},
			ExcludeRegex:    topology.DefaultInfoExcludeRegex,
			IntervalSec:     600,
			ToleranceMs:     50,
			IdleTimeoutSec:  1800,
			OrderIndex:      1,
		},
		{
			ID:         3,
			Tag:        "AI 服务",
			Type:       "selector",
			Selected:   "node:5",
			MemberRefs: []string{"node:5", "node:6", "pg:主选择", "block"},
			OrderIndex: 2,
		},
		{
			ID:             4,
			Tag:            "故障转移",
			Type:           "fallback",
			MemberRefs:     []string{"node:1", "node:2"},
			IntervalSec:    600,
			IdleTimeoutSec: 1800,
			OrderIndex:     3,
		},
	}

	res, err := topology.Compile(topology.CompileRequest{
		ActiveProfileID:     1,
		ActiveGroupID:       1,
		Profiles:            profiles,
		PolicyGroups:        groups,
		PolicyGroupsEnabled: true,
		RuleOutbounds:       []string{"proxy", "pg:AI 服务", "node:3", "direct", "block", "pg:deleted"},
		OutboundMode:        "RULE",
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if !res.MultiGroupMode || res.PrimaryTag != "主选择" || !res.NeedsBlock {
		t.Fatalf("unexpected compile metadata: multi=%v primary=%q block=%v", res.MultiGroupMode, res.PrimaryTag, res.NeedsBlock)
	}
	if res.RuleOutboundMap["proxy"] != "主选择" ||
		res.RuleOutboundMap["pg:AI 服务"] != "AI 服务" ||
		res.RuleOutboundMap["node:3"] != "node_3" ||
		res.RuleOutboundMap["pg:deleted"] != "主选择" {
		t.Fatalf("unexpected rule outbound map: %+v", res.RuleOutboundMap)
	}
	// Ensure info node (ID 4: "剩余流量: 99GB") was excluded and NOT compiled!
	if _, compiledInfo := res.TagToProfileID["node_4"]; compiledInfo {
		t.Fatalf("info pseudo-node node_4 should have been excluded from compilation")
	}
	// Ensure WireGuard endpoint compiled with detour: "node_1"
	if len(res.Endpoints) != 1 || res.Endpoints[0]["detour"] != "node_1" {
		t.Fatalf("expected 1 WG endpoint with detour node_1, got: %+v", res.Endpoints)
	}

	inst, ctx, cancel := validateWithSingBox(t, res)
	defer cancel()
	// Both automatic groups schedule initial checks in Start. Seed fresh
	// records first so a late probe against the documentation IPs cannot
	// delete our fixture while the selector is being inspected.
	history := service.PtrFromContext[urltest.HistoryStorage](ctx)
	history.StoreURLTestHistory("node_1", &adapter.URLTestHistory{Time: time.Now(), Delay: 120})
	history.StoreURLTestHistory("node_2", &adapter.URLTestHistory{Time: time.Now(), Delay: 20})
	if err := inst.Start(); err != nil {
		t.Fatalf("sing-box Start failed: %v", err)
	}
	defer inst.Close()

	coreruntime.ApplySelections(inst, res.DesiredSelections)

	// Verify 0ms hot-switch on selector without restarting sing-box
	if err := coreruntime.SelectOutbound(inst, "AI 服务", "node_6"); err != nil {
		t.Fatalf("SelectOutbound failed: %v", err)
	}
	if err := coreruntime.SelectOutbound(inst, "主选择", "direct"); err != nil {
		t.Fatalf("SelectOutbound to direct failed: %v", err)
	}

	// Verify fallback chooses first healthy candidate in priority order (NOT lowest delay!)
	fbOb, ok := inst.Outbound().Outbound("故障转移")
	if !ok {
		t.Fatalf("fallback group not registered")
	}
	fbOb.(adapter.URLTestGroup).PerformUpdateCheck()

	snaps := coreruntime.SnapshotGroups(inst, ctx)
	byTag := map[string]coreruntime.GroupSnapshot{}
	for _, s := range snaps {
		byTag[s.Tag] = s
	}
	if byTag["AI 服务"].Selected != "node_6" || byTag["AI 服务"].Resolved != "node_6" {
		t.Fatalf("unexpected AI 服务 snapshot: %+v", byTag["AI 服务"])
	}
	if byTag["主选择"].Selected != "direct" || !coreruntime.IsDirectOutbound(func() adapter.Outbound { o, _ := inst.Outbound().Outbound("主选择"); return o }(), "tcp") {
		t.Fatalf("expected 主选择 -> direct, got %+v", byTag["主选择"])
	}
	if byTag["故障转移"].Selected != "node_1" {
		t.Fatalf("expected fallback to pick priority #1 node_1 (120ms) over node_2 (20ms), got %+v", byTag["故障转移"])
	}
	// An explicit zero is unhealthy. A new success must restore priority,
	// even if node_2 is faster. Then exercise removal of the history entry.
	history.StoreURLTestHistory("node_1", &adapter.URLTestHistory{Time: time.Now()})
	fbOb.(adapter.URLTestGroup).PerformUpdateCheck()
	if sel := fbOb.(adapter.OutboundGroup).Selected("tcp"); sel == nil || sel.Tag() != "node_2" {
		t.Fatal("zero-delay result did not select node_2")
	}
	coreruntime.SetOutboundDelay(ctx, inst, "node_1", 120)
	if sel := fbOb.(adapter.OutboundGroup).Selected("tcp"); sel == nil || sel.Tag() != "node_1" {
		t.Fatal("recovered node_1 did not regain priority")
	}
	// Delete node_1 history -> fallback fails over to node_2
	history.DeleteURLTestHistory("node_1")
	fbOb.(adapter.URLTestGroup).PerformUpdateCheck()
	if sel := fbOb.(adapter.OutboundGroup).Selected("tcp"); sel == nil || sel.Tag() != "node_2" {
		t.Fatalf("expected fallback failover to node_2, got %v", sel)
	}
}

func TestChainCycleDetectionAndSharedMiddleHopCloning(t *testing.T) {
	// 1. Cycle in chainHops
	_, err := topology.Compile(topology.CompileRequest{
		ActiveProfileID: 10,
		OutboundMode:    "RULE",
		Profiles: []topology.ProfileInput{
			{ID: 10, Name: "ChainA", Protocol: "CHAIN", Config: topology.ProxyConfig{Protocol: "CHAIN", ChainHops: []string{"node:11"}}},
			{ID: 11, Name: "ChainB", Protocol: "CHAIN", Config: topology.ProxyConfig{Protocol: "CHAIN", ChainHops: []string{"node:10"}}},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "cycle detected") {
		t.Fatalf("expected chain cycle error, got: %v", err)
	}

	// 2. Cycle in policy groups
	_, err = topology.Compile(topology.CompileRequest{
		ActiveProfileID:     1,
		PolicyGroupsEnabled: true,
		OutboundMode:        "RULE",
		Profiles:            sampleProfiles()[:1],
		PolicyGroups: []topology.PolicyGroupInput{
			{ID: 1, Tag: "G1", Type: "selector", MemberRefs: []string{"pg:G2"}},
			{ID: 2, Tag: "G2", Type: "selector", MemberRefs: []string{"pg:G1"}},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "cycle detected") {
		t.Fatalf("expected group cycle error, got: %v", err)
	}

	// 3. Two chains sharing the same middle hop (node:2) with different entry hops (node:1 vs node:4)
	res, err := topology.Compile(topology.CompileRequest{
		ActiveProfileID:     1,
		PolicyGroupsEnabled: true,
		OutboundMode:        "RULE",
		Profiles: []topology.ProfileInput{
			{ID: 1, GroupID: 1, Name: "E1", Protocol: "SOCKS5", Config: topology.ProxyConfig{Protocol: "SOCKS5", Server: "198.51.100.1", ServerPort: 1080}},
			{ID: 2, GroupID: 1, Name: "Mid", Protocol: "SOCKS5", Config: topology.ProxyConfig{Protocol: "SOCKS5", Server: "198.51.100.2", ServerPort: 1080}},
			{ID: 3, GroupID: 1, Name: "ExitA", Protocol: "SOCKS5", Config: topology.ProxyConfig{Protocol: "SOCKS5", Server: "198.51.100.3", ServerPort: 1080}},
			{ID: 4, GroupID: 1, Name: "E2", Protocol: "SOCKS5", Config: topology.ProxyConfig{Protocol: "SOCKS5", Server: "198.51.100.4", ServerPort: 1080}},
			{ID: 5, GroupID: 1, Name: "Chain1", Protocol: "CHAIN", Config: topology.ProxyConfig{Protocol: "CHAIN", ChainHops: []string{"node:1", "node:2", "node:3"}}},
			{ID: 6, GroupID: 1, Name: "Chain2", Protocol: "CHAIN", Config: topology.ProxyConfig{Protocol: "CHAIN", ChainHops: []string{"node:4", "node:2", "node:3"}}},
		},
		PolicyGroups: []topology.PolicyGroupInput{
			{ID: 1, Tag: "Main", Type: "selector", MemberRefs: []string{"node:5", "node:6"}},
		},
	})
	if err != nil {
		t.Fatalf("shared middle hop compile failed: %v", err)
	}
	inst, _, cancel := validateWithSingBox(t, res)
	defer cancel()
	_ = inst.Close()
}

func TestStripLeadingEmoji(t *testing.T) {
	cases := map[string]string{
		"🚀 节点选择":  "节点选择",
		"⚡ 自动选择":  "自动选择",
		"🤖 AI 服务": "AI 服务",
		"🇭🇰 香港节点": "香港节点",
		"主选择":     "主选择",
		"🚀":       "🚀",
	}
	for in, want := range cases {
		if got := topology.StripLeadingEmoji(in); got != want {
			t.Errorf("StripLeadingEmoji(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPhase2ZeroBloatProtocolsValidateWithSingBox(t *testing.T) {
	profiles := []topology.ProfileInput{
		{
			ID: 10, GroupID: 1, Name: "AnyTLS-Node", Protocol: "ANYTLS",
			Config: topology.ProxyConfig{
				Protocol: "ANYTLS", Server: "198.51.100.10", ServerPort: 443,
				Password: "secret-password", Sni: "example.com", UtlsFingerprint: "chrome",
				IdleSessionCheckInterval: "30", IdleSessionTimeout: "45s", MinIdleSession: 2,
			},
		},
		{
			ID: 11, GroupID: 1, Name: "ShadowTLS-v3", Protocol: "SHADOWTLS",
			Config: topology.ProxyConfig{
				Protocol: "SHADOWTLS", Server: "198.51.100.11", ServerPort: 443,
				ProtocolVersion: 3, Password: "stls-password", Sni: "www.bing.com", UtlsFingerprint: "chrome",
			},
		},
		{
			ID: 12, GroupID: 1, Name: "ShadowTLS-v1", Protocol: "SHADOWTLS",
			Config: topology.ProxyConfig{
				Protocol: "SHADOWTLS", Server: "198.51.100.12", ServerPort: 443,
				ProtocolVersion: 1, Sni: "www.bing.com",
			},
		},
		{
			ID: 13, GroupID: 1, Name: "SS-Over-STLS", Protocol: "SHADOWSOCKS",
			Config: topology.ProxyConfig{
				Protocol: "SHADOWSOCKS", Server: "198.51.100.11", ServerPort: 443,
				Method: "aes-256-gcm", Password: "ss-password", DetourRef: "node:11",
			},
		},
		{
			ID: 14, GroupID: 1, Name: "SSH-Node", Protocol: "SSH",
			Config: topology.ProxyConfig{
				Protocol: "SSH", Server: "198.51.100.14", ServerPort: 22,
				Username: "tunnel", Password: "ssh-password",
			},
		},
		{
			ID: 15, GroupID: 1, Name: "Snell-v4", Protocol: "SNELL",
			Config: topology.ProxyConfig{
				Protocol: "SNELL", Server: "198.51.100.15", ServerPort: 443,
				ProtocolVersion: 4, Password: "snell-psk-value-1234",
				ObfsType: "http", TransportHost: "bing.com", SnellReuse: true,
			},
		},
		{
			ID: 16, GroupID: 1, Name: "Snell-v6", Protocol: "SNELL",
			Config: topology.ProxyConfig{
				Protocol: "SNELL", Server: "198.51.100.16", ServerPort: 443,
				ProtocolVersion: 6, Password: "snell-psk-value-5678",
				SnellMode: "default", SnellReuse: true,
			},
		},
		{
			ID: 17, GroupID: 1, Name: "Hysteria-v1", Protocol: "HYSTERIA",
			Config: topology.ProxyConfig{
				Protocol: "HYSTERIA", Server: "198.51.100.17", ServerPort: 443,
				Password: "hy1-auth", ObfsPassword: "xplus-key", Sni: "example.com",
				ServerPorts: []string{"20000-20010", "30000"}, HopInterval: "30",
			},
		},
		{
			ID: 18, GroupID: 1, Name: "Hysteria2-Hop", Protocol: "HYSTERIA2",
			Config: topology.ProxyConfig{
				Protocol: "HYSTERIA2", Server: "198.51.100.18", ServerPort: 443,
				Password: "hy2-password", ObfsType: "gecko", ObfsPassword: "gecko-secret",
				Sni: "example.com", ServerPorts: []string{"40000-40020"}, HopInterval: "25s",
			},
		},
	}

	res, err := topology.Compile(topology.CompileRequest{
		ActiveProfileID:     10,
		PolicyGroupsEnabled: true,
		OutboundMode:        "RULE",
		Profiles:            profiles,
		PolicyGroups: []topology.PolicyGroupInput{
			{ID: 1, Tag: "Main", Type: "selector", IncludeAllNodes: true},
		},
	})
	if err != nil {
		t.Fatalf("compile phase 2 protocols failed: %v", err)
	}
	inst, _, cancel := validateWithSingBox(t, res)
	defer cancel()
	_ = inst.Close()
}

func TestBatchCompilerCancellationDoesNotPoisonGroup(t *testing.T) {
	base := topology.ProxyConfig{Protocol: "SOCKS5", Server: "unit.example", ServerPort: 1080}
	via := base
	via.DetourRef = "pg:entry"
	b := topology.NewBatchUrlTestCompiler([]topology.ProfileInput{
		{ID: 1, GroupID: 1, Name: "edge", Protocol: "SOCKS5", Config: via},
		{ID: 2, GroupID: 1, Name: "start", Protocol: "SOCKS5", Config: base},
	}, []topology.PolicyGroupInput{{OriginGroupID: 1, Tag: "entry", IncludeAllNodes: true, IncludeRegex: "^start$"}}, "", "")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := b.CompileTargetContext(ctx, 1, "probe", 1); err != context.Canceled {
		t.Fatal(err)
	}
	if _, err := b.CompileTargetContext(t.Context(), 1, "probe", 1); err != nil {
		t.Fatal(err)
	}
}
