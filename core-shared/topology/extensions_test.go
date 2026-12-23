package topology

import "testing"

func TestWebSocketEarlyData(t *testing.T) {
	for _, tc := range []struct {
		path       string
		size       int
		header     string
		wantPath   string
		wantSize   int
		wantHeader string
	}{
		{"/ws?ed=2048&sig=a%2Fb", 0, "", "/ws?sig=a%2Fb", 2048, "Sec-WebSocket-Protocol"},
		{"/?ed=100", 200, "X-Data", "/", 200, "X-Data"},
		{"/ws?ed=bad", 0, "", "/ws?ed=bad", 0, ""},
		{"/ws", 512, "", "/ws", 512, ""},
	} {
		path, size, header := WebSocketEarlyData(tc.path, tc.size, tc.header)
		if path != tc.wantPath || size != tc.wantSize || header != tc.wantHeader {
			t.Errorf("%q: got %q, %d, %q", tc.path, path, size, header)
		}
	}
}

func TestRealmDoesNotEmitFixedPeer(t *testing.T) {
	cfg := ProxyConfig{
		Server: "old.example", ServerPort: 443, ServerPorts: []string{"8000:9000"}, HopInterval: "30s",
		RealmUrl: "https://coord.example", RealmId: "lab", RealmStun: []string{"stun.example:3478"},
	}
	ob := BuildProxyOutbound(cfg, "HYSTERIA2", "proxy", "", "", "")
	for _, k := range []string{"server", "server_port", "server_ports", "hop_interval"} {
		if _, ok := ob[k]; ok {
			t.Errorf("realm conflicts with %s", k)
		}
	}
	if ob["realm"] == nil {
		t.Fatal("realm missing")
	}

	// Scheme-less RealmUrl must still preserve SNI fallback instead of wiping c.Server.
	cfgNoScheme := ProxyConfig{
		Server: "fallback.example", RealmUrl: "coord.example:443", RealmId: "lab",
	}
	ob2 := BuildProxyOutbound(cfgNoScheme, "HYSTERIA2", "proxy", "", "", "")
	tlsObj, _ := ob2["tls"].(map[string]any)
	if tlsObj["server_name"] != "coord.example" {
		t.Fatalf("scheme-less RealmUrl SNI fallback = %v, want coord.example", tlsObj["server_name"])
	}
}

func TestVLESSEncryptionClearsIncompatibleFlow(t *testing.T) {
	cfg := ProxyConfig{
		Server: "example.com", ServerPort: 443, UUID: "11111111-2222-3333-4444-555555555555",
		VlessEncryption: "mlkem768x25519plus.native.1rtt.test",
		Flow:            "xtls-rprx-vision",
		Transport:       "tcp",
		TlsEnabled:      true,
	}
	ob := BuildProxyOutbound(cfg, "VLESS", "proxy", "", "", "")
	if ob["encryption"] != cfg.VlessEncryption {
		t.Fatalf("missing encryption: %+v", ob)
	}
	if _, hasFlow := ob["flow"]; hasFlow {
		t.Fatalf("incompatible XTLS flow must be omitted when VLESS Encryption is active: %+v", ob)
	}
}

func TestCompileForUrlTestDynamicGroupRespectsSourceGroupIdsAndSkipsCycles(t *testing.T) {
	req := CompileRequest{
		ActiveProfileID:     20,
		ActiveGroupID:       2,
		PolicyGroupsEnabled: false,
		OutboundMode:        "RULE",
		Profiles: []ProfileInput{
			{ID: 10, GroupID: 1, Name: "entry", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "other.example", ServerPort: 1080}},
			{ID: 20, GroupID: 2, Name: "office", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "office.example", ServerPort: 1080, DetourRef: "pg:entry-group"}, OrderIndex: 0},
			{ID: 21, GroupID: 2, Name: "entry", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "own.example", ServerPort: 1080}, OrderIndex: 1},
		},
		PolicyGroups: []PolicyGroupInput{
			{Tag: "entry-group", Type: "selector", IncludeAllNodes: true, SourceGroupIds: []int64{2}, IncludeRegex: "^entry$"},
		},
	}
	res, err := CompileForUrlTest(req, 20, "node-20")
	if err != nil {
		t.Fatalf("CompileForUrlTest failed: %v", err)
	}
	var entryServer string
	for _, ob := range res.Outbounds {
		if ob["tag"] == "node_21" {
			entryServer, _ = ob["server"].(string)
		}
		if ob["server"] == "other.example" {
			t.Fatalf("dynamic group crossed SourceGroupIds into another subscription: %+v", res.Outbounds)
		}
	}
	if entryServer != "own.example" {
		t.Fatalf("expected own.example entry, got %q (outbounds=%+v)", entryServer, res.Outbounds)
	}

	// Even with empty IncludeRegex and office ordered before entry, cycle-skipping must pick entry (own.example).
	req.PolicyGroups[0].IncludeRegex = ""
	res2, err := CompileForUrlTest(req, 20, "node-20")
	if err != nil {
		t.Fatalf("unfiltered dynamic group failed instead of skipping cyclic office: %v", err)
	}
	foundOwn := false
	for _, ob := range res2.Outbounds {
		if ob["server"] == "own.example" {
			foundOwn = true
		}
		if ob["server"] == "other.example" {
			t.Fatalf("unfiltered dynamic group leaked other subscription: %+v", res2.Outbounds)
		}
	}
	if !foundOwn {
		t.Fatalf("expected own.example entry after skipping cyclic office: %+v", res2.Outbounds)
	}

	// Malformed IncludeRegex must fail loudly instead of acting as unfiltered.
	req.PolicyGroups[0].IncludeRegex = "["
	if _, err := CompileForUrlTest(req, 20, "node-20"); err == nil {
		t.Fatal("expected error for malformed IncludeRegex in fallback dynamic group")
	}
}

func TestCompileDynamicGroupOrderIndependentAndCrossSubScope(t *testing.T) {
	// 1. Dynamic include-all group must exclude dependent exit regardless of actual OrderIndex compilation order.
	baseProfiles := []ProfileInput{
		{ID: 1, GroupID: 1, Name: "entry", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "own.example", ServerPort: 1080}},
		{ID: 2, GroupID: 1, Name: "office", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "office.example", ServerPort: 1080, DetourRef: "pg:entry-group"}},
	}
	for _, tc := range []struct {
		name     string
		routeIdx int
		dynIdx   int
	}{
		{"route_first", 0, 1},
		{"dynamic_first", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			groups := []PolicyGroupInput{
				{ID: 1, Tag: "route", Type: "selector", MemberRefs: []string{"node:2"}, OriginGroupID: 1, OrderIndex: tc.routeIdx},
				{ID: 2, Tag: "entry-group", Type: "selector", IncludeAllNodes: true, SourceGroupIds: []int64{1}, OriginGroupID: 1, OrderIndex: tc.dynIdx},
			}
			res, err := Compile(CompileRequest{
				ActiveProfileID:     2,
				ActiveGroupID:       1,
				Profiles:            baseProfiles,
				PolicyGroups:        groups,
				PolicyGroupsEnabled: true,
				OutboundMode:        "RULE",
			})
			if err != nil {
				t.Fatalf("Compile(%s) failed: %v", tc.name, err)
			}
			for _, ob := range res.Outbounds {
				if ob["tag"] == "entry-group" {
					members, _ := ob["outbounds"].([]string)
					for _, m := range members {
						if m == "node_2" {
							t.Fatalf("%s: cyclic office node_2 included in entry-group: %v", tc.name, members)
						}
					}
					if len(members) != 1 || members[0] != "node_1" {
						t.Fatalf("%s: expected [node_1], got %v", tc.name, members)
					}
				}
			}
		})
	}

	// 2. Stale Selected ("direct" not in MemberRefs) must be ignored in fallback resolution.
	staleReq := CompileRequest{
		ActiveProfileID:     2,
		ActiveGroupID:       1,
		Profiles:            baseProfiles,
		PolicyGroups:        []PolicyGroupInput{{ID: 2, Tag: "entry-group", Type: "selector", Selected: "direct", MemberRefs: []string{"node:1"}, OriginGroupID: 1}},
		PolicyGroupsEnabled: false,
		OutboundMode:        "RULE",
	}
	staleRes, err := Compile(staleReq)
	if err != nil {
		t.Fatalf("stale selection fallback compile failed: %v", err)
	}
	foundDetour := false
	for _, ob := range staleRes.Outbounds {
		if ob["tag"] == "proxy" && ob["detour"] == "node_1" {
			foundDetour = true
		}
	}
	if !foundDetour {
		t.Fatalf("stale direct selection bypassed required node_1 detour: %+v", staleRes.Outbounds)
	}

	// 3. Mutual 2-hop dynamic cycle (group-a includes node-1 -> group-b includes node-2 -> group-a)
	// must break cleanly without emitting a circular outbound dependency in either OrderIndex order.
	mutualProfiles := []ProfileInput{
		{ID: 10, GroupID: 1, Name: "clean", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "clean.example", ServerPort: 1080}},
		{ID: 11, GroupID: 1, Name: "node-a", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "a.example", ServerPort: 1080, DetourRef: "pg:group-b"}},
		{ID: 12, GroupID: 1, Name: "node-b", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "b.example", ServerPort: 1080, DetourRef: "pg:group-a"}},
	}
	for _, tc := range []struct {
		name string
		aIdx int
		bIdx int
	}{
		{"a_first", 0, 1},
		{"b_first", 1, 0},
	} {
		t.Run("mutual_"+tc.name, func(t *testing.T) {
			order := []PolicyGroupInput{
				{ID: 10, Tag: "group-a", Type: "selector", IncludeAllNodes: true, SourceGroupIds: []int64{1}, OriginGroupID: 1, OrderIndex: tc.aIdx},
				{ID: 11, Tag: "group-b", Type: "selector", IncludeAllNodes: true, SourceGroupIds: []int64{1}, OriginGroupID: 1, OrderIndex: tc.bIdx},
			}
			mRes, err := Compile(CompileRequest{
				ActiveProfileID:     10,
				ActiveGroupID:       1,
				Profiles:            mutualProfiles,
				PolicyGroups:        order,
				PolicyGroupsEnabled: true,
				OutboundMode:        "RULE",
			})
			if err != nil {
				t.Fatalf("mutual dynamic cycle compile failed: %v", err)
			}
			var aHas11, bHas12 bool
			for _, ob := range mRes.Outbounds {
				members, _ := ob["outbounds"].([]string)
				for _, m := range members {
					if ob["tag"] == "group-a" && m == "node_11" {
						aHas11 = true
					}
					if ob["tag"] == "group-b" && m == "node_12" {
						bHas12 = true
					}
				}
			}
			if aHas11 && bHas12 {
				t.Fatalf("mutual 2-hop dynamic cycle survived compilation: %+v", mRes.Outbounds)
			}
		})
	}

	// 4. Nested fixed-relay chain (office -> middle -> dynamic pool) must succeed in both group
	// orders, single-node mode, and URLTest mode while excluding cyclic office/middle from pool.
	nestedProfiles := []ProfileInput{
		{ID: 40, GroupID: 1, Name: "entry", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "entry.example", ServerPort: 1080}},
		{ID: 41, GroupID: 1, Name: "middle", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "middle.example", ServerPort: 1080, DetourRef: "pg:pool"}},
		{ID: 42, GroupID: 1, Name: "office", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "office.example", ServerPort: 1080, DetourRef: "node:41"}},
	}
	for _, tc := range []struct {
		name     string
		routeIdx int
		poolIdx  int
		filter   string
	}{
		{"route_first_all", 0, 1, ""},
		{"pool_first_all", 1, 0, ""},
		{"route_first_entry_office", 0, 1, "^(entry|office)$"},
	} {
		t.Run("nested_"+tc.name, func(t *testing.T) {
			groups := []PolicyGroupInput{
				{ID: 40, Tag: "route", Type: "selector", MemberRefs: []string{"node:42"}, OriginGroupID: 1, OrderIndex: tc.routeIdx},
				{ID: 41, Tag: "pool", Type: "selector", IncludeAllNodes: true, IncludeRegex: tc.filter, SourceGroupIds: []int64{1}, OriginGroupID: 1, OrderIndex: tc.poolIdx},
			}
			for _, policy := range []bool{true, false} {
				res, err := Compile(CompileRequest{
					ActiveProfileID:     42,
					ActiveGroupID:       1,
					Profiles:            nestedProfiles,
					PolicyGroups:        groups,
					PolicyGroupsEnabled: policy,
					OutboundMode:        "RULE",
				})
				if err != nil {
					t.Fatalf("nested compile (policy=%v) failed: %v", policy, err)
				}
				if policy {
					for _, ob := range res.Outbounds {
						if ob["tag"] == "pool" {
							members, _ := ob["outbounds"].([]string)
							if len(members) != 1 || members[0] != "node_40" {
								t.Fatalf("expected pool=[node_40], got %v", members)
							}
						}
					}
				} else {
					var middleDetour, exitDetour string
					for _, ob := range res.Outbounds {
						if ob["tag"] == "node_41" {
							middleDetour, _ = ob["detour"].(string)
						}
						if ob["tag"] == "proxy" {
							exitDetour, _ = ob["detour"].(string)
						}
					}
					if exitDetour != "node_41" || middleDetour != "node_40" {
						t.Fatalf("single-node nested chain broken: exit->%q middle->%q", exitDetour, middleDetour)
					}
				}
			}
			probeRes, err := CompileForUrlTest(CompileRequest{
				ActiveProfileID:     42,
				ActiveGroupID:       1,
				Profiles:            nestedProfiles,
				PolicyGroups:        groups,
				PolicyGroupsEnabled: false,
				OutboundMode:        "RULE",
			}, 42, "node-42")
			if err != nil {
				t.Fatalf("nested CompileForUrlTest failed: %v", err)
			}
			var middleDetour, exitDetour string
			for _, ob := range probeRes.Outbounds {
				if ob["tag"] == "node_41" {
					middleDetour, _ = ob["detour"].(string)
				}
				if ob["tag"] == "node-42" {
					exitDetour, _ = ob["detour"].(string)
				}
			}
			if exitDetour != "node_41" || middleDetour != "node_40" {
				t.Fatalf("probe nested chain broken: exit->%q middle->%q", exitDetour, middleDetour)
			}
		})
	}

	// 5. Empty scoped subscription policy group must fail closed to "block", never substituting ActiveProfileID or "direct".
	emptyScopedRes, err := Compile(CompileRequest{
		ActiveProfileID: 50,
		ActiveGroupID:   1,
		Profiles: []ProfileInput{
			{ID: 50, GroupID: 1, Name: "b", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "b.example", ServerPort: 1080}},
		},
		PolicyGroups: []PolicyGroupInput{
			{ID: 50, Tag: "A-only", Type: "selector", MemberRefs: []string{}, OriginGroupID: 1, OrderIndex: 0},
			{ID: 51, Tag: "B-only", Type: "selector", MemberRefs: []string{"node:50"}, OriginGroupID: 1, OrderIndex: 1},
		},
		PolicyGroupsEnabled: true,
		OutboundMode:        "RULE",
	})
	if err != nil {
		t.Fatalf("empty scoped group compile failed: %v", err)
	}
	if !emptyScopedRes.NeedsBlock {
		t.Fatal("expected NeedsBlock=true for empty scoped group")
	}
	for _, ob := range emptyScopedRes.Outbounds {
		if ob["tag"] == "A-only" {
			members, _ := ob["outbounds"].([]string)
			if len(members) != 1 || members[0] != "block" {
				t.Fatalf("expected empty scoped group A-only to fail closed to [block], got %v", members)
			}
		}
	}

	// 6. Manual group (no private policy groups) CHAIN referencing active subscription's policy group still works.
	manualRes, err := Compile(CompileRequest{
		ActiveProfileID: 30,
		ActiveGroupID:   1,
		Profiles: []ProfileInput{
			{ID: 1, GroupID: 1, Name: "entry", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "entry.example", ServerPort: 1080}},
			{ID: 29, GroupID: 99, Name: "exit", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "exit.example", ServerPort: 1080}},
			{ID: 30, GroupID: 99, Name: "manual-chain", Protocol: "CHAIN", Config: ProxyConfig{Protocol: "CHAIN", ChainHops: []string{"pg:Proxy", "node:29"}}},
		},
		PolicyGroups: []PolicyGroupInput{
			{ID: 1, Tag: "Proxy", Type: "selector", MemberRefs: []string{"node:1"}, OriginGroupID: 1},
		},
		PolicyGroupsEnabled: false,
		OutboundMode:        "RULE",
	})
	if err != nil {
		t.Fatalf("manual group chain referencing active sub policy group failed: %v", err)
	}
	foundManualDetour := false
	for _, ob := range manualRes.Outbounds {
		if ob["tag"] == "proxy" && ob["detour"] == "node_1" {
			foundManualDetour = true
		}
	}
	if !foundManualDetour {
		t.Fatalf("expected manual chain proxy detour node_1, got %+v", manualRes.Outbounds)
	}

	// 7. Asymmetric mutual dynamic groups: pool-a has {entry, relay-a -> pool-b}, pool-b has {relay-b -> pool-a}.
	// Both declaration orders must drop relay-a from pool-a and keep pool-b -> relay-b -> pool-a -> entry intact.
	asymProfiles := []ProfileInput{
		{ID: 60, GroupID: 1, Name: "entry", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "entry.example", ServerPort: 1080}},
		{ID: 61, GroupID: 1, Name: "relay-a", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "a.example", ServerPort: 1080, DetourRef: "pg:pool-b"}},
		{ID: 62, GroupID: 1, Name: "relay-b", Protocol: "SOCKS5", Config: ProxyConfig{Protocol: "SOCKS5", Server: "b.example", ServerPort: 1080, DetourRef: "pg:pool-a"}},
	}
	for _, tc := range []struct {
		name string
		aIdx int
		bIdx int
	}{
		{"a_first", 0, 1},
		{"b_first", 1, 0},
	} {
		t.Run("asymmetric_"+tc.name, func(t *testing.T) {
			groups := []PolicyGroupInput{
				{ID: 60, Tag: "pool-a", Type: "selector", IncludeAllNodes: true, IncludeRegex: "^(entry|relay-a)$", SourceGroupIds: []int64{1}, OriginGroupID: 1, OrderIndex: tc.aIdx},
				{ID: 61, Tag: "pool-b", Type: "selector", IncludeAllNodes: true, IncludeRegex: "^relay-b$", SourceGroupIds: []int64{1}, OriginGroupID: 1, OrderIndex: tc.bIdx},
			}
			res, err := Compile(CompileRequest{
				ActiveProfileID:     62,
				ActiveGroupID:       1,
				Profiles:            asymProfiles,
				PolicyGroups:        groups,
				PolicyGroupsEnabled: true,
				OutboundMode:        "RULE",
			})
			if err != nil {
				t.Fatalf("asymmetric compile (%s) failed: %v", tc.name, err)
			}
			for _, ob := range res.Outbounds {
				if ob["tag"] == "pool-a" {
					members, _ := ob["outbounds"].([]string)
					if len(members) != 1 || members[0] != "node_60" {
						t.Fatalf("%s: expected pool-a=[node_60], got %v", tc.name, members)
					}
				}
				if ob["tag"] == "pool-b" {
					members, _ := ob["outbounds"].([]string)
					if len(members) != 1 || members[0] != "node_62" {
						t.Fatalf("%s: expected pool-b=[node_62], got %v", tc.name, members)
					}
				}
			}
		})
	}
}
