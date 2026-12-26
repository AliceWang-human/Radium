package topology

import (
	"reflect"
	"testing"
)

func TestIncompatiblePolicyCandidates(t *testing.T) {
	good := ProxyConfig{Protocol: "SHADOWSOCKS", Server: "192.0.2.8", ServerPort: 443, Method: "aes-128-gcm", Password: "sample"}
	bad := good
	bad.Plugin = "shadow-tls"
	base := CompileRequest{
		ActiveProfileID: 1, ActiveGroupID: 1, PolicyGroupsEnabled: true,
		Profiles: []ProfileInput{
			{ID: 1, GroupID: 1, Name: "Good", Protocol: good.Protocol, Config: good},
			{ID: 2, GroupID: 1, Name: "Bad", Protocol: bad.Protocol, Config: bad},
		},
	}
	for _, test := range []struct {
		name     string
		refs     []string
		selected string
		rules    []string
		want     []string
	}{
		{"explicit", []string{"node:2", "node:1"}, "", nil, []string{"node_1"}},
		{"dynamic", nil, "", nil, []string{"node_1"}},
		{"empty", []string{"node:2"}, "", nil, []string{"block"}},
		{"selection", []string{"node:1", "node:2"}, "node:2", nil, nil},
		{"rule", []string{"node:1"}, "", []string{"node:2"}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := base
			req.RuleOutbounds = test.rules
			req.PolicyGroups = []PolicyGroupInput{{
				Tag: "Pick", Type: "selector", MemberRefs: test.refs, IncludeAllNodes: test.refs == nil, Selected: test.selected,
			}}
			result, err := Compile(req)
			if test.want == nil {
				if err == nil {
					t.Fatal("explicit dependency was silently redirected")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Warnings) == 0 {
				t.Fatal("missing compatibility warning")
			}
			var members any
			for _, ob := range result.Outbounds {
				if ob["tag"] == "node_2" {
					t.Fatal("incompatible outbound was emitted")
				}
				if ob["tag"] == "Pick" {
					members = ob["outbounds"]
				}
			}
			if !reflect.DeepEqual(members, test.want) {
				t.Fatalf("got members %v, want %v", members, test.want)
			}
		})
	}
}

func TestShadowsocksUOTPrecedesMux(t *testing.T) {
	cfg := ProxyConfig{Protocol: "SHADOWSOCKS", Method: "aes-128-gcm", Password: "sample", MuxEnabled: true}
	for _, version := range []int{0, 1, 2} {
		cfg.SsUotVersion = version
		if err := CompatibilityError(cfg); err != nil {
			t.Fatal(err)
		}
		ob := BuildProxyOutbound(cfg, cfg.Protocol, "proxy", "", "", "")
		if (ob["multiplex"] != nil) != (version == 0) || (ob["udp_over_tcp"] != nil) != (version > 0) {
			t.Fatalf("wrong transport for UoT version %d", version)
		}
	}
}

// M5: imported mux fields must be normalised to the sing-box documented
// form (max_connections/min_streams conflict with max_streams), preserving
// sing-mux 1.14.6 effective behaviour, and clamped to a sane bound.
func TestMultiplexConflictNormalisation(t *testing.T) {
	cases := []struct {
		name string
		cfg  ProxyConfig
		want map[string]any
	}{
		{
			"all three keeps max_connections+min_streams",
			ProxyConfig{MuxEnabled: true, MuxMaxConnections: 4, MuxMinStreams: 4, MuxMaxStreams: 16},
			map[string]any{"enabled": true, "protocol": "h2mux", "max_connections": 4, "min_streams": 4},
		},
		{
			"max_streams+min_streams keeps max_streams",
			ProxyConfig{MuxEnabled: true, MuxMinStreams: 4, MuxMaxStreams: 16},
			map[string]any{"enabled": true, "protocol": "h2mux", "max_streams": 16},
		},
		{
			"max_connections+max_streams keeps max_connections",
			ProxyConfig{MuxEnabled: true, MuxMaxConnections: 4, MuxMaxStreams: 16},
			map[string]any{"enabled": true, "protocol": "h2mux", "max_connections": 4},
		},
		{
			"min_streams alone preserved",
			ProxyConfig{MuxEnabled: true, MuxMinStreams: 4},
			map[string]any{"enabled": true, "protocol": "h2mux", "min_streams": 4},
		},
		{
			"oversized values clamped",
			ProxyConfig{MuxEnabled: true, MuxMaxConnections: 100000, MuxMinStreams: 99999},
			map[string]any{"enabled": true, "protocol": "h2mux", "max_connections": 1024, "min_streams": 1024},
		},
		{
			"negative values dropped",
			ProxyConfig{MuxEnabled: true, MuxMaxConnections: -1, MuxMinStreams: -2, MuxMaxStreams: -3},
			map[string]any{"enabled": true, "protocol": "h2mux"},
		},
		{
			"protocol and padding preserved",
			ProxyConfig{MuxEnabled: true, MuxProtocol: "smux", MuxPadding: true, MuxMaxStreams: 8},
			map[string]any{"enabled": true, "protocol": "smux", "max_streams": 8, "padding": true},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ob := map[string]any{}
			putMultiplexIfEnabled(ob, tc.cfg)
			got, _ := ob["multiplex"].(map[string]any)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("multiplex=%v want %v", got, tc.want)
			}
		})
	}
	ob := map[string]any{}
	putMultiplexIfEnabled(ob, ProxyConfig{MuxEnabled: false, MuxMaxStreams: 8})
	if ob["multiplex"] != nil {
		t.Fatalf("disabled mux emitted: %v", ob["multiplex"])
	}
}

func TestEndpointResolverBoundToTarget(t *testing.T) {
	for _, resolver := range []string{"", "https://endpoint.example/dns-query"} {
		ep := ProxyConfig{Protocol: "OPENCONNECT", Server: "gateway.example", ServerPort: 443, ServerDns: resolver, DetourRef: "node:2"}
		hop := ProxyConfig{Protocol: "SOCKS5", Server: "hop.example", ServerPort: 1080, ServerDns: "https://hop-dns.example/dns-query"}
		req := CompileRequest{ActiveProfileID: 1, ActiveGroupID: 1, Profiles: []ProfileInput{
			{ID: 2, GroupID: 1, Name: "hop", Protocol: hop.Protocol, Config: hop},
			{ID: 1, GroupID: 1, Name: "target", Protocol: ep.Protocol, Config: ep},
		}}
		batch := NewBatchUrlTestCompiler(req.Profiles, nil, "", "")
		for _, build := range []func() (*CompileResult, error){
			func() (*CompileResult, error) { return Compile(req) },
			func() (*CompileResult, error) { return CompileForUrlTest(req, 1, "test") },
			func() (*CompileResult, error) { return batch.CompileTarget(1, "test", 1) },
		} {
			got, err := build()
			if err != nil {
				t.Fatal(err)
			}
			if resolver == "" {
				if got.DefaultResolverServer != "dns-direct" {
					t.Errorf("target inherited another hop's DNS")
				}
			} else if !reflect.DeepEqual(got.NodeDnsServers[got.DefaultResolverServer], []string{resolver}) {
				t.Error("wrong resolver chosen for target")
			}
		}
	}
}

func TestDynamicGroupResolvesActiveProfileWithoutExplicitGroup(t *testing.T) {
	cfg := ProxyConfig{Protocol: "SOCKS5", Server: "node.example", ServerPort: 1080}
	req := CompileRequest{ActiveProfileID: 2, PolicyGroupsEnabled: true, Profiles: []ProfileInput{
		{ID: 1, GroupID: 1, Name: "other", Protocol: cfg.Protocol, Config: cfg},
		{ID: 2, GroupID: 2, Name: "current", Protocol: cfg.Protocol, Config: cfg},
	}, PolicyGroups: []PolicyGroupInput{{Tag: "pick", Type: "selector", SourceGroupIds: []int64{-1}}}}
	got, err := Compile(req)
	if err != nil {
		t.Fatal(err)
	}
	for _, ob := range got.Outbounds {
		if ob["tag"] == "pick" {
			if !reflect.DeepEqual(ob["outbounds"], []string{"node_2"}) {
				t.Errorf("implicit active group included unrelated servers: %v", ob["outbounds"])
			}
			return
		}
	}
	t.Fatal("missing selector")
}
