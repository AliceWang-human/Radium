package override

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/hacrubin/hacbox/core-shared/outboundgroup"
	"github.com/hacrubin/hacbox/core-shared/subscription"
	"github.com/hacrubin/hacbox/core-shared/topology"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/sagernet/sing/service/pause"
)

func TestFullMihomoYAMLAndOverridesValidateWithSingBox(t *testing.T) {
	yamlDoc := `
hosts:
  internal.corp: 10.20.30.40
  dual.corp:
    - 10.20.30.41
    - 2001:db8::41
proxies:
  - name: HK-Relay
    type: vless
    server: 198.51.100.1
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: hk.example.com
  - name: US-Home
    type: socks5
    server: 198.51.100.2
    port: 1080
    dialer-proxy: HK-Relay
  - name: JP-AnyTLS
    type: anytls
    server: 198.51.100.3
    port: 443
    password: secret
    sni: jp.example.com
proxy-groups:
  - name: Proxy
    type: select
    proxies: [Auto, HK-Relay, US-Home, JP-AnyTLS, DIRECT]
  - name: Auto
    type: url-test
    include-all: true
    filter: "(?i)HK|JP"
    interval: 300
    tolerance: 50
  - name: AI
    type: select
    proxies: [US-Home, Proxy]
rules:
  - DOMAIN-SUFFIX,openai.com,AI
  - DOMAIN-SUFFIX,anthropic.com,AI
  - DOMAIN,custom.example.org,DIRECT
  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
  - GEOIP,CN,DIRECT
  - MATCH,Proxy
`
	bundle, err := subscription.ParseFullConfig(yamlDoc)
	if err != nil {
		t.Fatalf("ParseFullConfig YAML failed: %v", err)
	}
	if bundle.Format != "clash_yaml" || len(bundle.Proxies) != 3 || len(bundle.PolicyGroups) != 3 {
		t.Fatalf("unexpected bundle summary: format=%s proxies=%d groups=%d", bundle.Format, len(bundle.Proxies), len(bundle.PolicyGroups))
	}
	if bundle.Proxies[1].DialerProxyName != "HK-Relay" {
		t.Fatalf("expected dialer-proxy HK-Relay, got %q", bundle.Proxies[1].DialerProxyName)
	}
	if bundle.FinalOutbound != "Proxy" {
		t.Fatalf("expected final Proxy, got %q", bundle.FinalOutbound)
	}
	if len(bundle.Hosts["dual.corp"]) != 2 {
		t.Fatalf("expected 2 IPs for dual.corp, got %v", bundle.Hosts["dual.corp"])
	}

	// Build profiles with resolved dialer-proxy + extra custom node appended by override
	nameToID := map[string]int64{}
	groupTags := map[string]bool{}
	for _, pg := range bundle.PolicyGroups {
		groupTags[pg.Tag] = true
	}
	profiles := make([]topology.ProfileInput, 0, len(bundle.Proxies)+1)
	for i, p := range bundle.Proxies {
		id := int64(i + 1)
		nameToID[p.Name] = id
		profiles = append(profiles, topology.ProfileInput{
			ID: id, GroupID: 1, Name: p.Name, Protocol: p.Config.Protocol, Config: p.Config, OrderIndex: i,
		})
	}
	for i, p := range bundle.Proxies {
		if p.DialerProxyName != "" {
			profiles[i].Config.DetourRef = subscription.NormalizeTargetRef(p.DialerProxyName, groupTags, nameToID)
		}
	}
	profiles = append(profiles, topology.ProfileInput{
		ID: 99, GroupID: 2, Name: "Custom-Landing", Protocol: "SOCKS5",
		Config: topology.ProxyConfig{Protocol: "SOCKS5", Server: "198.51.100.99", ServerPort: 1080},
	})

	pgInputs := make([]topology.PolicyGroupInput, 0, len(bundle.PolicyGroups))
	for i, pg := range bundle.PolicyGroups {
		refs := make([]string, 0, len(pg.Members))
		for _, m := range pg.Members {
			refs = append(refs, subscription.NormalizeTargetRef(m, groupTags, nameToID))
		}
		pgInputs = append(pgInputs, topology.PolicyGroupInput{
			ID: int64(i + 1), Tag: pg.Tag, Type: pg.Type, MemberRefs: refs,
			IncludeAllNodes: pg.IncludeAllNodes, SourceGroupIds: []int64{1},
			IncludeRegex: pg.IncludeRegex, ExcludeRegex: pg.ExcludeRegex,
			URL: pg.URL, IntervalSec: pg.IntervalSec, ToleranceMs: pg.ToleranceMs, OrderIndex: i,
		})
	}

	ovCfg := Config{
		Enabled:      true,
		PrependRules: []string{"DOMAIN-SUFFIX,company.local,DIRECT", "DOMAIN-SUFFIX,claude.ai,AI", "MATCH,DIRECT", "RULE-SET,missing-rs,DIRECT"},
		AppendRules:  []string{"DOMAIN-KEYWORD,ads-custom,REJECT"},
		Hosts:        ParseHostsText("override.test = 10.0.0.88\n10.0.0.89 hosts.style\nspace.style 10.0.0.90"),
		DirectDns:    "https://dns.alidns.com/dns-query",
		AppendNodeGroups: []GroupNodeAppend{
			{TargetGroupTag: "AI", MemberRefs: []string{"node:99"}},
		},
		JsonMergePatch: `{"log":{"level":"warn"}}`,
	}
	pgInputs = ApplyToPolicyGroups(pgInputs, ovCfg)
	res, err := topology.Compile(topology.CompileRequest{
		ActiveProfileID:     1,
		ActiveGroupID:       1,
		PolicyGroupsEnabled: true,
		OutboundMode:        "RULE",
		Profiles:            profiles,
		PolicyGroups:        pgInputs,
	})
	if err != nil {
		t.Fatalf("topology.Compile failed: %v", err)
	}

	allOutbounds := append(res.Outbounds, map[string]any{"type": "direct", "tag": "direct"})
	baseDoc := map[string]any{
		"log": map[string]any{"level": "info"},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{"tag": "dns-local", "type": "local"},
				map[string]any{"tag": "dns-direct", "type": "udp", "server": "223.5.5.5"},
				map[string]any{"tag": "dns-remote", "type": "https", "server": "8.8.8.8", "detour": res.PrimaryTag},
			},
			"rules": []any{},
			"final": "dns-remote",
		},
		"inbounds":  []any{map[string]any{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 0}},
		"outbounds": allOutbounds,
		"route": map[string]any{
			"rules": []any{
				map[string]any{"action": "sniff"},
			},
			"final": res.PrimaryTag,
		},
	}
	baseRaw, _ := json.Marshal(baseDoc)
	patched, warns, err := ApplyToSingBoxJSON(string(baseRaw), ovCfg, bundle.Hosts, res.PrimaryTag)
	if err != nil {
		t.Fatalf("ApplyToSingBoxJSON failed: %v", err)
	}
	if len(warns) > 0 {
		t.Logf("warnings: %v", warns)
	}

	// Validate patched JSON with real sing-box v1.14.6 box.New()!
	ctx := filemanager.WithDefault(context.Background(), t.TempDir(), os.TempDir(), os.Getuid(), os.Getgid())
	ctx = pause.WithDefaultManager(ctx)
	ctx = service.ContextWithPtr(ctx, urltest.NewHistoryStorage())
	ctx = box.Context(ctx, include.InboundRegistry(), outboundgroup.NewOutboundRegistry(), include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, []byte(patched))
	if err != nil {
		t.Fatalf("sing-box unmarshal failed: %v\nJSON:\n%s", err, patched)
	}
	inst, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("sing-box box.New failed: %v\nJSON:\n%s", err, patched)
	}
	_ = inst.Close()

	// Also verify native sing-box JSON full import!
	sbBundle, err := subscription.ParseFullConfig(patched)
	if err != nil {
		t.Fatalf("ParseFullConfig sing-box JSON failed: %v", err)
	}
	if sbBundle.Format != "singbox_json" || len(sbBundle.PolicyGroups) < 3 || len(sbBundle.Hosts) < 4 {
		t.Fatalf("unexpected sing-box parsed bundle: format=%s groups=%d hosts=%d", sbBundle.Format, len(sbBundle.PolicyGroups), len(sbBundle.Hosts))
	}
	if len(warns) < 2 {
		t.Fatalf("expected warnings for prepend MATCH and unmounted RULE-SET, got: %v", warns)
	}
}

func TestHostsPreserveExplicitBlocksAndTailscale(t *testing.T) {
	dns := map[string]any{"rules": []any{
		map[string]any{"preferred_by": "dns-tailscale"},
		map[string]any{"action": "predefined", "domain": []string{"blocked.example"}},
		map[string]any{"action": "evaluate", "server": "dns-direct"},
		map[string]any{"action": "respond", "match_response": true},
	}}
	hosts := map[string][]string{"office.example": {"192.0.2.2"}}
	var warnings []string
	addHostMap(hosts, map[string][]string{"OFFICE.EXAMPLE.": {"192.0.2.4"}}, &warnings)
	injectHostsDNS(map[string]any{"dns": dns}, hosts)
	rules := dns["rules"].([]any)
	if len(rules) != 5 || rules[2].(map[string]any)["server"] != "dns-hosts" || len(hosts) != 1 || hosts["office.example"][0] != "192.0.2.4" {
		t.Fatal("unexpected hosts precedence")
	}
}

func TestHostsUnrelatedDenyDoesNotPromoteResolver(t *testing.T) {
	deny := map[string]any{"action": "predefined", "rcode": "NOERROR", "domain": []string{"blocked.example"}}
	evaluate := map[string]any{"action": "evaluate", "server": "dns-direct", "domain_suffix": []string{"example"}}
	respond := map[string]any{"action": "respond", "match_response": true}
	for _, rules := range [][]any{{evaluate, respond, deny}, {deny, evaluate, respond}} {
		prefix := map[string]any{"action": "predefined", "query_type": []string{"AAAA"}, "inbound": []string{"tun-in"}}
		dns := map[string]any{"rules": append([]any{prefix}, rules...)}
		injectHostsDNS(map[string]any{"dns": dns}, map[string][]string{
			"office.example": {"192.0.2.10"}, "blocked.example": {"192.0.2.11"},
		})
		out := dns["rules"].([]any)
		if out[0].(map[string]any)["inbound"] == nil || out[1].(map[string]any)["action"] != "predefined" ||
			out[2].(map[string]any)["server"] != "dns-hosts" || out[3].(map[string]any)["action"] != "evaluate" ||
			out[4].(map[string]any)["action"] != "respond" {
			t.Fatalf("DNS priority: %v", out)
		}
		if len(out) == 6 {
			guard := out[1].(map[string]any)
			if guard["mode"] != "and" || guard["rules"].([]any)[0].(map[string]any)["domain"] == nil ||
				out[5].(map[string]any)["domain"] == nil {
				t.Fatal("late block must be scoped to Hosts")
			}
			raw, _ := json.Marshal(guard)
			var rule option.DNSRule
			if err := rule.UnmarshalJSONContext(t.Context(), raw); err != nil || !rule.IsValid() {
				t.Fatal(string(raw), err)
			}
		}
	}
}

func TestOverridePrivateGeoIP(t *testing.T) {
	for target, want := range map[string]string{"DIRECT": "direct", "PROXY": "selected", "REJECT": ""} {
		var warnings []string
		rules, _ := compileRuleLines([]string{"GEOIP,lan," + target}, nil, nil, "selected", false, &warnings)
		if len(warnings) > 0 || len(rules) != 1 {
			t.Fatal(warnings, rules)
		}
		r := rules[0].(map[string]any)
		if r["rule_set"] != nil || r["ip_cidr"] == nil || (want == "" && r["action"] != "reject") ||
			(want != "" && r["outbound"] != want) {
			t.Fatal(r)
		}
	}
}
