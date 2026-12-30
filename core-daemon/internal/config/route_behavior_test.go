package config

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func policyExample(t *testing.T, mode string, rules []model.RoutingRule, ov string, paths map[string]string) map[string]any {
	t.Helper()
	s := model.DefaultAppSettings()
	s.OutboundMode, s.PolicyGroupsEnabled, s.SelectedGroupId, s.SelectedProfileId = mode, true, 1, 1
	s.OverrideJson = ov
	p := model.ProxyProfile{ID: 1, GroupID: 1, Name: "Example", Protocol: model.ProtocolSOCKS5, Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "198.51.100.10", ServerPort: 1080}}
	groups := []model.PolicyGroup{{ID: 1, Tag: "Choose", Type: "selector", Selected: "node:1", MemberRefs: []string{"node:1", "direct"}}}
	id := int64(1)
	if mode == "DIRECT" {
		id = -1
	}
	b, err := BuildRuntimeConfigWithScopedTopology(id, []model.ProxyProfile{p}, groups, groups, s, rules, paths, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = ApplyOverridesToRuntimeBuild(b, ov, `{"office.example":["192.0.2.1"]}`); err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err = json.Unmarshal([]byte(b.ConfigJSON), &root); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.ConfigJSON, "office.example") {
		t.Error("subscription hosts lost")
	}
	return root
}

func TestPolicyModePrecedesOverrideRoutes(t *testing.T) {
	for _, m := range []string{"GLOBAL", "DIRECT", "RULE"} {
		t.Run(m, func(t *testing.T) {
			expected := "Choose"
			if m == "DIRECT" {
				expected = "direct"
			}
			base := policyExample(t, m, nil, "", nil)["route"].(map[string]any)
			if base["final"] != expected {
				t.Fatalf("unexpected default %v", base["final"])
			}
			for _, patch := range []string{`{"enabled":true,"appendRules":["MATCH,DIRECT"]}`, `{"enabled":true,"jsonMergePatch":"{\"route\":{\"final\":\"direct\"},\"log\":{\"level\":\"warn\"}}"}`} {
				root := policyExample(t, m, nil, patch, nil)
				want := expected
				if m == "RULE" {
					want = "direct"
				}
				if got := root["route"].(map[string]any)["final"]; got != want {
					t.Errorf("final=%s, want %s", got, want)
				}
				if strings.Contains(patch, "log") && root["log"].(map[string]any)["level"] != "warn" {
					t.Error("non-routing patch lost")
				}
			}
			root := policyExample(t, m, nil, `{"enabled":true,"prependRules":["DOMAIN,override.invalid,DIRECT"]}`, nil)
			actual, _ := json.Marshal(root["route"])
			if strings.Contains(string(actual), "override.invalid") != (m == "RULE") {
				t.Error("prepend did not honor mode")
			}
		})
	}
}

func TestRangePreservedInRuntime(t *testing.T) {
	for _, domain := range []string{"", "base.invalid"} {
		r := model.RoutingRule{Name: "Range", Enabled: true, DomainSuffixes: domain, Ports: "1000-1030", Outbound: "direct"}
		raw := policyExample(t, "RULE", []model.RoutingRule{r}, "", nil)["route"].(map[string]any)
		count := 0
		for _, v := range raw["rules"].([]any) {
			m := v.(map[string]any)
			enc, _ := json.Marshal(m)
			if strings.Contains(string(enc), `"port_range":["1000:1030"]`) {
				count++
			} else if domain != "" && strings.Contains(string(enc), domain) {
				t.Errorf("range dropped on %s", m["action"])
			}
		}
		if count == 0 {
			t.Errorf("rule with ports %s missing", r.Ports)
		}
	}
}
func TestMacGlobalAndDirectIgnoreOverridePaths(t *testing.T) {
	for _, mode := range []string{"GLOBAL", "DIRECT"} {
		baseline := policyExample(t, mode, nil, "", nil)
		attempt := policyExample(t, mode, nil, `{"enabled":true,"jsonMergePatch":"{\"ROUTE\":{\"final\":\"x\"},\"outbounds\":[],\"endpoints\":[],\"log\":{\"level\":\"warn\"}}"}`, nil)
		for _, section := range []string{"route", "ROUTE", "outbounds", "endpoints"} {
			if !reflect.DeepEqual(attempt[section], baseline[section]) {
				t.Fatalf("%s %s route replaced", mode, section)
			}
		}
		if attempt["log"].(map[string]any)["level"] != "warn" {
			t.Fatal("log patch")
		}
	}
}

func TestGlobalQUICRequiresExplicitPort(t *testing.T) {
	r := model.RoutingRule{Enabled: true, Network: "udp", Outbound: "block"}
	for ports, want := range map[string]bool{"443": true, "80;443": true, "443:443": true, "442-444": false, "443-bad": false, "": false} {
		r.Ports = ports
		if isGlobalQuicBlockRule(r) != want {
			t.Errorf("unexpected global QUIC exception for %q", ports)
		}
	}
	r.Ports, r.DomainRegexes = "443", "^private"
	if isGlobalQuicBlockRule(r) {
		t.Fatal("scoped rule must never become global")
	}
}
