package topology_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-shared/topology"
)

func TestSelectorRecovery(t *testing.T) {
	for _, tc := range []struct {
		name     string
		selected string
		filter   string
		want     string
	}{
		{"no matching node", "node:1", "^US", "block"},
		{"runtime tag", "node_1", "^US", "block"},
		{"another matching node", "node:1", "^JP", "node_2"},
		{"active member", "node:99", "", "node_1"},
		{"valid selection", "node:2", "", "node_2"},
		{"explicit direct", "direct", "^US", "direct"},
		{"initial selection", "", "^US", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := topology.Compile(topology.CompileRequest{
				ActiveProfileID:     1,
				ActiveGroupID:       1,
				Profiles:            sampleProfiles()[:2],
				PolicyGroupsEnabled: true,
				OutboundMode:        "RULE",
				PolicyGroups: []topology.PolicyGroupInput{{
					ID:              1,
					Tag:             "Main",
					Type:            "selector",
					MemberRefs:      []string{"direct"},
					IncludeAllNodes: true,
					IncludeRegex:    tc.filter,
					Selected:        tc.selected,
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if got := res.DesiredSelections["Main"]; got != tc.want {
				t.Fatalf("desired selection = %q, want %q", got, tc.want)
			}
			if res.NeedsBlock != (tc.want == "block") {
				t.Fatalf("unexpected block requirement: %v", res.NeedsBlock)
			}

			// Cold starts use the default, live reloads also apply DesiredSelections.
			for _, ob := range res.Outbounds {
				if ob["tag"] != "Main" {
					continue
				}
				def, _ := ob["default"].(string)
				members, _ := ob["outbounds"].([]string)
				if def != tc.want || (def != "" && !slices.Contains(members, def)) {
					t.Fatalf("invalid default for %q: %+v", tc.selected, ob)
				}
				if !slices.Contains(members, "direct") {
					t.Fatal("explicit direct must remain available")
				}
				return
			}
			t.Fatal("selector missing from compiled outbounds")
		})
	}
}

// Single-node connections and probes resolve group detours without a live selector.
func TestSelectorRecoveryForDetour(t *testing.T) {
	for _, tc := range []struct {
		name     string
		selected string
		filter   string
		want     string
	}{
		{"no replacement", "node:99", "^US", ""},
		{"matching replacement", "node:99", "^HK", "node_1"},
		{"explicit direct", "direct", "^HK", "direct"},
		{"initial selection", "", "^HK", "direct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profiles := sampleProfiles()[:2]
			profiles[1].Config.DetourRef = "pg:Entry"
			groups := []topology.PolicyGroupInput{{
				ID:              1,
				Tag:             "Entry",
				Type:            "selector",
				OriginGroupID:   1,
				MemberRefs:      []string{"direct"},
				IncludeAllNodes: true,
				IncludeRegex:    tc.filter,
				Selected:        tc.selected,
			}}
			req := topology.CompileRequest{
				ActiveProfileID: 2,
				ActiveGroupID:   1,
				Profiles:        profiles,
				PolicyGroups:    groups,
				AllPolicyGroups: groups,
				OutboundMode:    "RULE",
			}
			check := func(res *topology.CompileResult, err error) {
				t.Helper()
				if tc.want == "" {
					if err == nil || !strings.Contains(err.Error(), "no available entry node") {
						t.Errorf("expected missing detour to be rejected, got %v", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				for _, ob := range res.Outbounds {
					if ob["tag"] != "proxy" {
						continue
					}
					// A direct entry is encoded by omitting the detour field.
					if ob["detour"] == tc.want || (tc.want == "direct" && ob["detour"] == nil) {
						return
					}
				}
				t.Errorf("missing expected detour %q", tc.want)
			}

			check(topology.Compile(req))
			check(topology.CompileForUrlTest(req, 2, "proxy"))
			batch := topology.NewBatchUrlTestCompiler(profiles, groups, "", "")
			check(batch.CompileTarget(2, "proxy", 1))
		})
	}
}

func TestSelectorNestedReplacements(t *testing.T) {
	for _, tc := range []struct {
		name, selected, want string
		members              []string
		crossScope           bool
	}{
		{"nested", "node:99", "nested", []string{"node:2"}, false},
		{"mixed", "node:99", "block", []string{"node:2", "direct"}, false},
		{"block", "node:99", "block", []string{"node:2", "block"}, false},
		{"foreign", "node:99", "block", []string{"node:2"}, true},
		{"manual direct", "direct", "direct", []string{"node:2"}, false},
		{"manual group", "pg:nested", "nested", []string{"node:2", "direct"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profiles := sampleProfiles()[:2]
			if tc.crossScope {
				profiles[1].GroupID = 2
			}
			r, err := topology.Compile(topology.CompileRequest{
				ActiveProfileID: 1, ActiveGroupID: 1, Profiles: profiles, PolicyGroupsEnabled: true, OutboundMode: "RULE",
				PolicyGroups: []topology.PolicyGroupInput{
					{ID: 1, Tag: "main", Type: "selector", Selected: tc.selected, MemberRefs: []string{"direct", "pg:nested"}},
					{ID: 2, Tag: "nested", Type: "selector", MemberRefs: []string{"pg:child"}},
					{ID: 3, Tag: "child", Type: "fallback", MemberRefs: tc.members},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if got := r.DesiredSelections["main"]; got != tc.want {
				t.Errorf("got %q want %q", got, tc.want)
			}
		})
	}
}
