package sysproxy

import (
	"slices"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestBuildBypassDomainsIncludesCustomManualDirectRulesOnly(t *testing.T) {
	rules := []model.RoutingRule{
		{
			ID:             1,
			Name:           "Intranet Direct",
			Enabled:        true,
			Domains:        "intranet.example.edu.cn",
			DomainSuffixes: "bbs.example.org, .campus.example.edu.cn",
			Outbound:       "direct",
		},
		{
			ID:             2,
			Name:           "China Direct Domains",
			Enabled:        true,
			RuleSets:       "geosite-cn",
			DomainSuffixes: "cn, jd.com",
			Outbound:       "direct",
		},
		{
			ID:             3,
			Name:           "Disabled Direct",
			Enabled:        false,
			DomainSuffixes: "disabled.example.org",
			Outbound:       "direct",
		},
		{
			ID:             4,
			Name:           "Proxy Rule",
			Enabled:        true,
			DomainSuffixes: "proxy.example.com",
			Outbound:       "proxy",
		},
	}

	got := BuildBypassDomains(rules)
	for _, want := range []string{"intranet.example.edu.cn", "bbs.example.org", "*.bbs.example.org", "campus.example.edu.cn", "*.campus.example.edu.cn"} {
		if !slices.Contains(got, want) {
			t.Fatalf("expected bypass list to contain %q, got %v", want, got)
		}
	}
	for _, unwanted := range []string{"cn", "*.cn", "disabled.example.org", "proxy.example.com"} {
		if slices.Contains(got, unwanted) {
			t.Fatalf("expected bypass list NOT to contain %q, got %v", unwanted, got)
		}
	}
}

func TestBuildBypassDomainsRespectsHigherPriorityNonDirectRules(t *testing.T) {
	rules := []model.RoutingRule{
		{
			ID:         1,
			OrderIndex: 0,
			Name:       "Proxy specific host",
			Enabled:    true,
			Domains:    "sub.demo.example, exact.example",
			Outbound:   "proxy",
		},
		{
			ID:             2,
			OrderIndex:     1,
			Name:           "Later direct catch-all",
			Enabled:        true,
			Domains:        "exact.example, safe.example",
			DomainSuffixes: "demo.example",
			Outbound:       "direct",
		},
	}
	got := BuildBypassDomains(rules)
	if slices.Contains(got, "exact.example") || slices.Contains(got, "demo.example") || slices.Contains(got, "*.demo.example") {
		t.Fatalf("higher-priority proxy rules must shadow direct bypass, got %v", got)
	}
	if !slices.Contains(got, "safe.example") {
		t.Fatalf("expected non-conflicting safe.example in bypass list, got %v", got)
	}

	// Keyword non-direct rule must block subsequent wildcard suffixes; opaque process/rule_set rules stop further bypasses.
	kwRules := []model.RoutingRule{
		{ID: 1, Enabled: true, DomainKeywords: "secure", Outbound: "block"},
		{ID: 2, Enabled: true, DomainSuffixes: "example.org", Domains: "plain.local", Outbound: "direct"},
	}
	kwGot := BuildBypassDomains(kwRules)
	if slices.Contains(kwGot, "*.example.org") || slices.Contains(kwGot, "example.org") {
		t.Fatalf("keyword block rule must shadow subsequent wildcard suffix, got %v", kwGot)
	}
	if !slices.Contains(kwGot, "plain.local") {
		t.Fatalf("non-matching exact domain plain.local should still bypass, got %v", kwGot)
	}

	opaqueRules := []model.RoutingRule{
		{ID: 1, Enabled: true, Domains: "above.example", Outbound: "direct"},
		{ID: 2, Enabled: true, ProcessNames: "demo.exe", Outbound: "proxy"},
		{ID: 3, Enabled: true, Domains: "below.example", Outbound: "direct"},
	}
	opaqueGot := BuildBypassDomains(opaqueRules)
	if !slices.Contains(opaqueGot, "above.example") || slices.Contains(opaqueGot, "below.example") {
		t.Fatalf("opaque higher-priority proxy rule must stop later bypasses while preserving earlier ones, got %v", opaqueGot)
	}
}

func TestInvertedRulesCannotCreateProxyBypasses(t *testing.T) {
	rules := []model.RoutingRule{
		{Enabled: true, Domains: "first.example", Outbound: "direct"},
		{Enabled: true, Domains: "except.example", Outbound: "direct", Invert: true},
		{Enabled: true, Domains: "allowed.example", Outbound: "block", Invert: true},
		{Enabled: true, Domains: "blocked.example", Outbound: "direct"},
	}
	if got := ExtractManualDirectBypassDomains(rules); !slices.Equal(got, []string{"first.example"}) {
		t.Fatalf("system bypass cannot represent negated matchers: %v", got)
	}
}
