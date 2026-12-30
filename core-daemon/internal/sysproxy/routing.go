//go:build !mac_network_helper

// Only the user core interprets profiles. Never link the profile model or
// its protocol dependencies into the privileged network helper.
package sysproxy

import (
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// ExtractManualDirectBypassDomains extracts safe OS system-proxy exception entries from an
// already-scoped ordered list of active routing rules. Higher-priority non-direct rules shadow
// matching domains/suffixes so OS exceptions never bypass a host that the core intends to proxy
// or block.
func ExtractManualDirectBypassDomains(rules []model.RoutingRule) []string {
	shadowedExact := make(map[string]struct{})
	var shadowedSuffixes []string
	var shadowedKeywords []string

	isShadowed := func(host string) bool {
		h := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(host), "."))
		if h == "" {
			return true
		}
		if _, ok := shadowedExact[h]; ok {
			return true
		}
		for _, sfx := range shadowedSuffixes {
			if h == sfx || strings.HasSuffix(h, "."+sfx) {
				return true
			}
		}
		for _, kw := range shadowedKeywords {
			if strings.Contains(h, kw) {
				return true
			}
		}
		return false
	}

	seen := make(map[string]struct{})
	extra := make([]string, 0)
	add := func(raw string) {
		clean := strings.TrimPrefix(strings.TrimSpace(raw), ".")
		if clean == "" {
			return
		}
		key := strings.ToLower(clean)
		if _, exists := seen[key]; exists || len(extra) >= 64 {
			return
		}
		seen[key] = struct{}{}
		extra = append(extra, clean)
	}

	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(r.Outbound), "direct") {
			// OS system proxy cannot evaluate rule-sets, processes, ports, network, CIDRs, or packages.
			// Once any higher-priority non-direct rule depends on an opaque matcher, stop emitting
			// further OS bypass exceptions so subsequent direct rules are evaluated safely in-core.
			if r.Invert || strings.TrimSpace(r.RuleSets) != "" ||
				strings.TrimSpace(r.DomainRegexes) != "" || strings.TrimSpace(r.Ports) != "" ||
				strings.TrimSpace(r.Network) != "" ||
				strings.TrimSpace(r.IpCidrs) != "" ||
				strings.TrimSpace(r.Packages) != "" ||
				strings.TrimSpace(r.ProcessNames) != "" ||
				strings.TrimSpace(r.ProcessPaths) != "" ||
				strings.TrimSpace(r.ProcessPathRegexes) != "" {
				break
			}
			for _, d := range splitRuleTokens(r.Domains) {
				if clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), ".")); clean != "" {
					shadowedExact[clean] = struct{}{}
				}
			}
			for _, s := range splitRuleTokens(r.DomainSuffixes) {
				if clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), ".")); clean != "" {
					shadowedSuffixes = append(shadowedSuffixes, clean)
				}
			}
			for _, kw := range splitRuleTokens(r.DomainKeywords) {
				if clean := strings.ToLower(strings.TrimSpace(kw)); clean != "" {
					shadowedKeywords = append(shadowedKeywords, clean)
				}
			}
			continue
		}
		if r.Invert || r.OriginGroupId != 0 ||
			strings.TrimSpace(r.RuleSets) != "" ||
			strings.TrimSpace(r.DomainRegexes) != "" || strings.TrimSpace(r.Ports) != "" ||
			strings.TrimSpace(r.Network) != "" ||
			strings.TrimSpace(r.IpCidrs) != "" ||
			strings.TrimSpace(r.Packages) != "" ||
			strings.TrimSpace(r.ProcessNames) != "" ||
			strings.TrimSpace(r.ProcessPaths) != "" ||
			strings.TrimSpace(r.ProcessPathRegexes) != "" {
			continue
		}
		for _, d := range splitRuleTokens(r.Domains) {
			clean := strings.TrimPrefix(strings.TrimSpace(d), ".")
			if clean != "" && !isShadowed(clean) {
				add(clean)
			}
		}
		for _, s := range splitRuleTokens(r.DomainSuffixes) {
			clean := strings.TrimPrefix(strings.TrimSpace(s), ".")
			if clean != "" && !isShadowed(clean) {
				// Any earlier non-direct domain_keyword can match a subdomain like <kw>.<suffix>,
				// so wildcard *.clean cannot safely bypass OS system proxy.
				if len(shadowedKeywords) > 0 {
					continue
				}
				// Also reject wildcard suffix if any shadowed exact/suffix is a subdomain of clean.
				subShadowed := false
				lc := strings.ToLower(clean)
				for ex := range shadowedExact {
					if ex == lc || strings.HasSuffix(ex, "."+lc) {
						subShadowed = true
						break
					}
				}
				if !subShadowed {
					for _, sfx := range shadowedSuffixes {
						if sfx == lc || strings.HasSuffix(sfx, "."+lc) {
							subShadowed = true
							break
						}
					}
				}
				if !subShadowed {
					add(clean)
					add("*." + clean)
				}
			}
		}
	}
	return extra
}

// BuildBypassDomains merges DefaultBypassDomains with user-defined manual direct domain/suffix
// routing rules from the active rule list so browsers using System Proxy bypass the proxy and
// resolve intranet/campus hosts directly via OS native DNS.
func BuildBypassDomains(rules []model.RoutingRule) []string {
	return MergeBypassDomains(ExtractManualDirectBypassDomains(rules))
}

func splitRuleTokens(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r'
	})
}
