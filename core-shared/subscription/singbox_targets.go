package subscription

import (
	"fmt"
	"strings"
)

// Resolve references only after parsing every declaration. A sing-box tag is
// local to the document, not a built-in action or a persisted Barium node ID.
func resolveSingBoxTargets(b *ParsedBundle, outbounds, endpoints []any) error {
	declared := make(map[string]string)
	for _, entries := range [][]any{outbounds, endpoints} {
		for _, raw := range entries {
			obj, _ := raw.(map[string]any)
			tag := strings.TrimSpace(strVal(obj["tag"]))
			if tag == "" {
				continue
			}
			if _, exists := declared[tag]; exists {
				return fmt.Errorf("duplicate sing-box outbound or endpoint tag %q", tag)
			}
			declared[tag] = strings.ToLower(strings.TrimSpace(strVal(obj["type"])))
		}
	}
	available := make(map[string]bool)
	for _, p := range b.Proxies {
		available[p.Name] = true
	}
	for _, g := range b.PolicyGroups {
		available[g.Tag] = true
	}
	resolve := func(raw *string) error {
		tag := strings.TrimSpace(*raw)
		kind, ok := declared[tag]
		if !ok {
			return fmt.Errorf("undefined outbound %q", tag)
		}
		switch kind {
		case "direct", "block":
			*raw = kind
		default:
			if !available[tag] {
				return fmt.Errorf("unsupported or invalid outbound %q", tag)
			}
			// These spellings would be reinterpreted as actions or foreign IDs
			// when converting member and rule names to storage references.
			if NormalizeTargetRef(tag, nil, nil) != "proxy" {
				return fmt.Errorf("outbound tag %q conflicts with a reserved reference", tag)
			}
		}
		return nil
	}
	for i := range b.PolicyGroups {
		g := &b.PolicyGroups[i]
		// Check the original spelling before mapping direct/block aliases.
		// Two tags can resolve to the same action without both being members.
		originalDefault := g.Default
		found := originalDefault == ""
		for j := range g.Members {
			isDefault := strings.TrimSpace(g.Members[j]) == originalDefault
			if err := resolve(&g.Members[j]); err != nil {
				return fmt.Errorf("policy group %q member #%d: %w", g.Tag, j+1, err)
			}
			if isDefault {
				g.Default = g.Members[j]
				found = true
			}
		}
		if !found {
			return fmt.Errorf("policy group %q: default is not a member", g.Tag)
		}
	}
	for i := range b.Proxies {
		p := &b.Proxies[i]
		if p.DialerProxyName != "" {
			if err := resolve(&p.DialerProxyName); err != nil {
				return fmt.Errorf("outbound %q detour: %w", p.Name, err)
			}
			if p.DialerProxyName == "block" {
				return fmt.Errorf("outbound %q: block detour is unsupported", p.Name)
			}
		}
	}
	for i := range b.Rules {
		r := &b.Rules[i]
		if !r.Reject {
			if err := resolve(&r.Outbound); err != nil {
				return fmt.Errorf("route rule %q: %w", r.Name, err)
			}
		}
	}
	if b.FinalOutbound != "" {
		if err := resolve(&b.FinalOutbound); err != nil {
			return fmt.Errorf("route.final: %w", err)
		}
	}
	return nil
}
