package subscription

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

func groupFilter(pg ParsedPolicyGroup) (func(string) bool, error) {
	var include, exclude *regexp.Regexp
	var err error
	if value := strings.TrimSpace(pg.IncludeRegex); value != "" {
		include, err = regexp.Compile(value)
		if err != nil {
			return nil, fmt.Errorf("invalid include regex in policy group %q: %w", pg.Tag, err)
		}
	}
	if value := strings.TrimSpace(pg.ExcludeRegex); value != "" {
		exclude, err = regexp.Compile(value)
		if err != nil {
			return nil, fmt.Errorf("invalid exclude regex in policy group %q: %w", pg.Tag, err)
		}
	}
	return func(name string) bool {
		return (include == nil || include.MatchString(name)) && (exclude == nil || !exclude.MatchString(name))
	}, nil
}

// ValidateBundleDependencies verifies three invariants before persisting a FULL_CONFIG bundle:
//  1. Every non-empty policy-group IncludeRegex / ExcludeRegex compiles cleanly with RE2.
//  2. The entire explicit proxy-detour and policy-group dependency graph is acyclic (no sibling
//     can mask an explicit proxy or group cycle).
//  3. Every explicit dialer-proxy / detour resolves to a concrete node, a policy group with at
//     least one non-cyclic resolvable target, or built-in DIRECT/PASS.
//
// Call after proxy-providers have been merged and expanded.
func ValidateBundleDependencies(b *ParsedBundle) error {
	return ValidateBundleDependenciesContext(context.Background(), b)
}

// A proxy needs at least one path to a concrete exit. Propagate reachability
// backwards from those exits once per document, without enumerating paths.
// A dynamic group is eligible only after an independently usable member exists.
func ValidateBundleDependenciesContext(ctx context.Context, b *ParsedBundle) error {
	if ctx.Err() != nil || b == nil {
		return ctx.Err()
	}
	if err := ValidateBundleFilters(&ParsedBundle{ProxyProviders: b.ProxyProviders}); err != nil {
		return err
	}
	if err := ResolveBundleDetours(b); err != nil {
		return err
	}
	n := len(b.Proxies)
	vertices := n + len(b.PolicyGroups)
	nodes := make(map[string]int, n)
	groups := make(map[string]int, len(b.PolicyGroups))
	for i, p := range b.Proxies {
		if _, exists := nodes[p.Name]; !exists {
			nodes[p.Name] = i
		}
	}
	for i, g := range b.PolicyGroups {
		if _, exists := groups[g.Tag]; !exists {
			groups[g.Tag] = n + i
		}
	}
	resolve := func(ref string) (int, bool) {
		if tag, ok := strings.CutPrefix(ref, "pg:"); ok {
			id, found := groups[tag]
			return id, found
		}
		if id, found := groups[ref]; found {
			return id, true
		}
		id, found := nodes[ref]
		return id, found
	}
	parents := make([][]int, vertices)
	degree := make([]int, vertices)
	link := func(parent, child int) { parents[child] = append(parents[child], parent); degree[parent]++ }
	ready := make([]bool, vertices)
	queue := make([]int, 0, vertices)
	mark := func(id int) {
		if !ready[id] {
			ready[id] = true
			queue = append(queue, id)
		}
	}
	for i, p := range b.Proxies {
		target := strings.TrimSpace(p.DialerProxyName)
		if target == "" || isBuiltinDetourTarget(target) {
			mark(i)
			continue
		}
		if idx := p.DialerProxyIndex; idx != nil && *idx >= 0 && *idx < n {
			link(i, *idx)
			continue
		}
		next, found := resolve(target)
		if !found {
			return fmt.Errorf("unresolved detour dependency: proxy %q requires missing outbound %q", p.Name, target)
		}
		link(i, next)
	}
	type dynamic struct {
		id    int
		match func(string) bool
	}
	var pending []dynamic
	for i, g := range b.PolicyGroups {
		if err := ctx.Err(); err != nil {
			return err
		}
		match, err := groupFilter(g)
		if err != nil {
			return err
		}
		id := n + i
		for _, member := range g.Members[:max(0, len(g.Members)-len(g.ProviderMemberIndices))] {
			ref := strings.TrimSpace(member)
			switch strings.ToUpper(ref) {
			case "", "REJECT", "REJECT-DROP", "BLOCK":
				continue
			case "DIRECT", "PASS":
				mark(id)
				continue
			}
			if next, ok := resolve(ref); ok {
				link(id, next)
			}
		}
		for _, idx := range g.ProviderMemberIndices {
			if idx >= 0 && idx < n {
				link(id, idx)
			}
		}
		if g.IncludeAllNodes && !ready[id] {
			pending = append(pending, dynamic{id, match})
		}
	}

	// Remove leaves on explicit edges only. An exit on a sibling branch
	// must not mask an explicit cycle, even if no node uses that group.
	leaves := make([]int, 0, vertices)
	for id, d := range degree {
		if d == 0 {
			leaves = append(leaves, id)
		}
	}
	for i := 0; i < len(leaves); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		for _, v := range parents[leaves[i]] {
			degree[v]--
			if degree[v] == 0 {
				leaves = append(leaves, v)
			}
		}
	}
	if len(leaves) != vertices {
		return fmt.Errorf("circular outbound dependency detected")
	}
	// Do not materialize a full groups-by-nodes matrix for include-all.
	// Stop spending work on a filter as soon as its group has an exit.
	const maxFilterChecks = 8_000_000
	checks := 0
	for i := 0; i < len(queue); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		id := queue[i]
		for _, v := range parents[id] {
			mark(v)
		}
		if id >= n || len(pending) == 0 {
			continue
		}
		name := filterMatchName(b.Proxies[id])
		rest := pending[:0]
		for _, g := range pending {
			if ready[g.id] {
				continue
			}
			checks++
			if checks > maxFilterChecks {
				return fmt.Errorf("dynamic policy filter limit exceeded")
			}
			if g.match(name) {
				mark(g.id)
			} else {
				rest = append(rest, g)
			}
		}
		pending = rest
	}
	for i, p := range b.Proxies {
		if !ready[i] {
			return fmt.Errorf("unresolved detour dependency: proxy %q has no valid target through %q", p.Name, p.DialerProxyName)
		}
	}
	return ctx.Err()
}
