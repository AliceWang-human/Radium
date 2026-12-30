package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/override"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

// Policy tags have subscription scope. A manual/global reference which falls
// back to the active subscription is safe to rename only for a unique tag.
type policyIndex struct {
	byOwner map[int64]map[string]int64
	unique  map[string]int64
}

func indexPolicies(groups []model.PolicyGroup) policyIndex {
	idx := policyIndex{make(map[int64]map[string]int64), make(map[string]int64)}
	for _, group := range groups {
		if idx.byOwner[group.OriginGroupId] == nil {
			idx.byOwner[group.OriginGroupId] = make(map[string]int64)
		}
		idx.byOwner[group.OriginGroupId][group.Tag] = group.ID
		if _, exists := idx.unique[group.Tag]; exists {
			idx.unique[group.Tag] = 0
		} else {
			idx.unique[group.Tag] = group.ID
		}
	}
	return idx
}

// An active-subscription fallback can be valid for more than one owner.
// In that case it has no single ID suitable for a persisted rewrite.
func (idx policyIndex) ambiguous(owner int64, tag string) bool {
	id, exists := idx.unique[tag]
	return exists && id == 0 && len(idx.byOwner[owner]) == 0 && idx.byOwner[0][tag] == 0
}

func (idx policyIndex) lookup(owner int64, tag string) int64 {
	if id := idx.byOwner[owner][tag]; id != 0 {
		return id
	}
	if id := idx.byOwner[0][tag]; id != 0 {
		return id
	}
	if len(idx.byOwner[owner]) == 0 {
		return idx.unique[tag]
	}
	return 0
}

// visitTargets covers persisted outbound references even in disabled policies,
// inactive subscriptions and node mode. Returning the original string leaves
// the data untouched, including the byte representation of override JSON.
func visitTargets(d *persistedData, visit func(scope int64, kind string, id int64, ref string) string) {
	check := func(scope int64, kind string, id int64, ref *string) {
		if *ref != "" {
			if next := visit(scope, kind, id, *ref); next != *ref {
				*ref = next
			}
		}
	}
	for i := range d.Groups {
		g := &d.Groups[i]
		check(g.ID, "subscription default", g.ID, &g.DefaultOutbound)
	}
	for i := range d.PolicyGroups {
		g := &d.PolicyGroups[i]
		check(g.OriginGroupId, "policy selection", g.ID, &g.Selected)
		for j := range g.MemberRefs {
			check(g.OriginGroupId, "policy member", g.ID, &g.MemberRefs[j])
		}
	}
	for i := range d.RoutingProfiles {
		rp := &d.RoutingProfiles[i]
		check(rp.OriginGroupId, "routing profile", int64(i+1), &rp.DefaultOutbound)
	}
	for i := range d.Rules {
		r := &d.Rules[i]
		check(r.OriginGroupId, "rule", r.ID, &r.Outbound)
	}
	for i := range d.Profiles {
		p := &d.Profiles[i]
		check(p.GroupID, "detour", p.ID, &p.Config.DetourRef)
		for j := range p.Config.ChainHops {
			check(p.GroupID, "chain", p.ID, &p.Config.ChainHops[j])
		}
	}
	raw := d.Settings.OverrideJson
	if raw == "" || !json.Valid([]byte(raw)) {
		return
	}
	var root map[string]any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&root) != nil {
		return
	}
	groups, _ := root["appendNodeGroups"].([]any)
	changed := false
	for i, item := range groups {
		group, _ := item.(map[string]any)
		refs, _ := group["memberRefs"].([]any)
		for j, entry := range refs {
			if ref, ok := entry.(string); ok {
				if next := visit(0, "override group", int64(i+1), ref); next != ref {
					refs[j] = next
					changed = true
				}
			}
		}
	}
	if changed {
		if encoded, err := json.Marshal(root); err == nil {
			d.Settings.OverrideJson = string(encoded)
		}
	}
}

func (s *Store) renamePolicyGroupRefsLocked(prev persistedData, old, next model.PolicyGroup) error {
	before, after := indexPolicies(prev.PolicyGroups), indexPolicies(s.data.PolicyGroups)
	var conflict error
	visitTargets(&s.data, func(owner int64, kind string, id int64, ref string) string {
		tag := strings.TrimSpace(ref)
		if !strings.HasPrefix(tag, "pg:") {
			switch strings.ToLower(tag) {
			case "direct", "proxy", "block", "reject":
				return ref
			}
			if _, ok := topology.ParseProfileIDFromTag(tag); ok || strings.HasPrefix(tag, "node:") {
				return ref
			}
		}
		tag = strings.TrimSpace(strings.TrimPrefix(tag, "pg:"))
		if tag == old.Tag && before.ambiguous(owner, tag) {
			conflict = fmt.Errorf("policy rename would make %s %d ambiguous", kind, id)
			return ref
		}
		if tag == old.Tag && before.lookup(owner, tag) == old.ID {
			if after.lookup(owner, next.Tag) != old.ID {
				conflict = fmt.Errorf("policy rename would redirect %s %d to another group", kind, id)
			}
			return "pg:" + next.Tag
		}
		// A private rename must not silently capture a global fallback.
		if tag == next.Tag && after.lookup(owner, tag) == old.ID && before.lookup(owner, tag) != 0 {
			conflict = fmt.Errorf("policy rename would shadow %s %d", kind, id)
		}
		return ref
	})
	return conflict
}

// A staged refresh replaces the nodes first, then imported groups and rules,
// then repairs live selectors. Check the final view, never an intermediate one.
func (s *Store) commitRemovalLocked(prev persistedData) error {
	if s.stageBase != nil {
		s.checkRemovals = true
	} else if err := removalError(&prev, &s.data); err != nil {
		s.data = prev
		return err
	}
	return s.commitPrunedLocked(prev)
}

// A removed profile must not regain ownership of an old probe after undo.
// Prune only after a successful commit and preserve live probes of survivors.
func (s *Store) commitPrunedLocked(prev persistedData) error {
	if err := s.commitLocked(prev); err != nil {
		return err
	}
	if len(s.probeRuns) > 0 {
		runs := make(map[int64]string, min(len(s.probeRuns), len(s.data.Profiles)))
		for _, p := range s.data.Profiles {
			if run, ok := s.probeRuns[p.ID]; ok {
				runs[p.ID] = run
			}
		}
		s.probeRuns = runs
	}
	return nil
}

// ValidateRemovals is called before a live runtime change and again at commit.
func (s *Store) ValidateRemovals() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.checkRemovals {
		return nil
	}
	return removalError(s.stageBase, &s.data)
}

// ErrReferenced indicates references that must be rebound before removal or export.
var ErrReferenced = errors.New("rebind or remove dependent references first")

// Entries contain only fixed field categories and numeric IDs.
type ReferenceConflict struct{ Items []string }

func (e *ReferenceConflict) Error() string {
	return ErrReferenced.Error() + ": " + strings.Join(e.Items, ", ")
}
func (e *ReferenceConflict) Unwrap() error { return ErrReferenced }

// Only newly broken references block a mutation. A legacy store with a missing
// node remains editable. Passing nil as before lists missing nodes for repair.
func removalError(before, after *persistedData) error {
	nodes := make(map[int64]bool, len(after.Profiles))
	groups := make(map[int64]bool, len(after.Groups))
	for _, p := range after.Profiles {
		nodes[p.ID] = true
	}
	for _, g := range after.Groups {
		groups[g.ID] = true
	}
	removed := make(map[int64]bool)
	deletedGroups := make(map[int64]bool)
	var oldPolicies, policies policyIndex
	if before != nil {
		for _, p := range before.Profiles {
			if !nodes[p.ID] {
				removed[p.ID] = true
			}
		}
		for _, g := range before.Groups {
			if !groups[g.ID] {
				deletedGroups[g.ID] = true
			}
		}
		oldPolicies, policies = indexPolicies(before.PolicyGroups), indexPolicies(after.PolicyGroups)
	}
	var deps []string
	for _, pg := range after.PolicyGroups {
		for _, source := range pg.SourceGroupIds {
			if deletedGroups[source] {
				deps = append(deps, fmt.Sprintf("group:%d in policy source %d", source, pg.ID))
			}
		}
	}
	for _, rp := range after.RoutingProfiles {
		if deletedGroups[rp.OriginGroupId] {
			deps = append(deps, fmt.Sprintf("group:%d in routing profile", rp.OriginGroupId))
		}
	}
	visitTargets(after, func(owner int64, kind string, id int64, ref string) string {
		t := strings.TrimSpace(ref)
		pid, isNode := topology.ParseProfileIDFromTag(t)
		if digits, ok := strings.CutPrefix(t, "node:"); ok {
			pid, _ = strconv.ParseInt(digits, 10, 64)
			isNode = pid > 0
		}
		if isNode {
			if removed[pid] || (before == nil && !nodes[pid]) {
				deps = append(deps, fmt.Sprintf("node:%d in %s %d", pid, kind, id))
			}
		} else if before != nil {
			if !strings.HasPrefix(t, "pg:") {
				switch strings.ToLower(t) {
				case "direct", "proxy", "block", "reject":
					return ref
				}
			}
			tag := strings.TrimSpace(strings.TrimPrefix(t, "pg:"))
			// A subscription default must remain in its own scope. Losing
			// a private group must not redirect to a same-named fallback.
			if (oldPolicies.byOwner[owner][tag] != 0 && policies.byOwner[owner][tag] == 0) ||
				((oldPolicies.lookup(owner, tag) != 0 || oldPolicies.ambiguous(owner, tag)) &&
					policies.lookup(owner, tag) == 0 && !policies.ambiguous(owner, tag)) {
				deps = append(deps, fmt.Sprintf("policy in %s %d", kind, id))
			}
		}
		return ref
	})
	for id := range override.UnparseableOverrideProtectedNodeIDs(after.Settings.OverrideJson) {
		if removed[id] {
			deps = append(deps, fmt.Sprintf("node:%d in override", id))
		}
	}
	if len(deps) > 0 {
		return &ReferenceConflict{Items: deps}
	}
	return nil
}
