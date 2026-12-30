package store

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// The encrypted single-group format has no settings, source URL or runtime
// configuration. Node credentials belong to the nodes and stay encrypted.
type GroupBundle struct {
	Version  int                  `json:"radiumGroup"`
	ID       int64                `json:"id"`
	Name     string               `json:"name"`
	Nodes    []model.ProxyProfile `json:"nodes"`
	Policies []model.PolicyGroup  `json:"policies"`
}

type GroupPlan struct {
	Profiles        int      `json:"profiles"`
	PolicyGroups    int      `json:"policyGroups"`
	SkippedPolicies []string `json:"skippedPolicies"`
	SkippedRules    []string `json:"skippedRules"`
	Token           string   `json:"token,omitempty"`
}

// A global 'all groups' selector cannot be represented by a single group.
// Keep a policy only if its complete dependency graph fits the file.
func (s *Store) ExportGroup(id int64) (GroupBundle, GroupPlan, error) {
	var plan GroupPlan
	g, ok := s.GetGroup(id)
	if !ok {
		return GroupBundle{}, plan, errMacBackupRef
	}
	b := GroupBundle{Version: 1, ID: id, Name: g.Name}
	for _, p := range s.Profiles() {
		if p.GroupID == id {
			clearPortableStats(&p)
			b.Nodes = append(b.Nodes, p)
		}
	}
	all, _ := s.EffectivePolicyGroupsForSub(id)
	local := &macBackupIndex{profiles: map[int64]int64{}, policies: map[int64]map[string]bool{id: {}}}
	for _, p := range b.Nodes {
		local.profiles[p.ID] = id
	}
	byTag := make(map[string]model.PolicyGroup)
	for _, pg := range all {
		byTag[pg.Tag] = pg
	}
	seen := map[string]bool{}
	var fits func(string) bool
	fits = func(tag string) bool {
		if seen[tag] {
			return local.policies[id][tag]
		}
		seen[tag] = true
		pg, ok := byTag[tag]
		if !ok || (pg.IncludeAllNodes && len(pg.SourceGroupIds) == 0) {
			return false
		}
		for _, v := range pg.SourceGroupIds {
			if v != id && v != -1 {
				return false
			}
		}
		for _, r := range append(slices.Clone(pg.MemberRefs), pg.Selected) {
			if r == "" || local.validTarget(r, id, 0) {
				continue
			}
			if !fits(strings.TrimPrefix(r, "pg:")) {
				return false
			}
		}
		local.policies[id][tag] = true
		return true
	}
	for _, pg := range all {
		if !fits(pg.Tag) {
			plan.SkippedPolicies = append(plan.SkippedPolicies, pg.Tag)
			continue
		}
		pg.OriginGroupId = id
		b.Policies = append(b.Policies, pg)
	}
	rules, _ := s.EffectiveRoutingForGroup(id, true, s.Settings().ActiveRoutingProfileID)
	for _, r := range rules {
		name := r.Name
		if name == "" {
			name = fmt.Sprintf("#%d", r.ID)
		}
		plan.SkippedRules = append(plan.SkippedRules, name)
	}
	plan.Profiles, plan.PolicyGroups = len(b.Nodes), len(b.Policies)
	return b, plan, b.validate()
}
func clearPortableStats(p *model.ProxyProfile) {
	p.Measurement = model.Measurement{}
	p.LatencyMs, p.TxBytes, p.RxBytes = -1, 0, 0
}
func (b GroupBundle) manual() model.ProxyGroup {
	g := model.ProxyGroup{ID: b.ID, Name: b.Name, Type: model.GroupManual, ImportMode: "NODES_ONLY"}
	if len(b.Policies) > 0 {
		g.ImportMode = "FULL_CONFIG"
	}
	return g
}
func (b GroupBundle) validate() error {
	if b.Version != 1 || len(b.Nodes) == 0 {
		return errMacBackupRecord
	}
	for _, p := range b.Policies {
		if p.OriginGroupId != b.ID || (p.IncludeAllNodes && len(p.SourceGroupIds) == 0) {
			return errMacBackupRef
		}
	}
	_, err := indexMacBackup([]model.ProxyGroup{b.manual()}, b.Nodes, nil, nil, b.Policies)
	return err
}

// ImportGroup only appends. Rebase every reference, including selector
// defaults and multi-hop nodes, before the staged configuration is visible.
func (s *Store) ImportGroup(plain string) (GroupPlan, error) {
	var b GroupBundle
	var plan GroupPlan
	if model.ValidateMacJSON([]byte(plain)) != nil || json.Unmarshal([]byte(plain), &b) != nil || b.validate() != nil {
		return plan, errMacBackupRecord
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	before := clonePersistedData(s.data)
	d := &s.data
	g := b.manual()
	names := make(map[string]bool)
	for _, v := range d.Groups {
		names[v.Name] = true
	}
	for n := 2; names[g.Name]; n++ {
		g.Name = fmt.Sprintf("%s (%d)", b.Name, n)
	}
	g.ID, g.OrderIndex = d.NextGroupID, len(d.Groups)
	d.NextGroupID++
	ids := make(nodeIDs)
	for _, p := range b.Nodes {
		ids[p.ID] = d.NextProfileID
		d.NextProfileID++
	}
	for i := range b.Nodes {
		p := &b.Nodes[i]
		clearPortableStats(p)
		ids.rebaseNode(p, g.ID)
	}
	for i := range b.Policies {
		pg := &b.Policies[i]
		pg.ID = d.NextPolicyGroupID
		d.NextPolicyGroupID++
		ids.rebasePolicy(pg, map[int64]int64{b.ID: g.ID})
	}
	d.Groups = append(d.Groups, g)
	d.Profiles = append(d.Profiles, b.Nodes...)
	d.PolicyGroups = append(d.PolicyGroups, b.Policies...)
	if d.Settings.SelectedProfileId <= 0 && len(before.Profiles) == 0 {
		d.Settings.SelectedGroupId, d.Settings.SelectedProfileId = g.ID, b.Nodes[0].ID
	}
	plan.Profiles, plan.PolicyGroups = len(b.Nodes), len(b.Policies)
	return plan, s.commitLocked(before)
}
