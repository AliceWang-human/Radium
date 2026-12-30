package store

import (
	"slices"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// SelectContent operates on a detached export. A node-only document must
// stand on its own: cross-group detours are checked by ValidateMacCollections.
func SelectContent(p *cloudsync.SyncPayload, scope cloudsync.Content) error {
	if scope == cloudsync.Full {
		return nil
	}
	var keep map[int64]bool
	p.Content = scope
	p.PlatformSnapshots = nil
	switch scope {
	case cloudsync.Subscriptions:
		keep = map[int64]bool{}
		for i := range p.Groups {
			g := &p.Groups[i]
			if g.Type != model.GroupSubscription {
				continue
			}
			keep[g.ID] = true
			g.DefaultOutbound, g.RoutingProfileID, g.HostsJson, g.ImportMode = "", "", "", "NODES_ONLY"
		}
		p.Rules, p.RoutingProfiles, p.PolicyGroups = []model.RoutingRule{}, nil, nil
		p.SharedSettings = cloudsync.SharedSettings{}
		p.CustomRuleSets, p.RuleFiles, p.RuleSetScope = nil, nil, ""
	case cloudsync.Routing:
		keep = routingGroups(p)
		st := p.SharedSettings
		p.SharedSettings = cloudsync.SharedSettings{ActiveRoutingProfileID: st.ActiveRoutingProfileID, PolicyGroupsEnabled: st.PolicyGroupsEnabled}
	default:
		return errMacBackupRecord
	}
	p.Groups = slices.DeleteFunc(p.Groups, func(g model.ProxyGroup) bool { return !keep[g.ID] })
	p.Profiles = slices.DeleteFunc(p.Profiles, func(n model.ProxyProfile) bool { return !keep[n.GroupID] })
	for i := range p.Profiles {
		clearPortableStats(&p.Profiles[i])
	}
	if len(p.Groups) == 0 {
		return errMacBackupRecord
	}
	return nil
}

// The routing document includes subscriptions and only those manual groups
// reached by a rule, policy, profile binding or transitive chain dependency.
func routingGroups(p *cloudsync.SyncPayload) map[int64]bool {
	keep := map[int64]bool{}
	owner := make(map[int64]int64, len(p.Profiles))
	for _, n := range p.Profiles {
		owner[n.ID] = n.GroupID
	}
	for _, g := range p.Groups {
		if g.Type == model.GroupSubscription || g.DefaultOutbound != "" || g.RoutingProfileID != "" {
			keep[g.ID] = true
		}
	}
	for _, g := range p.PolicyGroups {
		keep[g.OriginGroupId] = true
		for _, id := range g.SourceGroupIds {
			keep[id] = true
		}
		if g.IncludeAllNodes && len(g.SourceGroupIds) == 0 {
			for _, group := range p.Groups {
				keep[group.ID] = true
			}
		}
	}
	for _, r := range p.Rules {
		keep[r.OriginGroupId] = true
	}
	for _, v := range p.RoutingProfiles {
		keep[v.OriginGroupId] = true
	}
	deps := map[int64][]int64{}
	data := persistedData{Groups: p.Groups, Profiles: p.Profiles, Rules: p.Rules, PolicyGroups: p.PolicyGroups}
	visitTargets(&data, func(scope int64, _ string, _ int64, ref string) string {
		if n, ok := portableNodeID(ref); ok {
			deps[scope] = append(deps[scope], owner[n])
		}
		return ref
	})
	for _, v := range p.RoutingProfiles {
		if n, ok := portableNodeID(v.DefaultOutbound); ok {
			keep[owner[n]] = true
		}
	}
	queue := []int64{0}
	for id := range keep {
		if id > 0 {
			queue = append(queue, id)
		}
	}
	for i := 0; i < len(queue); i++ {
		for _, id := range deps[queue[i]] {
			if !keep[id] {
				keep[id] = true
				queue = append(queue, id)
			}
		}
	}
	return keep
}
