package store

import (
	"slices"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// Both inspect and confirm run the same merge on an unpublished view. A
// duplicate feed URL (or manual dependency name) cannot identify a target.
func (s *Store) MergeContent(p *cloudsync.SyncPayload) error {
	if !s.staged || (p.Content != cloudsync.Subscriptions && p.Content != cloudsync.Routing) {
		return errMacBackupRecord
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	before := s.data
	d := clonePersistedData(before)
	groups, err := matchCloudGroups(&d, p)
	if err != nil {
		return err
	}
	ids := mergeCloudNodes(&d, p, groups)
	if p.Content == cloudsync.Routing {
		for i := range d.Groups {
			g := &d.Groups[i]
			if groups.from[g.ID] != 0 {
				g.DefaultOutbound = ids.ref(g.DefaultOutbound)
			}
		}
		// The preview and commit can reuse a payload. Rebasing must never
		// modify its slices, including the policy members and sources.
		copy := clonePersistedData(persistedData{Rules: p.Rules, PolicyGroups: p.PolicyGroups, RoutingProfiles: p.RoutingProfiles})
		d.Rules = copy.Rules
		for i := range d.Rules {
			r := &d.Rules[i]
			r.OriginGroupId = groups.to[r.OriginGroupId]
			r.Outbound = ids.ref(r.Outbound)
		}
		d.RoutingProfiles = copy.RoutingProfiles
		for i := range d.RoutingProfiles {
			rp := &d.RoutingProfiles[i]
			rp.OriginGroupId = groups.to[rp.OriginGroupId]
			rp.DefaultOutbound = ids.ref(rp.DefaultOutbound)
		}
		d.PolicyGroups = copy.PolicyGroups
		for i := range d.PolicyGroups {
			ids.rebasePolicy(&d.PolicyGroups[i], groups.to)
		}
		d.Settings.ActiveRoutingProfileID = p.SharedSettings.ActiveRoutingProfileID
		d.Settings.PolicyGroupsEnabled = p.SharedSettings.PolicyGroupsEnabled
	}
	if p.Content == cloudsync.Subscriptions {
		if err := removalError(&before, &d); err != nil {
			return err
		}
	}
	if err := ValidateMacCollections(d.Settings, d.Groups, d.Profiles, d.Rules, d.RoutingProfiles, d.PolicyGroups); err != nil {
		return err
	}
	live := profilesByID(d.Profiles)
	for gid, n := range d.Settings.LastProfileByGroup {
		if live[n] == nil || live[n].GroupID != gid {
			delete(d.Settings.LastProfileByGroup, gid)
		}
	}
	if live[d.Settings.SelectedProfileId] == nil {
		d.Settings.SelectedProfileId = -1
		if n, ok := PickDefaultProfile(d.Profiles, 0); ok {
			d.Settings.SelectedProfileId, d.Settings.SelectedGroupId = n.ID, n.GroupID
		}
	}
	d.Settings.SyncLastAtMs, d.Settings.SyncLastDevice = model.NowMs(), p.DeviceName
	s.data = d
	s.normalizeLocked()
	sources := restoreSources(&before, &s.data)
	for _, n := range before.Profiles {
		if groups.from[n.GroupID] == 0 {
			sources[n.ID] = n.ID
		}
	}
	return s.commitReplacementLocked(before, sources)
}

type cloudGroups struct{ to, from map[int64]int64 }

func matchCloudGroups(d *persistedData, p *cloudsync.SyncPayload) (cloudGroups, error) {
	ids := cloudGroups{map[int64]int64{}, map[int64]int64{}}
	key := func(g model.ProxyGroup) string {
		if g.Type == model.GroupSubscription {
			return "sub:" + strings.TrimSpace(g.SubscriptionUrl)
		}
		return "manual:" + g.Name
	}
	rows := map[string]int{}
	for i, g := range d.Groups {
		k := key(g)
		if _, ok := rows[k]; ok {
			rows[k] = -1
		} else {
			rows[k] = i
		}
	}
	for _, g := range p.Groups {
		if g.Type == model.GroupSubscription && strings.TrimSpace(g.SubscriptionUrl) == "" {
			return ids, errMacBackupRecord
		}
		if p.Content == cloudsync.Subscriptions && g.Type != model.GroupSubscription {
			return ids, errMacBackupRecord
		}
		src := g.ID
		k := key(g)
		i, ok := rows[k]
		rows[k] = -1
		if ok {
			if i < 0 {
				return ids, errMacBackupRef
			}
			prior := d.Groups[i]
			g.ID, g.OrderIndex = prior.ID, prior.OrderIndex
			// Pulling content never weakens a local proxy-only preference.
			g.ProxyOnly = g.ProxyOnly || prior.ProxyOnly
			if p.Content == cloudsync.Subscriptions {
				g.ImportMode, g.HostsJson = prior.ImportMode, prior.HostsJson
				g.DefaultOutbound, g.RoutingProfileID = prior.DefaultOutbound, prior.RoutingProfileID
			}
			d.Groups[i] = g
		} else {
			g.ID, g.OrderIndex = d.NextGroupID, len(d.Groups)
			d.NextGroupID++
			if p.Content == cloudsync.Subscriptions {
				g.ImportMode, g.DefaultOutbound, g.RoutingProfileID, g.HostsJson = "NODES_ONLY", "", "", ""
			}
			d.Groups = append(d.Groups, g)
		}
		ids.to[src], ids.from[g.ID] = g.ID, src
		delete(d.AcceptedSubscriptions, g.ID)
	}
	return ids, nil
}

func mergeCloudNodes(d *persistedData, p *cloudsync.SyncPayload, groups cloudGroups) nodeIDs {
	old, added := map[int64][]model.ProxyProfile{}, map[int64][]model.ProxyProfile{}
	for _, n := range d.Profiles {
		if src := groups.from[n.GroupID]; src != 0 {
			old[src] = append(old[src], n)
		}
	}
	for _, n := range p.Profiles {
		added[n.GroupID] = append(added[n.GroupID], n)
	}
	ids := nodeIDs{}
	replaceGroup, replaceNode := map[int64]bool{}, map[int64]bool{}
	for _, group := range p.Groups {
		src := group.ID
		var matched map[int64]int64
		if group.Type == model.GroupManual {
			// This is a dependency, not a snapshot of the recipient's manual group.
			// A coincidentally identical display name is not a node identity.
			matched = remapProfiles(added[src], old[src], matchFull)
		} else {
			replaceGroup[groups.to[src]] = true
			// Names and addresses alone can be reused by another account.
			// A local rule must never inherit a new target on such a weak match.
			matched = remapProfiles(added[src], old[src], matchFull, matchSourceEndpoint, matchProviderAccount, matchAccount)
		}
		for id, local := range matched {
			ids[id], replaceNode[local] = local, true
		}
	}
	for _, n := range p.Profiles {
		if ids[n.ID] == 0 {
			ids[n.ID] = d.NextProfileID
			d.NextProfileID++
		}
	}
	d.Profiles = slices.DeleteFunc(d.Profiles, func(n model.ProxyProfile) bool { return replaceGroup[n.GroupID] || replaceNode[n.ID] })
	for _, n := range p.Profiles {
		n = cloneProxyProfile(n)
		ids.rebaseNode(&n, groups.to[n.GroupID])
		clearPortableStats(&n)
		d.Profiles = append(d.Profiles, n)
	}
	return ids
}
