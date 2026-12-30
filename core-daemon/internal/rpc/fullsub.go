package rpc

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"github.com/hacrubin/hacbox/core-shared/override"
	"github.com/hacrubin/hacbox/core-shared/subscription"
)

func (s *Server) groupProfiles(groupID int64) []model.ProxyProfile {
	all := s.store.Profiles()
	out := make([]model.ProxyProfile, 0)
	for _, p := range all {
		if p.GroupID == groupID {
			out = append(out, p)
		}
	}
	return out
}

func profilesContentEqual(existing, incoming []model.ProxyProfile) bool {
	if len(existing) != len(incoming) {
		return false
	}
	type cmp struct {
		Name     string              `json:"name"`
		Protocol model.ProxyProtocol `json:"protocol"`
		Config   model.ProxyConfig   `json:"config"`
	}
	for i := range existing {
		a, errA := json.Marshal(cmp{Name: existing[i].Name, Protocol: existing[i].Protocol, Config: existing[i].Config})
		b, errB := json.Marshal(cmp{Name: incoming[i].Name, Protocol: incoming[i].Protocol, Config: incoming[i].Config})
		if errA != nil || errB != nil || string(a) != string(b) {
			return false
		}
	}
	return true
}

func fullConfigArtifactsEqual(
	existingPGs, incomingPGs []model.PolicyGroup,
	existingRules, incomingRules []model.RoutingRule,
	existingHosts, incomingHosts string,
) bool {
	if strings.TrimSpace(existingHosts) != strings.TrimSpace(incomingHosts) {
		return false
	}
	if len(existingPGs) != len(incomingPGs) || len(existingRules) != len(incomingRules) {
		return false
	}
	type pgCmp struct {
		Tag             string   `json:"tag"`
		Type            string   `json:"type"`
		MemberRefs      []string `json:"memberRefs"`
		SourceGroupIds  []int64  `json:"sourceGroupIds"`
		IncludeAllNodes bool     `json:"includeAllNodes"`
		IncludeRegex    string   `json:"includeRegex"`
		ExcludeRegex    string   `json:"excludeRegex"`
		URL             string   `json:"url"`
		IntervalSec     int      `json:"intervalSec"`
		ToleranceMs     int      `json:"toleranceMs"`
		IdleTimeoutSec  int      `json:"idleTimeoutSec"`
		Hidden          bool     `json:"hidden"`
	}
	normStrs := func(in []string) []string {
		if len(in) == 0 {
			return []string{}
		}
		return in
	}
	normInt64s := func(in []int64) []int64 {
		if len(in) == 0 {
			return []int64{}
		}
		return in
	}
	for i := range existingPGs {
		// A changed default matters unless the user already selected a member.
		if existingPGs[i].InterruptExistConnections != incomingPGs[i].InterruptExistConnections ||
			((existingPGs[i].SelectedByDefault || existingPGs[i].Selected == "") &&
				existingPGs[i].Selected != incomingPGs[i].Selected) {
			return false
		}
		a, errA := json.Marshal(pgCmp{
			Tag: existingPGs[i].Tag, Type: existingPGs[i].Type,
			MemberRefs: normStrs(existingPGs[i].MemberRefs), SourceGroupIds: normInt64s(existingPGs[i].SourceGroupIds),
			IncludeAllNodes: existingPGs[i].IncludeAllNodes, IncludeRegex: existingPGs[i].IncludeRegex,
			ExcludeRegex: existingPGs[i].ExcludeRegex, URL: existingPGs[i].URL,
			IntervalSec: existingPGs[i].IntervalSec, ToleranceMs: existingPGs[i].ToleranceMs,
			IdleTimeoutSec: existingPGs[i].IdleTimeoutSec, Hidden: existingPGs[i].Hidden,
		})
		b, errB := json.Marshal(pgCmp{
			Tag: incomingPGs[i].Tag, Type: incomingPGs[i].Type,
			MemberRefs: normStrs(incomingPGs[i].MemberRefs), SourceGroupIds: normInt64s(incomingPGs[i].SourceGroupIds),
			IncludeAllNodes: incomingPGs[i].IncludeAllNodes, IncludeRegex: incomingPGs[i].IncludeRegex,
			ExcludeRegex: incomingPGs[i].ExcludeRegex, URL: incomingPGs[i].URL,
			IntervalSec: incomingPGs[i].IntervalSec, ToleranceMs: incomingPGs[i].ToleranceMs,
			IdleTimeoutSec: incomingPGs[i].IdleTimeoutSec, Hidden: incomingPGs[i].Hidden,
		})
		if errA != nil || errB != nil || string(a) != string(b) {
			return false
		}
	}
	// Compare all policy fields, excluding only storage metadata. Otherwise a
	// refresh changing just one condition may be incorrectly treated as a no-op.
	normalizeRule := func(r model.RoutingRule) model.RoutingRule {
		r.ID, r.OrderIndex, r.OriginGroupId = 0, 0, 0
		r.ProfileID, r.UserManaged = "", false
		return r
	}
	for i := range existingRules {
		if normalizeRule(existingRules[i]) != normalizeRule(incomingRules[i]) {
			return false
		}
	}
	return true
}

// applyFullSubscriptionBody parses a Clash/Mihomo YAML or native sing-box JSON document via core-shared,
// optionally fetches remote proxy-providers, persists nodes with resolved dialer-proxy refs, and
// stores subscription-scoped policy groups, routing rules, and static DNS hosts without touching user rows.
func (s *Server) applyFullSubscriptionBody(
	ctx context.Context,
	grp model.ProxyGroup,
	rawBody string,
	proxyPort int,
	isRefresh bool,
	verifyBeforeWrite func() error,
) (int, int, int, []string, bool, error) {
	return s.applyFullSubscriptionWithPublisher(ctx, &grp, rawBody, proxyPort, isRefresh, verifyBeforeWrite, nil, subscriptionConfirmation{})
}

// A refresh may need to start the candidate before publishing its remapped
// IDs. A new subscription also stages its selection before publication.
type subscriptionPublisher func(*store.Store, func() error, map[int64]int64) error

func (s *Server) applyFullSubscriptionWithPublisher(
	ctx context.Context, group *model.ProxyGroup, rawBody string, proxyPort int, isRefresh bool,
	verifyBeforeWrite func() error, publish subscriptionPublisher, confirmed subscriptionConfirmation,
) (int, int, int, []string, bool, error) {
	grp := *group
	nodesOnly := strings.EqualFold(grp.ImportMode, "NODES_ONLY")
	existingProfiles := s.groupProfiles(grp.ID)
	var bundle *subscription.ParsedBundle
	var err error
	approval := ""
	if p := confirmed.preview; p != nil && p.bundle != nil {
		bundle, approval = p.bundle, p.approval
		check := verifyBeforeWrite
		verifyBeforeWrite = func() error {
			if s.store.ConfigRevision() != p.revision {
				return fmt.Errorf("subscription configuration changed after preview")
			}
			if check != nil {
				return check()
			}
			return ctx.Err()
		}
		if err := verifyBeforeWrite(); err != nil {
			return 0, 0, 0, bundle.Warnings, true, err
		}
		if len(bundle.Proxies) == 0 && len(bundle.PolicyGroups) == 0 {
			return 0, 0, 0, bundle.Warnings, false, nil
		}
	} else {
		var handled bool
		bundle, approval, handled, err = s.prepareFullSubscription(ctx, grp, rawBody, proxyPort, isRefresh, nodesOnly, existingProfiles, verifyBeforeWrite, confirmed)
		if err != nil || !handled {
			var warnings []string
			if bundle != nil {
				warnings = bundle.Warnings
			}
			return 0, 0, 0, warnings, handled, err
		}
	}
	profiles := make([]model.ProxyProfile, 0, len(bundle.Proxies))
	for _, p := range bundle.Proxies {
		cfg := p.Config
		profiles = append(profiles, model.ProxyProfile{
			GroupID:  grp.ID,
			Name:     p.Name,
			Protocol: cfg.Protocol,
			Config:   cfg,
		})
	}

	groupTags := make(map[string]bool, len(bundle.PolicyGroups))
	for _, pg := range bundle.PolicyGroups {
		groupTags[pg.Tag] = true
	}

	if isRefresh && len(existingProfiles) > 0 {
		var ownedPGs []model.PolicyGroup
		for _, pg := range s.store.PolicyGroups() {
			if pg.OriginGroupId == grp.ID && !pg.UserManaged {
				ownedPGs = append(ownedPGs, pg)
			}
		}
		if err := validateRefreshDetourStability(existingProfiles, s.store.Profiles(), ownedPGs, bundle, profiles, groupTags); err != nil {
			return 0, 0, 0, bundle.Warnings, true, err
		}
	}

	// Fast no-op check on refresh: if incoming profiles + resolved detours + policy groups + rules + hosts
	// are identical to existing persisted state, keep existing profile IDs untouched so live policy/chain
	// outbound tags stay in sync and the running core does not need to restart.
	if isRefresh && len(existingProfiles) == len(profiles) {
		existingNameToID := make(map[string]int64, len(existingProfiles))
		for _, ep := range existingProfiles {
			if _, exists := existingNameToID[ep.Name]; !exists {
				existingNameToID[ep.Name] = ep.ID
			}
		}
		candidateProfiles := make([]model.ProxyProfile, len(profiles))
		copy(candidateProfiles, profiles)
		for i, bp := range bundle.Proxies {
			if bp.DialerProxyName == "" {
				continue
			}
			var ref string
			if bp.DialerProxyIndex != nil && *bp.DialerProxyIndex >= 0 && *bp.DialerProxyIndex < len(existingProfiles) {
				ref = fmt.Sprintf("node:%d", existingProfiles[*bp.DialerProxyIndex].ID)
			} else {
				ref = subscription.NormalizeTargetRef(bp.DialerProxyName, groupTags, existingNameToID)
			}
			if ref != "proxy" && ref != "direct" && ref != "block" {
				candidateProfiles[i].Config.DetourRef = ref
			}
		}
		if profilesContentEqual(existingProfiles, candidateProfiles) {
			candPGs := buildImportedPolicyGroups(grp.ID, bundle.PolicyGroups, groupTags, existingNameToID, existingProfiles)
			candRules := buildImportedRules(grp.ID, bundle.Rules, groupTags, existingNameToID)
			candHosts := marshalHostsJSON(bundle.Hosts)
			var ownedPGs []model.PolicyGroup
			for _, pg := range s.store.PolicyGroups() {
				if pg.OriginGroupId == grp.ID && !pg.UserManaged {
					ownedPGs = append(ownedPGs, pg)
				}
			}
			var ownedRules []model.RoutingRule
			for _, r := range s.store.Rules() {
				if r.OriginGroupId == grp.ID && !r.UserManaged && strings.TrimSpace(r.ProfileID) != "__user__" {
					ownedRules = append(ownedRules, r)
				}
			}
			candFinal, err := importedFinalTarget(grp, bundle, groupTags, existingNameToID)
			if err != nil {
				return 0, 0, 0, bundle.Warnings, true, err
			}
			if grp.DefaultOutbound == candFinal && fullConfigArtifactsEqual(ownedPGs, candPGs, ownedRules, candRules, grp.HostsJson, candHosts) {
				// If only the warning set changed, persist its approval without
				// replacing otherwise identical profiles or their live IDs.
				if s.store.AcceptedSubscription(grp.ID) != approval {
					view, commit := s.store.PrepareSubscription()
					if verifyBeforeWrite != nil {
						if err := verifyBeforeWrite(); err != nil {
							return 0, 0, 0, bundle.Warnings, true, err
						}
					}
					if err := view.StageSubscriptionApproval(grp.ID, approval); err != nil {
						return 0, 0, 0, bundle.Warnings, true, err
					}
					if publish == nil {
						err = commit()
					} else {
						err = publish(view, commit, nil)
					}
					if err != nil {
						return 0, 0, 0, bundle.Warnings, true, err
					}
				}
				return len(existingProfiles), len(ownedPGs), len(ownedRules), bundle.Warnings, true, nil
			}
		}
	}

	candidate, commit := s.store.PrepareSubscription()
	// New groups belong to the same staged transaction as their policies.
	// A preview, invalid target or failed publish must not consume an ID.
	creating := grp.ID == 0
	if creating {
		grp, err = candidate.CreateGroup(grp)
		if err != nil {
			return 0, 0, 0, bundle.Warnings, true, err
		}
		for i := range profiles {
			profiles[i].GroupID = grp.ID
		}
	}
	if verifyBeforeWrite != nil {
		if err := verifyBeforeWrite(); err != nil {
			return 0, 0, 0, bundle.Warnings, true, err
		}
	}
	if grp.Type == model.GroupSubscription {
		if err := candidate.StageSubscriptionApproval(grp.ID, approval); err != nil {
			return 0, 0, 0, bundle.Warnings, true, err
		}
	}
	added, remap, err := candidate.ReplaceGroupProfilesWithRemap(grp.ID, profiles)
	if err != nil {
		return 0, 0, 0, bundle.Warnings, true, err
	}

	nameToID := make(map[string]int64, len(added))
	for _, ap := range added {
		if _, exists := nameToID[ap.Name]; !exists {
			nameToID[ap.Name] = ap.ID
		}
	}

	// Resolve dialer-proxy / detour names to canonical node:<id> or pg:<tag> refs
	for i, bp := range bundle.Proxies {
		if bp.DialerProxyName == "" || i >= len(added) {
			continue
		}
		var ref string
		if bp.DialerProxyIndex != nil && *bp.DialerProxyIndex >= 0 && *bp.DialerProxyIndex < len(added) {
			ref = fmt.Sprintf("node:%d", added[*bp.DialerProxyIndex].ID)
		} else {
			ref = subscription.NormalizeTargetRef(bp.DialerProxyName, groupTags, nameToID)
		}
		if ref != "proxy" && ref != "direct" && ref != "block" {
			prof := added[i]
			prof.Config.DetourRef = ref
			if _, err := candidate.SaveProfile(prof); err != nil {
				return len(added), 0, 0, bundle.Warnings, true, err
			}
		}
	}

	importedPGs := buildImportedPolicyGroups(grp.ID, bundle.PolicyGroups, groupTags, nameToID, added)
	importedRules := buildImportedRules(grp.ID, bundle.Rules, groupTags, nameToID)
	hostsJson := marshalHostsJSON(bundle.Hosts)
	final, err := importedFinalTarget(grp, bundle, groupTags, nameToID)
	if err != nil {
		return 0, 0, 0, bundle.Warnings, true, err
	}

	prevSubSelected := make(map[string]string)
	if isRefresh {
		for _, pg := range candidate.PolicyGroups() {
			if pg.OriginGroupId == grp.ID && !pg.SelectedByDefault && strings.TrimSpace(pg.Selected) != "" {
				prevSubSelected[pg.Tag] = pg.Selected
			}
		}
	}

	// A nodes-only refresh must not discard the suspended policy closure.
	if !nodesOnly {
		if err := candidate.ReplaceSubscriptionFullConfigWithFinal(grp.ID, importedPGs, importedRules, hostsJson, final); err != nil {
			return len(added), 0, 0, bundle.Warnings, true, err
		}
	}
	if creating {
		hasPolicies := !nodesOnly && (len(importedPGs) > 0 || len(importedRules) > 0 || final != "")
		if err := stageNewSubscription(candidate, grp, hasPolicies); err != nil {
			return 0, 0, 0, bundle.Warnings, true, err
		}
	}
	if isRefresh {
		lostSelections := make(map[string]string)
		for _, pg := range candidate.PolicyGroups() {
			if pg.OriginGroupId != grp.ID || strings.TrimSpace(pg.Selected) != "" {
				continue
			}
			if prevSel, ok := prevSubSelected[pg.Tag]; ok {
				if _, wasNodeRef := parsePolicyNodeSelectionID(prevSel); wasNodeRef {
					lostSelections[pg.Tag] = prevSel
				}
			}
		}
		if err := s.repairPolicySelections(candidate, grp.ID, lostSelections); err != nil {
			return 0, 0, 0, bundle.Warnings, true, err
		}
	}
	if err := s.validateSubscriptionCandidate(candidate, grp.ID, added); err != nil {
		return 0, 0, 0, bundle.Warnings, true, err
	}
	if err := ctx.Err(); err != nil {
		return 0, 0, 0, bundle.Warnings, true, err
	}
	switch {
	case publish != nil:
		err = publish(candidate, commit, remap)
	case creating:
		err = s.publishNewSubscription(candidate, commit, remap)
	default:
		err = s.commitSubscription(commit, remap)
	}
	if err != nil {
		return 0, 0, 0, bundle.Warnings, true, err
	}
	*group = grp
	return len(added), len(importedPGs), len(importedRules), bundle.Warnings, true, nil
}

// Validate before publishing remapped IDs, including when the daemon is stopped.
// CheckConfig creates the actual outbounds without starting listeners or dialing.
func (s *Server) validateSubscriptionCandidate(view *store.Store, groupID int64, profiles []model.ProxyProfile) error {
	if err := view.ValidateRemovals(); err != nil {
		return err
	}
	settings := view.Settings()
	chosen, ok := store.PickDefaultProfile(profiles, settings.SelectedProfileId)
	if !ok {
		return fmt.Errorf("no subscription nodes; existing configuration preserved")
	}
	if strings.EqualFold(settings.OutboundMode, "DIRECT") {
		settings.OutboundMode = "RULE"
	}
	targets := []int64{chosen.ID}
	if current, ok := view.GetProfile(settings.SelectedProfileId); ok && current.GroupID != groupID &&
		(current.Config.DetourRef != "" || current.Config.Protocol == model.ProtocolChain || settings.PolicyGroupsEnabled) {
		targets = append(targets, current.ID)
	}
	for _, id := range targets {
		built, err := s.buildRuntimeFromStore(view, id, settings, settings.OverrideJson)
		if err != nil {
			return fmt.Errorf("invalid subscription topology (%s); existing configuration preserved", subscription.ValidationReason(err.Error()))
		}
		if err := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, settings.ExternalController, settings.TunEnabled); err != nil {
			return fmt.Errorf("invalid subscription configuration (%s); existing configuration preserved", subscription.ValidationReason(err.Error()))
		}
	}
	return nil
}

func (s *Server) hasSubscriptionPolicies(grp model.ProxyGroup) bool {
	if strings.EqualFold(grp.ImportMode, "NODES_ONLY") {
		return false
	}
	if grp.DefaultOutbound != "" || strings.TrimSpace(grp.HostsJson) != "" {
		return true
	}
	for _, pg := range s.store.PolicyGroups() {
		if pg.OriginGroupId == grp.ID && !pg.UserManaged {
			return true
		}
	}
	for _, rule := range s.store.Rules() {
		if rule.OriginGroupId == grp.ID && !rule.UserManaged && rule.ProfileID != "__user__" {
			return true
		}
	}
	return false
}

func proxySourceProvider(bp subscription.ParsedProxy) string {
	if p := strings.TrimSpace(bp.ProviderName); p != "" {
		return p
	}
	return strings.TrimSpace(bp.Config.SourceProvider)
}

func formatDetourSourceLabel(provider string) string {
	if p := strings.TrimSpace(provider); p != "" {
		return fmt.Sprintf("provider %q", p)
	}
	return "inline config"
}

// validateRefreshDetourStability blocks a subscription refresh from silently rebinding an
// existing proxy's same-named dialer-proxy / detour reference across sources (e.g. from its
// own provider to another provider or inline config when its original entry disappears) or
// silently switching between a node and a policy group, preserving the last working state.
// First-time imports, newly added nodes, explicit name changes, and explicit pg:/node: refs
// continue to work normally.
func validateRefreshDetourStability(
	existingProfiles []model.ProxyProfile,
	allProfiles []model.ProxyProfile,
	existingPolicyGroups []model.PolicyGroup,
	bundle *subscription.ParsedBundle,
	incomingProfiles []model.ProxyProfile,
	groupTags map[string]bool,
) error {
	if len(existingProfiles) == 0 || bundle == nil || len(bundle.Proxies) == 0 || len(incomingProfiles) != len(bundle.Proxies) {
		return nil
	}
	preview := make([]model.ProxyProfile, len(incomingProfiles))
	for i, p := range incomingProfiles {
		p.ID = int64(i + 1)
		preview[i] = p
	}
	remap := store.BuildProfileIDRemap(existingProfiles, preview)

	allByID := make(map[int64]model.ProxyProfile, len(allProfiles)+len(existingProfiles))
	for _, p := range allProfiles {
		allByID[p.ID] = p
	}
	for _, p := range existingProfiles {
		allByID[p.ID] = p
	}
	newNameToIdx := make(map[string]int, len(bundle.Proxies))
	for i, bp := range bundle.Proxies {
		if _, exists := newNameToIdx[bp.Name]; !exists {
			newNameToIdx[bp.Name] = i
		}
	}

	if len(remap) > 0 {
		for _, oldP := range existingProfiles {
			oldDetour := strings.TrimSpace(oldP.Config.DetourRef)
			if oldDetour == "" {
				continue
			}
			newSynthID, matched := remap[oldP.ID]
			if !matched {
				continue
			}
			newIdx := int(newSynthID - 1)
			if newIdx < 0 || newIdx >= len(bundle.Proxies) {
				continue
			}
			bp := bundle.Proxies[newIdx]
			rawTarget := strings.TrimSpace(bp.DialerProxyName)
			if rawTarget == "" ||
				strings.EqualFold(rawTarget, "DIRECT") || strings.EqualFold(rawTarget, "PASS") ||
				strings.EqualFold(rawTarget, "REJECT") || strings.EqualFold(rawTarget, "REJECT-DROP") || strings.EqualFold(rawTarget, "BLOCK") ||
				strings.HasPrefix(rawTarget, "pg:") || strings.HasPrefix(rawTarget, "node:") {
				continue
			}

			resolvedNodeIdx := -1
			resolvedGroupTag := ""
			if bp.DialerProxyIndex != nil && *bp.DialerProxyIndex >= 0 && *bp.DialerProxyIndex < len(bundle.Proxies) {
				resolvedNodeIdx = *bp.DialerProxyIndex
			} else if groupTags[rawTarget] {
				resolvedGroupTag = rawTarget
			} else if idx, ok := newNameToIdx[rawTarget]; ok {
				resolvedNodeIdx = idx
			}

			if strings.HasPrefix(oldDetour, "pg:") {
				oldTag := strings.TrimSpace(strings.TrimPrefix(oldDetour, "pg:"))
				if oldTag != "" && rawTarget == oldTag && resolvedGroupTag != oldTag && resolvedNodeIdx >= 0 {
					newProv := proxySourceProvider(bundle.Proxies[resolvedNodeIdx])
					return fmt.Errorf(
						"detour dependency for proxy %q (%q) shifted from policy group %q to node in %s; existing configuration preserved",
						bp.Name, rawTarget, oldTag, formatDetourSourceLabel(newProv),
					)
				}
				continue
			}
			if strings.HasPrefix(oldDetour, "node:") {
				oldTargetID, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(oldDetour, "node:")), 10, 64)
				if err != nil || oldTargetID <= 0 {
					continue
				}
				oldTarget, ok := allByID[oldTargetID]
				if !ok {
					continue
				}
				oldTargetProv := strings.TrimSpace(oldTarget.Config.SourceProvider)
				oldTargetRaw := strings.TrimSpace(oldTarget.Config.SourceName)
				expectedRefName := oldTargetRaw
				if expectedRefName == "" {
					expectedRefName = strings.TrimSpace(oldTarget.Name)
				}
				if expectedRefName == "" || rawTarget != expectedRefName {
					continue
				}
				if resolvedGroupTag != "" {
					return fmt.Errorf(
						"detour dependency for proxy %q (%q) shifted from node in %s to policy group %q; existing configuration preserved",
						bp.Name, rawTarget, formatDetourSourceLabel(oldTargetProv), resolvedGroupTag,
					)
				}
				if resolvedNodeIdx >= 0 {
					newTargetProv := proxySourceProvider(bundle.Proxies[resolvedNodeIdx])
					oldTargetKnownProvenance := oldTargetProv != "" || oldTargetRaw != ""
					if oldTargetKnownProvenance && newTargetProv != oldTargetProv {
						return fmt.Errorf(
							"detour dependency for proxy %q (%q) shifted from %s to %s; existing configuration preserved",
							bp.Name, rawTarget, formatDetourSourceLabel(oldTargetProv), formatDetourSourceLabel(newTargetProv),
						)
					}
				}
			}
		}
	}

	// Also guard explicit hand-written members in imported policy groups (e.g. `proxies: [entry]`)
	// against silently shifting to a colliding same-named node from another source on refresh.
	if len(existingPolicyGroups) > 0 && len(bundle.PolicyGroups) > 0 {
		oldPGByTag := make(map[string]model.PolicyGroup, len(existingPolicyGroups))
		for _, pg := range existingPolicyGroups {
			oldPGByTag[pg.Tag] = pg
		}
		for _, pg := range bundle.PolicyGroups {
			oldPG, exists := oldPGByTag[pg.Tag]
			if !exists {
				continue
			}
			explicitCount := len(pg.Members) - len(pg.ProviderMemberIndices)
			if explicitCount <= 0 {
				continue
			}
			oldProvsByRaw := make(map[string]map[string]bool)
			for _, ref := range oldPG.MemberRefs {
				t := strings.TrimSpace(ref)
				if !strings.HasPrefix(t, "node:") {
					continue
				}
				pid, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(t, "node:")), 10, 64)
				if err != nil || pid <= 0 {
					continue
				}
				oldTarget, ok := allByID[pid]
				if !ok {
					continue
				}
				prov := strings.TrimSpace(oldTarget.Config.SourceProvider)
				raw := strings.TrimSpace(oldTarget.Config.SourceName)
				if prov == "" && raw == "" {
					continue
				}
				key := raw
				if key == "" {
					key = strings.TrimSpace(oldTarget.Name)
				}
				if key == "" {
					continue
				}
				if oldProvsByRaw[key] == nil {
					oldProvsByRaw[key] = make(map[string]bool)
				}
				oldProvsByRaw[key][prov] = true
			}
			if len(oldProvsByRaw) == 0 {
				continue
			}
			for _, rawMember := range pg.Members[:explicitCount] {
				m := strings.TrimSpace(rawMember)
				if m == "" || groupTags[m] ||
					strings.EqualFold(m, "DIRECT") || strings.EqualFold(m, "PASS") ||
					strings.EqualFold(m, "REJECT") || strings.EqualFold(m, "REJECT-DROP") || strings.EqualFold(m, "BLOCK") ||
					strings.HasPrefix(m, "pg:") || strings.HasPrefix(m, "node:") {
					continue
				}
				prevProvs := oldProvsByRaw[m]
				if len(prevProvs) == 0 {
					continue
				}
				idx, ok := newNameToIdx[m]
				if !ok {
					continue
				}
				newProv := proxySourceProvider(bundle.Proxies[idx])
				if !prevProvs[newProv] {
					var prevLabels []string
					for p := range prevProvs {
						prevLabels = append(prevLabels, formatDetourSourceLabel(p))
					}
					sort.Strings(prevLabels)
					return fmt.Errorf(
						"policy group %q explicit member %q shifted from %s to %s; existing configuration preserved",
						pg.Tag, m, strings.Join(prevLabels, "/"), formatDetourSourceLabel(newProv),
					)
				}
			}
		}
	}
	return nil
}

// Resolve after provider expansion and ID assignment. External documents may
// name nodes but must not inject references to IDs owned by another subscription.
func importedFinalTarget(grp model.ProxyGroup, bundle *subscription.ParsedBundle, groups map[string]bool, nodes map[string]int64) (string, error) {
	raw := strings.TrimSpace(bundle.FinalOutbound)
	if raw == "" || !strings.EqualFold(grp.ImportMode, "FULL_CONFIG") {
		return "", nil
	}
	switch strings.ToUpper(raw) {
	case "DIRECT", "PASS", "REJECT", "REJECT-DROP", "BLOCK":
		return subscription.NormalizeTargetRef(raw, nil, nil), nil
	}
	if groups[raw] {
		return "pg:" + raw, nil
	}
	if id := nodes[raw]; id > 0 {
		return fmt.Sprintf("node:%d", id), nil
	}
	return "", fmt.Errorf("unknown subscription final outbound %q", raw)
}

func buildImportedPolicyGroups(
	groupID int64,
	parsed []subscription.ParsedPolicyGroup,
	groupTags map[string]bool,
	nameToID map[string]int64,
	profiles []model.ProxyProfile,
) []model.PolicyGroup {
	importedPGs := make([]model.PolicyGroup, 0, len(parsed))
	for i, pg := range parsed {
		refs := make([]string, 0, len(pg.Members))
		seenRef := make(map[string]bool, len(pg.Members))
		appendRef := func(r string) {
			if r == "" || seenRef[r] {
				return
			}
			seenRef[r] = true
			refs = append(refs, r)
		}
		explicitCount := len(pg.Members) - len(pg.ProviderMemberIndices)
		if explicitCount < 0 {
			explicitCount = 0
		}
		for _, m := range pg.Members[:explicitCount] {
			appendRef(subscription.NormalizeTargetRef(m, groupTags, nameToID))
		}
		// Concrete provider-expanded nodes bind directly by profile ID so node names
		// matching built-in actions ("Direct", "pass") or other groups ("Other") never hijack scope.
		for _, proxyIdx := range pg.ProviderMemberIndices {
			if proxyIdx >= 0 && proxyIdx < len(profiles) && profiles[proxyIdx].ID > 0 {
				appendRef(fmt.Sprintf("node:%d", profiles[proxyIdx].ID))
			}
		}
		var srcIDs []int64
		if pg.IncludeAllNodes {
			srcIDs = []int64{groupID}
		}
		iv := pg.IntervalSec
		if iv <= 0 {
			iv = 600
		}
		tol := pg.ToleranceMs
		if tol <= 0 {
			tol = 50
		}
		idle := pg.IdleTimeoutSec
		if idle <= 0 {
			idle = 1800
		}
		selected := ""
		if pg.Default != "" {
			selected = subscription.NormalizeTargetRef(pg.Default, groupTags, nameToID)
		}
		importedPGs = append(importedPGs, model.PolicyGroup{
			Selected:                  selected,
			SelectedByDefault:         selected != "",
			InterruptExistConnections: pg.InterruptExistConnections,
			Tag:                       pg.Tag,
			Type:                      pg.Type,
			MemberRefs:                refs,
			SourceGroupIds:            srcIDs,
			IncludeAllNodes:           pg.IncludeAllNodes,
			IncludeRegex:              pg.IncludeRegex,
			ExcludeRegex:              pg.ExcludeRegex,
			URL:                       pg.URL,
			IntervalSec:               iv,
			ToleranceMs:               tol,
			IdleTimeoutSec:            idle,
			Hidden:                    pg.Hidden,
			OrderIndex:                i,
			OriginGroupId:             groupID,
		})
	}
	return importedPGs
}

func buildImportedRules(
	groupID int64,
	parsed []subscription.ParsedRule,
	groupTags map[string]bool,
	nameToID map[string]int64,
) []model.RoutingRule {
	importedRules := make([]model.RoutingRule, 0, len(parsed))
	for i, r := range parsed {
		target := subscription.NormalizeTargetRef(r.Outbound, groupTags, nameToID)
		processNames := r.ProcessNames
		if processNames == "" {
			// Clash PROCESS-NAME still uses the shared legacy Packages field.
			processNames = r.Packages
		}
		importedRules = append(importedRules, model.RoutingRule{
			Name:               r.Name,
			Enabled:            r.Enabled,
			OrderIndex:         i,
			Domains:            r.Domains,
			DomainSuffixes:     r.DomainSuffixes,
			DomainKeywords:     r.DomainKeywords,
			DomainRegexes:      r.DomainRegexes,
			IpCidrs:            r.IpCidrs,
			Ports:              r.Ports,
			ProcessNames:       processNames,
			ProcessPaths:       r.ProcessPaths,
			ProcessPathRegexes: r.ProcessPathRegexes,
			Invert:             r.Invert,
			AllowDrop:          r.AllowDrop,
			RejectMethod:       r.RejectMethod,
			Packages:           r.Packages,
			Network:            r.Network,
			RuleSets:           r.RuleSets,
			Outbound:           target,
			OriginGroupId:      groupID,
		})
	}
	return importedRules
}

func marshalHostsJSON(hosts map[string][]string) string {
	if len(hosts) == 0 {
		return ""
	}
	rawH, err := json.Marshal(hosts)
	if err != nil {
		return ""
	}
	return string(rawH)
}

// buildActiveRuntimeWithOverrides builds the effective sing-box runtime config for the active profile/group.
// In Nodes mode (PolicyGroupsEnabled == false), FULL_CONFIG subscription groups/rules/hosts and policy-mode
// overrides stay cleanly dormant while remaining safely preserved in storage until Policy mode is enabled.
func (s *Server) buildActiveRuntimeWithOverrides(
	activeID int64,
	coreSettings model.AppSettings,
	overrideJson string,
) (*config.RuntimeBuildOutput, error) {
	return s.buildRuntimeFromStore(s.store, activeID, coreSettings, overrideJson)
}

func (s *Server) buildRuntimeFromStore(
	source *store.Store,
	activeID int64,
	coreSettings model.AppSettings,
	overrideJson string,
) (*config.RuntimeBuildOutput, error) {
	activeSubID := coreSettings.SelectedGroupId
	if activeID > 0 {
		if p, ok := source.GetProfile(activeID); ok && p.GroupID > 0 {
			activeSubID = p.GroupID
		}
	}
	policyMode := coreSettings.PolicyGroupsEnabled
	rules, defaultFinalOutbound := source.EffectiveRoutingForGroup(
		activeSubID,
		policyMode,
		coreSettings.ActiveRoutingProfileID,
	)
	var reqTags []string
	for _, r := range rules {
		if r.Enabled {
			reqTags = append(reqTags, config.SplitTokens(r.RuleSets)...)
		}
	}
	if policyMode && strings.EqualFold(coreSettings.OutboundMode, "RULE") && overrideJson != "" {
		var cfg override.Config
		if err := json.Unmarshal([]byte(overrideJson), &cfg); err != nil {
			return nil, fmt.Errorf("invalid override config JSON")
		}
		reqTags = append(reqTags, cfg.RuleSetTags()...)
	}
	rsPaths := s.rules.ResolvePaths(reqTags)

	allProfiles := source.Profiles()
	// Supply both the active subscription's scoped policy groups (driving PolicyGroupsEnabled
	// selectors) and all effective subscription policy groups (so cross-subscription routing rules
	// and chains resolve each node's pg:<tag> detour within that node's own subscription).
	policyGroups, _ := source.EffectivePolicyGroupsForSub(activeSubID)
	allPolicyGroups := source.AllEffectivePolicyGroups()
	effSettings := coreSettings
	effSettings.ResolvedDefaultOutbound = defaultFinalOutbound
	if policyMode {
		effSettings.OverrideJson = overrideJson
	} else {
		effSettings.OverrideJson = ""
	}

	built, err := config.BuildRuntimeConfigWithScopedTopology(
		activeID,
		allProfiles,
		policyGroups,
		allPolicyGroups,
		effSettings,
		rules,
		rsPaths,
		s.execPath,
	)
	if err != nil {
		return nil, err
	}
	if policyMode {
		subHostsJson := ""
		if grp, ok := source.GetGroup(activeSubID); ok && strings.EqualFold(grp.ImportMode, "FULL_CONFIG") {
			subHostsJson = grp.HostsJson
		}
		if err := config.ApplyOverridesToRuntimeBuild(built, overrideJson, subHostsJson); err != nil {
			return nil, fmt.Errorf("apply overrides: %w", err)
		}
	}
	return built, nil
}

func (s *Server) prepareFullSubscription(ctx context.Context, grp model.ProxyGroup, rawBody string, proxyPort int, isRefresh, nodesOnly bool, existingProfiles []model.ProxyProfile, verifyBeforeWrite func() error, confirmed subscriptionConfirmation) (*subscription.ParsedBundle, string, bool, error) {
	parseConfig := subscription.ParseFullConfig
	if nodesOnly {
		parseConfig = subscription.ParseNodesConfig
	}
	bundle, err := parseConfig(rawBody)
	if err == nil && bundle != nil {
		if nodesOnly {
			// A deliberate nodes-only import must not persist any policies
			// that were declined in the full configuration preview.
			bundle.PolicyGroups, bundle.Rules, bundle.Hosts, bundle.FinalOutbound = nil, nil, nil, ""
			bundle.Warnings = nil
		} else if bundle.BlocksFullImport {
			return bundle, "", true, &subscriptionReview{blocked: true, warnings: bundle.Warnings, firstBlock: bundle.FirstBlockingWarning}
		}
	}
	// A fallback User-Agent may return a plain link list instead of the full
	// policy document. Never discard existing routes on a format change.
	if isRefresh && !nodesOnly && (err == nil || err == subscription.ErrNotFullConfig) && !bundle.HasFullConfig() && s.hasSubscriptionPolicies(grp) {
		return nil, "", true, fmt.Errorf("subscription returned nodes without policies; existing configuration preserved")
	}
	if err == subscription.ErrNotFullConfig {
		// A stale request may have reloaded a plain node list.
		_, reviewErr := s.reviewSubscription(grp, rawBody, &subscription.ParsedBundle{}, confirmed)
		return nil, "", false, reviewErr
	}
	if err != nil || bundle == nil {
		return nil, "", false, parser.InvalidDocument(rawBody, err)
	}
	if err := subscription.ValidateBundleFilters(bundle); err != nil {
		return bundle, "", true, err
	}
	if len(bundle.ProxyProviders) > 0 {
		route := subscription.Route{ProxyPort: proxyPort}
		if grp.ProxyOnly {
			route, err = s.subscriptionRoute(true)
			if err != nil {
				return nil, "", true, err
			}
		}
		route.LookupProvider = s.engine.LookupProvider
		route.FetchProviders(ctx, bundle, grp.UserAgent, grp.SubscriptionUrl)
		s.logSubscriptionRoute("providers", route, len(bundle.ProviderFetchFailures) == 0)
	}
	if verifyBeforeWrite != nil {
		if err := verifyBeforeWrite(); err != nil {
			return bundle, "", true, err
		}
	}
	// Never replace a working group with the subset that happened to
	// download. An initial nodes-only import may still show partial results.
	if len(bundle.ProviderFetchFailures) > 0 && (isRefresh || !nodesOnly || len(bundle.Proxies) == 0) {
		return bundle, "", true, &providerFailure{bundle.Warnings}
	}
	if !nodesOnly {
		bundle.CheckClashTargets()
		if bundle.BlocksFullImport {
			return bundle, "", true, &subscriptionReview{blocked: true, warnings: bundle.Warnings, firstBlock: bundle.FirstBlockingWarning}
		}
	}
	if isRefresh && len(existingProfiles) > 0 && len(bundle.Proxies) == 0 {
		return bundle, "", true, fmt.Errorf("subscription refresh yielded no valid proxy nodes; existing nodes preserved")
	}
	if isRefresh && len(existingProfiles) > 0 {
		if emptyScoped := subscription.EmptyScopedProviderGroups(bundle); len(emptyScoped) > 0 {
			prevHadMembers := make(map[string]bool)
			for _, pg := range s.store.PolicyGroups() {
				if pg.OriginGroupId == grp.ID && len(pg.MemberRefs) > 0 {
					prevHadMembers[pg.Tag] = true
				}
			}
			var lost []string
			for _, tag := range emptyScoped {
				if prevHadMembers[tag] {
					lost = append(lost, tag)
				}
			}
			if len(lost) > 0 {
				return bundle, "", true, fmt.Errorf(
					"policy group(s) %s matched no nodes from declared proxy-provider(s); existing configuration preserved",
					strings.Join(lost, ", "),
				)
			}
		}
	}
	if len(bundle.Proxies) == 0 && grp.ID == 0 {
		return bundle, "", true, fmt.Errorf("no valid proxy nodes found in subscription")
	}
	if len(bundle.Proxies) == 0 && len(bundle.PolicyGroups) == 0 {
		return bundle, "", false, nil
	}
	if err := subscription.ValidateBundleDependenciesContext(ctx, bundle); err != nil {
		return bundle, "", true, err
	}

	if err := bundle.ValidateCompatibility(); err != nil {
		return bundle, "", true, err
	}
	approval := ""
	if !nodesOnly {
		if len(bundle.Hosts) > 0 && marshalHostsJSON(bundle.Hosts) != strings.TrimSpace(grp.HostsJson) {
			bundle.Warnings = append(bundle.Warnings, fmt.Sprintf("静态 DNS 映射发生变化，涉及 %d 个域名。确认后将使用订阅指定的地址。", len(bundle.Hosts)))
		}
		approval, err = s.reviewSubscription(grp, rawBody, bundle, confirmed)
		if err != nil {
			return bundle, "", true, err
		}
	}
	return bundle, approval, true, nil
}
