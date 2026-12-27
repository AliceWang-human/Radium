package rpc

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

// findPrimarySelector resolves the compiled primary policy group (matching topology.Compile's
// first group in (OrderIndex, ID) order, NEVER skipping hidden groups) and returns it only if
// it is a selector. When runningPrimaryTag is known, it matches that exact tag.
func findPrimarySelector(effectivePGs []model.PolicyGroup, runningPrimaryTag string) *model.PolicyGroup {
	if len(effectivePGs) == 0 {
		return nil
	}
	var primary *model.PolicyGroup
	if runningPrimaryTag != "" {
		for i := range effectivePGs {
			if effectivePGs[i].Tag == runningPrimaryTag {
				primary = &effectivePGs[i]
				break
			}
		}
	} else {
		primary = &effectivePGs[0]
		for i := 1; i < len(effectivePGs); i++ {
			if effectivePGs[i].OrderIndex < primary.OrderIndex ||
				(effectivePGs[i].OrderIndex == primary.OrderIndex && effectivePGs[i].ID < primary.ID) {
				primary = &effectivePGs[i]
			}
		}
	}
	if primary == nil || !strings.EqualFold(primary.Type, "selector") {
		return nil
	}
	return primary
}

func parsePolicyNodeSelectionID(ref string) (int64, bool) {
	trimmed := strings.TrimSpace(ref)
	if strings.HasPrefix(trimmed, "node:") {
		id, err := strconv.ParseInt(strings.TrimPrefix(trimmed, "node:"), 10, 64)
		return id, err == nil && id > 0
	}
	return topology.ParseProfileIDFromTag(trimmed)
}

// repairPolicySelections resolves shared selectors in the active subscription's
// scope only. A background subscription can also own private FULL_CONFIG groups.
func (s *Server) repairPolicySelections(staged *store.Store, ownerID int64, lostSelections map[string]string) error {
	activeID := s.activeRoutingGroupIDFromStore(staged, staged.Settings())
	if ownerID > 0 && ownerID != activeID {
		if _, owned := staged.EffectivePolicyGroupsForSub(ownerID); owned {
			if err := s.repairDanglingSelectorsForGroup(staged, ownerID, lostSelections, true); err != nil {
				return err
			}
		}
		lostSelections = nil
	}
	return s.repairDanglingSelectorsForGroup(staged, activeID, lostSelections, true)
}

// repairDanglingSelectorsForGroup inspects the compiled selector topology for targetGroupID and
// repairs any selector whose explicitly persisted node:<id> (or lostSelections entry from a
// FULL_CONFIG refresh) is no longer a compiled member of that selector. Explicit "direct",
// "block", "pg:*" auto groups, initial empty selections, and still-valid node selections are
// preserved verbatim. When strict is true and a selector on an active routing chain (primary,
// final, or any enabled routing rule target, transitively through selected sub-groups) has no
// remaining selectable proxy node, an error is returned instead of silently falling back to direct.
func (s *Server) repairDanglingSelectorsForGroup(
	staged *store.Store,
	targetGroupID int64,
	lostSelections map[string]string,
	strict bool,
) error {
	st := staged.Settings()
	if len(staged.Profiles()) == 0 || (!st.PolicyGroupsEnabled && len(lostSelections) == 0) {
		return nil
	}
	effectivePGs, _ := staged.EffectivePolicyGroupsForSub(targetGroupID)
	if len(effectivePGs) == 0 {
		return nil
	}
	snap, err := config.CompilePolicyGroupTopology(
		st.SelectedProfileId,
		targetGroupID,
		staged.Profiles(),
		effectivePGs,
		staged.AllEffectivePolicyGroups(),
		st,
	)
	if err != nil {
		return err
	}
	primaryTag := snap.PrimaryTag
	groupTypes := snap.GroupTypes
	groupMembers := snap.GroupMembers

	activeGroupID := s.activeRoutingGroupIDFromStore(staged, st)
	syncGlobalSelection := targetGroupID == activeGroupID
	rules, defaultFinal := staged.EffectiveRoutingForGroup(targetGroupID, true, st.ActiveRoutingProfileID)
	protected := computeProtectedPolicyGroups(primaryTag, snap.FinalOutbound, defaultFinal, effectivePGs, rules, groupTypes, groupMembers)

	// Process the primary selector first (so any SelectedProfileId sync feeds child selectors),
	// then repair any secondary/nested selectors that also point at a deleted/lost node.
	ordered := make([]*model.PolicyGroup, 0, len(effectivePGs))
	for i := range effectivePGs {
		if effectivePGs[i].Tag == primaryTag {
			ordered = append(ordered, &effectivePGs[i])
			break
		}
	}
	for i := range effectivePGs {
		if effectivePGs[i].Tag != primaryTag {
			ordered = append(ordered, &effectivePGs[i])
		}
	}

	for _, pg := range ordered {
		if !strings.EqualFold(groupTypes[pg.Tag], topology.GroupTypeSelector) ||
			!strings.EqualFold(pg.Type, "selector") {
			continue
		}
		oldNodeID, wasNodeRef := parsePolicyNodeSelectionID(pg.Selected)
		previous, isLost := lostSelections[pg.Tag]
		if !wasNodeRef && !isLost {
			continue
		}
		members := groupMembers[pg.Tag]
		if wasNodeRef && !isLost && containsString(members, topology.NodeTag(oldNodeID)) {
			continue
		}

		curSt := staged.Settings()
		var replacementID int64
		if curSt.SelectedProfileId > 0 && containsString(members, topology.NodeTag(curSt.SelectedProfileId)) {
			if _, ok := staged.GetProfile(curSt.SelectedProfileId); ok {
				replacementID = curSt.SelectedProfileId
			}
		}
		if replacementID <= 0 {
			for _, m := range members {
				if pid, ok := topology.ParseProfileIDFromTag(m); ok {
					if prof, exists := staged.GetProfile(pid); exists {
						replacementID = prof.ID
						if pg.Tag == primaryTag && syncGlobalSelection {
							if _, err := staged.UpdateSettings(func(cur *model.AppSettings) {
								cur.SelectedProfileId = prof.ID
								cur.SelectedGroupId = prof.GroupID
								if cur.LastProfileByGroup == nil {
									cur.LastProfileByGroup = map[int64]int64{}
								}
								cur.LastProfileByGroup[prof.GroupID] = prof.ID
							}); err != nil {
								return err
							}
						}
						break
					}
				}
			}
		}
		if replacementID <= 0 {
			if strict && protected[pg.Tag] {
				return fmt.Errorf("no selectable proxy node remains in policy group %q", pg.Tag)
			}
			// Keep the original node intent on idle groups. Clearing it would
			// make a later activation indistinguishable from a first import.
			if isLost {
				if err := staged.UpdatePolicyGroupSelectionForOrigin(pg.Tag, previous, pg.OriginGroupId); err != nil {
					return err
				}
			}
			continue
		}
		if err := staged.UpdatePolicyGroupSelectionForOrigin(pg.Tag, fmt.Sprintf("node:%d", replacementID), pg.OriginGroupId); err != nil {
			return err
		}
	}
	return nil
}

// computeProtectedPolicyGroups returns the transitive set of policy group tags reachable from
// the compiled primary group, final outbound, default routing final, and enabled routing rules.
func computeProtectedPolicyGroups(
	primaryTag string,
	finalOutbound string,
	defaultFinal string,
	effectivePGs []model.PolicyGroup,
	rules []model.RoutingRule,
	groupTypes map[string]string,
	groupMembers map[string][]string,
) map[string]bool {
	protected := make(map[string]bool)
	pgByTag := make(map[string]model.PolicyGroup, len(effectivePGs))
	for _, pg := range effectivePGs {
		pgByTag[pg.Tag] = pg
	}
	queue := make([]string, 0, 8)
	enqueueRef := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		if strings.HasPrefix(trimmed, "pg:") {
			trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "pg:"))
		}
		if _, ok := groupTypes[trimmed]; ok && !protected[trimmed] {
			queue = append(queue, trimmed)
		}
	}
	enqueueRef(primaryTag)
	enqueueRef(finalOutbound)
	enqueueRef(defaultFinal)
	for _, r := range rules {
		if r.Enabled {
			enqueueRef(r.Outbound)
		}
	}
	for len(queue) > 0 {
		tag := queue[0]
		queue = queue[1:]
		if protected[tag] {
			continue
		}
		protected[tag] = true
		members := groupMembers[tag]
		if strings.EqualFold(groupTypes[tag], topology.GroupTypeSelector) {
			pg, ok := pgByTag[tag]
			if !ok {
				continue
			}
			sel := strings.TrimSpace(pg.Selected)
			if sel == "" {
				if len(members) > 0 {
					enqueueRef(members[0])
				}
				continue
			}
			target := sel
			if strings.HasPrefix(target, "pg:") {
				target = strings.TrimSpace(strings.TrimPrefix(target, "pg:"))
			}
			if _, isGroup := groupTypes[target]; isGroup && containsString(members, target) {
				enqueueRef(target)
			}
		} else {
			for _, m := range members {
				enqueueRef(m)
			}
		}
	}
	return protected
}

func liveGroupHasMember(groups []model.OutboundGroupSnapshot, groupTag, targetTag string) bool {
	for _, g := range groups {
		if g.Tag != groupTag {
			continue
		}
		for _, m := range g.All {
			if m == targetTag {
				return true
			}
		}
		return false
	}
	return false
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// syncPrimarySelectorToNode uses the shared topology compiler (handling sourceGroupIds=-1,
// explicit source lists, dynamicFilterName regexes, cycle skips, and overrides) to align
// the compiled primary selector with target. When forceSelect is true (explicit profile/select),
// a target excluded from the compiled primary selector is rejected instead of silently falling back.
func syncPrimarySelectorToNode(staged *store.Store, target model.ProxyProfile, forceSelect bool) error {
	st := staged.Settings()
	if !st.PolicyGroupsEnabled || target.ID <= 0 {
		return nil
	}
	effectivePGs, isFullSub := staged.EffectivePolicyGroupsForSub(target.GroupID)
	if len(effectivePGs) == 0 {
		return nil
	}
	primaryTag, groupTypes, groupMembers, err := config.CompilePolicyGroupSnapshot(
		target.ID,
		target.GroupID,
		staged.Profiles(),
		effectivePGs,
		staged.AllEffectivePolicyGroups(),
		st,
	)
	if err != nil {
		return err
	}
	if primaryTag == "" || !strings.EqualFold(groupTypes[primaryTag], topology.GroupTypeSelector) {
		return nil
	}
	nodeTag := topology.NodeTag(target.ID)
	contains := containsString(groupMembers[primaryTag], nodeTag)
	if !contains {
		if forceSelect {
			return fmt.Errorf("node %q is excluded by policy group %q and cannot be selected directly", target.Name, primaryTag)
		}
		return nil
	}
	var primary *model.PolicyGroup
	for i := range effectivePGs {
		if effectivePGs[i].Tag == primaryTag {
			primary = &effectivePGs[i]
			break
		}
	}
	if primary == nil || !strings.EqualFold(primary.Type, "selector") {
		return nil
	}
	if !forceSelect {
		// On group/activate, preserve a FULL_CONFIG subscription's own remembered selection
		// and preserve shared auto-group refs (pg:*) that dynamically track the active subscription.
		if isFullSub {
			return nil
		}
		if strings.HasPrefix(strings.TrimSpace(primary.Selected), "pg:") {
			return nil
		}
	}
	return staged.UpdatePolicyGroupSelectionForOrigin(primary.Tag, fmt.Sprintf("node:%d", target.ID), primary.OriginGroupId)
}

func (s *Server) parseScopedGroupParam(rawParams json.RawMessage) (int64, error) {
	trimmed := strings.TrimSpace(string(rawParams))
	if trimmed == "" || trimmed == "null" {
		return 0, fmt.Errorf("groupId is required")
	}
	var p struct {
		GroupID   *int64 `json:"groupId"`
		AllGroups bool   `json:"allGroups"`
	}
	if err := json.Unmarshal(rawParams, &p); err != nil {
		return 0, fmt.Errorf("invalid groupId parameter: %w", err)
	}
	if p.AllGroups {
		if p.GroupID != nil {
			return 0, fmt.Errorf("groupId and allGroups cannot be combined")
		}
		return 0, nil
	}
	if p.GroupID == nil || *p.GroupID <= 0 {
		return 0, fmt.Errorf("valid positive groupId is required")
	}
	targetID := *p.GroupID
	for _, g := range s.store.Groups() {
		if g.ID == targetID {
			return targetID, nil
		}
	}
	return 0, fmt.Errorf("group %d not found", targetID)
}
