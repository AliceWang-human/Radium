package rpc

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

func (s *Server) selectionCommands(probeCtx context.Context, method string, rawParams json.RawMessage) (any, error) {
	switch method {
	case "profile/select":
		var p struct {
			ProfileID int64 `json:"profileId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}

		// Evaluate active subscription, fast-path eligibility, and staged reload under a SINGLE
		// opMu acquisition so overlapping switch requests never make stale same-group decisions.
		s.opMu.Lock()
		if s.selectionRecovery && s.state == model.StateRunning {
			s.opMu.Unlock()
			return nil, errSelectionRecovery
		}
		selectionVersion := s.store.ConfigRevision()
		curSettings := s.store.Settings()
		if strings.EqualFold(curSettings.OutboundMode, "DIRECT") {
			s.opMu.Unlock()
			return s.stateSnapshot(), nil
		}
		prof, ok := s.store.GetProfile(p.ProfileID)
		if !ok {
			s.opMu.Unlock()
			return nil, fmt.Errorf("profile not found")
		}
		if err := topology.CompatibilityError(prof.Config); err != nil {
			s.opMu.Unlock()
			return nil, fmt.Errorf("incompatible node: %w", err)
		}
		if runtime.GOOS == "darwin" && !curSettings.PolicyGroupsEnabled &&
			curSettings.SelectedProfileId == prof.ID && curSettings.SelectedGroupId == prof.GroupID &&
			(s.state == model.StateStopped || (s.state == model.StateRunning && s.activeProfileID == prof.ID && s.engine.IsRunning())) {
			s.opMu.Unlock()
			return s.stateSnapshot(), nil
		}
		prevGroupID := s.activeRoutingGroupID(curSettings)
		if s.state == model.StateRunning && s.engine.IsRunning() && prof.GroupID == prevGroupID && curSettings.PolicyGroupsEnabled {
			effectivePGs, _ := s.store.EffectivePolicyGroupsForSub(prof.GroupID)
			if primary := findPrimarySelector(effectivePGs, s.engine.PrimaryTag()); primary != nil {
				nodeTag := topology.NodeTag(prof.ID)
				if liveGroupHasMember(s.engine.OutboundGroups(), primary.Tag, nodeTag) {
					err := s.selectLocked(selectionPlan{old: *primary, prior: &curSettings,
						target: nodeTag, ref: fmt.Sprintf("node:%d", prof.ID), revision: selectionVersion,
						profileID: prof.ID, groupID: prof.GroupID})
					if err == nil {
						s.activeProfileID = prof.ID
						s.activeProfile = prof.Name
					}
					s.opMu.Unlock()
					return s.selectionReply(err)
				}
			}
		}

		switchErr := s.applyStagedRuntimeMutationLocked("node switch", func(staged *store.Store) (bool, error) {
			target, exists := staged.GetProfile(p.ProfileID)
			if !exists {
				return false, fmt.Errorf("profile not found")
			}
			if _, err := staged.UpdateSettings(func(st *model.AppSettings) {
				st.SelectedProfileId = target.ID
				st.SelectedGroupId = target.GroupID
				if st.LastProfileByGroup == nil {
					st.LastProfileByGroup = map[int64]int64{}
				}
				st.LastProfileByGroup[target.GroupID] = target.ID
			}); err != nil {
				return false, err
			}
			// Keep the compiled primary selector aligned with the explicitly chosen node across reloads
			// (rejecting selection when the primary selector explicitly filters out target).
			if err := syncPrimarySelectorToNode(staged, target, true); err != nil {
				return false, err
			}
			return true, nil
		})
		s.opMu.Unlock()
		if switchErr != nil {
			snap := s.stateSnapshot()
			s.broadcast("event/stateSync", snap)
			return snap, switchErr
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "group/activate":
		var p struct {
			GroupID int64 `json:"groupId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if strings.EqualFold(s.store.Settings().OutboundMode, "DIRECT") {
			return map[string]any{"ok": false, "directMode": true, "state": s.stateSnapshot()}, nil
		}
		var chosen model.ProxyProfile
		var outboundChanged, found bool
		if err := s.applyStagedRuntimeMutation("group activation", func(staged *store.Store) (bool, error) {
			var err error
			chosen, outboundChanged, found, err = staged.ActivateGroup(p.GroupID)
			if err != nil {
				return false, err
			}
			if !found {
				return false, nil
			}
			if err := topology.CompatibilityError(chosen.Config); err != nil {
				return false, fmt.Errorf("incompatible node: %w", err)
			}
			if outboundChanged {
				if err := syncPrimarySelectorToNode(staged, chosen, false); err != nil {
					return false, err
				}
			}
			return outboundChanged, nil
		}); err != nil {
			snap := s.stateSnapshot()
			s.broadcast("event/stateSync", snap)
			return map[string]any{"ok": false, "profile": chosen, "outboundChanged": false, "state": snap}, err
		}
		if !found {
			return map[string]any{"ok": false, "empty": true, "state": s.stateSnapshot()}, nil
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{"ok": true, "profile": chosen, "outboundChanged": outboundChanged, "state": snap}, nil

	case "policy/select":
		var p struct {
			GroupTag   string `json:"groupTag"`
			TargetTag  string `json:"targetTag"`
			SubGroupID int64  `json:"subGroupId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		p.GroupTag = strings.TrimSpace(p.GroupTag)
		p.TargetTag = strings.TrimSpace(p.TargetTag)
		if p.GroupTag == "" || p.TargetTag == "" {
			return nil, fmt.Errorf("groupTag and targetTag are required")
		}
		persistedRef := p.TargetTag
		if pid, ok := topology.ParseProfileIDFromTag(p.TargetTag); ok {
			persistedRef = fmt.Sprintf("node:%d", pid)
		} else if !strings.EqualFold(p.TargetTag, "direct") && !strings.EqualFold(p.TargetTag, "block") && !strings.HasPrefix(p.TargetTag, "pg:") && !strings.HasPrefix(p.TargetTag, "node:") {
			persistedRef = "pg:" + p.TargetTag
		}

		// Evaluate activeSubID and switchingSub under a SINGLE opMu acquisition so overlapping
		// cross-subscription policy/select requests never misclassify as same-group fast switches.
		s.opMu.Lock()
		if s.selectionRecovery && s.state == model.StateRunning {
			s.opMu.Unlock()
			return nil, errSelectionRecovery
		}
		selectionVersion := s.store.ConfigRevision()
		st := s.store.Settings()
		activeSubID := s.activeRoutingGroupID(st)
		switchingSub := p.SubGroupID > 0 && p.SubGroupID != activeSubID
		targetOrigin := int64(0)
		if p.SubGroupID > 0 {
			if _, isFull := s.store.EffectivePolicyGroupsForSub(p.SubGroupID); isFull {
				targetOrigin = p.SubGroupID
			}
		} else if _, isFull := s.store.EffectivePolicyGroupsForSub(activeSubID); isFull {
			targetOrigin = activeSubID
		}

		if switchingSub {
			switchErr := s.applyStagedRuntimeMutationLocked("policy group switch", func(staged *store.Store) (bool, error) {
				if _, _, found, err := staged.ActivateGroup(p.SubGroupID); err != nil {
					return false, err
				} else if !found {
					return false, fmt.Errorf("selected subscription has no nodes")
				}
				if pid, ok := topology.ParseProfileIDFromTag(p.TargetTag); ok {
					if prof, exists := staged.GetProfile(pid); exists && prof.GroupID == p.SubGroupID {
						if _, err := staged.UpdateSettings(func(cur *model.AppSettings) {
							cur.SelectedProfileId = prof.ID
							cur.SelectedGroupId = prof.GroupID
							if cur.LastProfileByGroup == nil {
								cur.LastProfileByGroup = map[int64]int64{}
							}
							cur.LastProfileByGroup[prof.GroupID] = prof.ID
						}); err != nil {
							return false, err
						}
					}
				}
				effectivePGs, isFull := staged.EffectivePolicyGroupsForSub(p.SubGroupID)
				origin := int64(0)
				if isFull {
					origin = p.SubGroupID
				}
				// Verify the requested targetTag is actually a compiled member of groupTag
				// under the target subscription's policy topology (rejecting excluded/stale targets).
				stagedSettings := staged.Settings()
				if stagedSettings.PolicyGroupsEnabled && len(effectivePGs) > 0 {
					_, _, groupMembers, err := config.CompilePolicyGroupSnapshot(
						stagedSettings.SelectedProfileId,
						p.SubGroupID,
						staged.Profiles(),
						effectivePGs,
						staged.AllEffectivePolicyGroups(),
						stagedSettings,
					)
					if err != nil {
						return false, err
					}
					members, hasGroup := groupMembers[p.GroupTag]
					if !hasGroup || !containsString(members, p.TargetTag) {
						return false, fmt.Errorf("target %q is not a member of policy group %q", p.TargetTag, p.GroupTag)
					}
				}
				if err := staged.UpdatePolicyGroupSelectionForOrigin(p.GroupTag, persistedRef, origin); err != nil {
					return false, err
				}
				return true, nil
			})
			s.opMu.Unlock()
			if switchErr != nil {
				snap := s.stateSnapshot()
				s.broadcast("event/stateSync", snap)
				return snap, switchErr
			}
		} else {
			if s.state == model.StateRunning && s.engine.IsRunning() && !liveGroupHasMember(s.engine.OutboundGroups(), p.GroupTag, p.TargetTag) {
				s.opMu.Unlock()
				return nil, fmt.Errorf("target %q is not a member of policy group %q", p.TargetTag, p.GroupTag)
			}
			var prevSelected model.PolicyGroup
			for _, g := range s.store.PolicyGroups() {
				if g.Tag == p.GroupTag && g.OriginGroupId == targetOrigin {
					prevSelected = g
					break
				}
			}
			err := s.selectLocked(selectionPlan{old: prevSelected, target: p.TargetTag, ref: persistedRef, revision: selectionVersion})
			s.opMu.Unlock()
			return s.selectionReply(err)
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	}
	return unknownCommand(method)
}
