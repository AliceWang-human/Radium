package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func (s *Server) nodesCommands(probeCtx context.Context, method string, rawParams json.RawMessage) (any, error) {
	switch method {
	case "profile/save":
		var p model.ProxyProfile
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		// Validate advanced WireGuard profiles even while disconnected. The
		// editor exposes only the primary peer, but saves the entire tunnel.
		if p.Config.Protocol == model.ProtocolWireGuard && (len(p.Config.WgAdditionalPeers) > 0 || len(p.Config.WgAllowedIPs) > 0) {
			probe, err := config.BuildUrlTestConfig(p.Config, model.AppSettings{})
			if err != nil || s.engine.CheckConfig(probe) != nil {
				return nil, fmt.Errorf("invalid WireGuard peer configuration")
			}
		}
		var saved model.ProxyProfile
		if err := s.applyStagedRuntimeMutation("profile save", func(staged *store.Store) (bool, error) {
			input := p
			if input.ID <= 0 {
				dest, err := staged.ManualTarget(input.GroupID, "")
				if err != nil {
					return false, err
				}
				input.GroupID = dest
			}
			candidate, err := staged.SaveProfile(input)
			if err != nil {
				return false, err
			}
			st := staged.Settings()
			// Check against the same revision that will be committed, including
			// each retry if a simultaneous mode change invalidates the draft.
			if err := s.validateCustomProfile(candidate, st); err != nil {
				return false, err
			}
			saved = candidate
			if st.PolicyGroupsEnabled && len(staged.Profiles()) > 0 {
				strict := s.state == model.StateRunning && s.engine.IsRunning()
				if err := s.repairDanglingSelectorsForGroup(staged, s.activeRoutingGroupIDFromStore(staged, st), nil, strict); err != nil {
					return false, err
				}
			}
			return st.SelectedProfileId == saved.ID || st.PolicyGroupsEnabled, nil
		}); err != nil {
			snap := s.stateSnapshot()
			s.broadcast("event/stateSync", snap)
			return map[string]any{"profile": saved, "state": snap}, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{"profile": saved, "state": snap}, nil

	case "profile/delete":
		var p struct {
			ProfileID int64 `json:"profileId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		s.opMu.Lock()
		curSt := s.store.Settings()
		wasActive := curSt.SelectedProfileId == p.ProfileID || s.activeProfileID == p.ProfileID
		var undo *store.Undo
		delErr := s.applyMutationLocked("profile delete", true, func(staged *store.Store) (bool, error) {
			if err := staged.DeleteProfile(p.ProfileID); err != nil {
				return false, err
			}
			undo = staged.UndoFor("profile")
			if len(staged.Profiles()) == 0 {
				return false, nil
			}
			if err := s.repairPolicySelections(staged, 0, nil); err != nil {
				return false, err
			}
			return wasActive || staged.Settings().PolicyGroupsEnabled, nil
		})
		if delErr == nil {
			s.undo = undo
		}
		s.opMu.Unlock()
		if delErr != nil {
			return nil, delErr
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "profiles/clearLatencies":
		groupID, err := s.parseScopedGroupParam(rawParams)
		if err != nil {
			return nil, err
		}
		if err := s.store.ClearGroupLatencies(groupID); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "profiles/resetTraffic":
		if len(rawParams) > 0 {
			var params map[string]json.RawMessage
			if err := json.Unmarshal(rawParams, &params); err != nil || params == nil || len(params) != 0 {
				return nil, errors.New("unexpected profile traffic reset scope")
			}
		}
		if err := s.resetTrafficAll(false, true); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "profiles/deleteTimedOut":
		var p struct {
			IDs      []int64 `json:"profileIds"`
			Run      string  `json:"run"`
			Revision *uint64 `json:"revision"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		groupID, err := s.parseScopedGroupParam(rawParams)
		if err != nil {
			return nil, err
		}
		if groupID == 0 && p.Revision == nil {
			return nil, store.ErrStagedRevisionConflict
		}
		var removed int
		var undo *store.Undo
		s.opMu.Lock()
		delErr := s.applyMutationLocked("delete timed out profiles", true, func(staged *store.Store) (bool, error) {
			prevSel := staged.Settings().SelectedProfileId
			var err error
			if p.Revision != nil && staged.StageRevision() != *p.Revision {
				return false, store.ErrStagedRevisionConflict
			}
			removed, err = staged.DeleteTimedOutProfiles(groupID, p.IDs, p.Run)
			if err == nil {
				undo = staged.UndoFor("timeouts")
			}
			if err != nil {
				return false, err
			}
			if removed == 0 {
				return false, nil
			}
			if len(staged.Profiles()) == 0 {
				return false, nil
			}
			if err := s.repairPolicySelections(staged, 0, nil); err != nil {
				return false, err
			}
			return staged.Settings().SelectedProfileId != prevSel || staged.Settings().PolicyGroupsEnabled, nil
		})
		if delErr == nil {
			s.undo = undo
		}
		s.opMu.Unlock()
		if delErr != nil {
			return nil, delErr
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{"removed": removed, "state": snap}, nil

	case "profiles/deduplicate":
		targetGroupID, err := s.parseScopedGroupParam(rawParams)
		if err != nil {
			return nil, err
		}
		var removed int
		s.opMu.Lock()
		dedupErr := s.applyStagedRuntimeMutationLocked("deduplicate profiles", func(staged *store.Store) (bool, error) {
			prevSel := staged.Settings().SelectedProfileId
			var changedRuntime bool
			var err error
			removed, _, changedRuntime, err = staged.DeduplicateProfiles(targetGroupID)
			if err != nil {
				return false, err
			}
			if removed == 0 {
				return false, errNoMutation
			}
			if err := s.repairPolicySelections(staged, 0, nil); err != nil {
				return false, err
			}
			return changedRuntime || staged.Settings().SelectedProfileId != prevSel || staged.Settings().PolicyGroupsEnabled, nil
		})
		s.opMu.Unlock()
		if dedupErr != nil {
			return nil, dedupErr
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{"removed": removed, "state": snap}, nil

	case "profiles/exportLinks":
		targetGroupID, err := s.parseScopedGroupParam(rawParams)
		if err != nil {
			return nil, err
		}
		all := s.store.Profiles()
		filtered := make([]model.ProxyProfile, 0, len(all))
		for _, prof := range all {
			if targetGroupID <= 0 || prof.GroupID == targetGroupID {
				filtered = append(filtered, prof)
			}
		}
		sort.SliceStable(filtered, func(i, j int) bool {
			if filtered[i].GroupID != filtered[j].GroupID {
				return filtered[i].GroupID < filtered[j].GroupID
			}
			if filtered[i].OrderIndex != filtered[j].OrderIndex {
				return filtered[i].OrderIndex < filtered[j].OrderIndex
			}
			return filtered[i].ID < filtered[j].ID
		})
		links, exported, skipped, fields := parser.GroupShareDetails(filtered)
		return map[string]any{
			"links":    links,
			"exported": exported,
			"skipped":  skipped, "fields": fields,
		}, nil

	case "profile/exportLink":
		var p struct {
			Explain   bool  `json:"explain"`
			ProfileID int64 `json:"profileId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		prof, ok := s.store.GetProfile(p.ProfileID)
		if !ok {
			return nil, fmt.Errorf("profile not found")
		}
		link, fields := parser.ShareLinkDetails(prof.Name, prof.Config)
		if p.Explain && len(fields) > 0 {
			return map[string]any{"link": "", "fields": fields}, nil
		}
		if strings.TrimSpace(link) == "" {
			return nil, fmt.Errorf("this node cannot be exported as a portable share link")
		}
		return map[string]any{"link": link}, nil

	case "group/save", "group/edit":
		return s.saveGroup(method, rawParams)

	case "group/delete":
		var p struct {
			GroupID      int64   `json:"groupId"`
			Revision     *uint64 `json:"revision"`
			BaseRevision string  `json:"baseRevision"`
			Confirmed    bool    `json:"confirmed"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if !p.Confirmed || p.GroupID <= 0 || p.Revision == nil || p.BaseRevision == "" {
			return nil, errInvalidGroupEdit
		}
		var undo *store.Undo
		s.opMu.Lock()
		delErr := s.applyMutationLocked("group delete", true, func(staged *store.Store) (bool, error) {
			group, found := staged.GetGroup(p.GroupID)
			if !found || *p.Revision != staged.StageRevision() || groupEditRevision(s.instanceID, group) != p.BaseRevision {
				return false, store.ErrStagedRevisionConflict
			}
			prevActiveGrp := s.activeRoutingGroupIDFromStore(staged, staged.Settings())
			if err := staged.DeleteGroup(p.GroupID); err != nil {
				return false, err
			}
			undo = staged.UndoFor("group")
			if len(staged.Profiles()) == 0 {
				return false, nil
			}
			if err := s.repairPolicySelections(staged, 0, nil); err != nil {
				return false, err
			}
			return prevActiveGrp == p.GroupID || staged.Settings().PolicyGroupsEnabled, nil
		})
		if delErr == nil {
			s.undo = undo
		}
		s.opMu.Unlock()
		if delErr != nil {
			return nil, delErr
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	}
	return unknownCommand(method)
}
