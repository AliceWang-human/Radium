package rpc

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func (s *Server) routesCommands(probeCtx context.Context, method string, rawParams json.RawMessage) (any, error) {
	switch method {
	case "rule/save":
		var p ruleEdit
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := s.applyStagedRuntimeMutation("routing rule save", func(staged *store.Store) (bool, error) {
			return s.stageRuleEdit(staged, p)
		}); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "rule/delete":
		var p struct {
			RuleID int64 `json:"ruleId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := s.applyStagedRuntimeMutation("routing rule delete", func(staged *store.Store) (bool, error) {
			return true, staged.DeleteRule(p.RuleID)
		}); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "config/undo":
		var p struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		s.opMu.Lock()
		u := s.undo
		if u == nil || p.Token != fmt.Sprintf("%s/%d/%s", s.instanceID, u.Revision, u.Kind) {
			s.opMu.Unlock()
			return nil, store.ErrStagedRevisionConflict
		}
		err := s.applyStagedRuntimeMutationLocked("undo", func(v *store.Store) (bool, error) { return true, v.RestoreUndo(u) })
		if err == nil {
			s.undo = nil
		}
		s.opMu.Unlock()
		if err != nil {
			return nil, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "rule/resetDefaults":
		var p struct {
			ProfileID string  `json:"profileId"`
			Revision  *uint64 `json:"revision"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		targetID := strings.TrimSpace(p.ProfileID)
		if targetID == "" {
			return nil, fmt.Errorf("profileId is required to reset routing rules")
		}
		var undo *store.Undo
		s.opMu.Lock()
		err := s.applyStagedRuntimeMutationLocked("routing rule reset", func(v *store.Store) (bool, error) {
			if p.Revision != nil && v.StageRevision() != *p.Revision {
				return false, store.ErrStagedRevisionConflict
			}
			undo = v.UndoFor("rules")
			_, err := v.ResetDefaultRules(targetID)
			return true, err
		})
		if err == nil {
			s.undo = undo
		}
		s.opMu.Unlock()
		if err != nil {
			return nil, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "routingProfile/save":
		var p struct {
			Profile          model.RoutingProfile `json:"profile"`
			SeedDefaultRules bool                 `json:"seedDefaultRules"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		var saved model.RoutingProfile
		if err := s.applyStagedRuntimeMutation("routing profile save", func(staged *store.Store) (bool, error) {
			var err error
			saved, err = staged.SaveRoutingProfile(p.Profile, p.SeedDefaultRules)
			return true, err
		}); err != nil {
			return nil, err
		}
		return map[string]any{"profile": saved, "state": s.stateSnapshot()}, nil

	case "routingProfile/duplicate":
		var p struct {
			SourceID string `json:"sourceId"`
			Name     string `json:"name"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		created, err := s.store.DuplicateRoutingProfile(p.SourceID, p.Name)
		if err != nil {
			return nil, err
		}
		return map[string]any{"profile": created, "state": s.stateSnapshot()}, nil

	case "routingProfile/delete":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := s.applyStagedRuntimeMutation("routing profile delete", func(staged *store.Store) (bool, error) {
			return true, staged.DeleteRoutingProfile(p.ID)
		}); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "routingProfile/select":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		target := strings.TrimSpace(p.ID)
		if target == "" {
			target = model.DefaultRoutingProfileID
		}
		if err := s.applyStagedRuntimeMutation("routing profile switch", func(staged *store.Store) (bool, error) {
			_, err := staged.UpdateSettings(func(cur *model.AppSettings) {
				cur.ActiveRoutingProfileID = target
			})
			return true, err
		}); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	}
	return unknownCommand(method)
}
