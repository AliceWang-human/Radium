package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

func (s *Server) policiesCommands(probeCtx context.Context, method string, rawParams json.RawMessage) (any, error) {
	switch method {
	case "policy/list":
		return map[string]any{
			"policyGroups":  s.store.PolicyGroups(),
			"runtimeGroups": s.engine.OutboundGroups(),
		}, nil

	case "policy/runtimeGroups":
		return s.engine.OutboundGroups(), nil

	case "policy/save":
		var p struct {
			Group    model.PolicyGroup   `json:"group"`
			Bindings []store.RuleBinding `json:"bindings"`
			Revision *uint64             `json:"revision"`
			Enable   bool                `json:"enable"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		var saved model.PolicyGroup
		if err := s.applyStagedRuntimeMutation("policy group save", func(staged *store.Store) (bool, error) {
			var err error
			if p.Revision != nil && *p.Revision != staged.StageRevision() {
				return false, store.ErrStagedRevisionConflict
			}
			saved, err = staged.SavePolicyGroup(p.Group)
			if err != nil {
				return false, err
			}
			if err := staged.BindPolicyRules(saved, p.Bindings); err != nil {
				return false, err
			}
			if p.Enable {
				if _, err := staged.UpdateSettings(func(st *model.AppSettings) { st.PolicyGroupsEnabled = true }); err != nil {
					return false, err
				}
			}
			// Use the same selection checks as a cold start before publishing an edit.
			if err := s.repairPolicySelections(staged, saved.OriginGroupId, nil); err != nil {
				return false, err
			}
			for _, group := range staged.PolicyGroups() {
				if group.ID == saved.ID {
					saved = group
					break
				}
			}
			return staged.Settings().PolicyGroupsEnabled || len(p.Bindings) > 0, nil
		}); err != nil {
			snap := s.stateSnapshot()
			s.broadcast("event/stateSync", snap)
			return map[string]any{"group": saved, "state": snap}, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{"group": saved, "state": snap}, nil

	case "policy/delete":
		var p struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		var undo *store.Undo
		s.opMu.Lock()
		err := s.applyStagedRuntimeMutationLocked("policy group delete", func(staged *store.Store) (bool, error) {
			enabled := staged.Settings().PolicyGroupsEnabled
			if err := staged.DeletePolicyGroup(p.ID); err != nil {
				return false, err
			}
			undo = staged.UndoFor("policies")
			// Removing the final group disables policy mode. The old runtime
			// still needs to be reloaded in that case.
			return enabled, s.repairPolicySelections(staged, 0, nil)
		})
		if err == nil {
			s.undo = undo
		}
		s.opMu.Unlock()
		if err != nil {
			snap := s.stateSnapshot()
			s.broadcast("event/stateSync", snap)
			return snap, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "policy/reorder":
		var p struct {
			IDs []int64 `json:"ids"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := s.applyStagedRuntimeMutation("policy group reorder", func(staged *store.Store) (bool, error) {
			if err := staged.ReorderPolicyGroups(p.IDs); err != nil {
				return false, err
			}
			return staged.Settings().PolicyGroupsEnabled, s.repairPolicySelections(staged, 0, nil)
		}); err != nil {
			snap := s.stateSnapshot()
			s.broadcast("event/stateSync", snap)
			return snap, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "policy/applyTemplate":
		var p struct {
			Language      string  `json:"language"`
			Revision      *uint64 `json:"revision"`
			OriginGroupID int64   `json:"originGroupId"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil || p.OriginGroupID != 0 {
			return nil, errors.New("global policy template only")
		}
		err := s.applyPolicyTemplate(strings.TrimSpace(p.Language), p.Revision)
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, err

	case "policy/testGroup":
		var p struct {
			ProbeID   uint64 `json:"probeId"`
			GroupTag  string `json:"groupTag"`
			TimeoutMs int    `json:"timeoutMs"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		st := s.store.Settings()
		timeoutMs := p.TimeoutMs
		if timeoutMs <= 0 {
			timeoutMs = 5000
		}
		conc := st.UrlTestConcurrency
		if conc <= 0 {
			conc = 24
		}
		if conc > 64 {
			conc = 64
		}
		ctx, cancel := context.WithTimeout(probeCtx, 75*time.Second)
		defer cancel()
		var dirty int32
		leaves := map[int64]model.ProxyProfile{}
		for _, node := range s.store.Profiles() {
			leaves[node.ID] = node
		}
		ids := []int64{}
		connected := map[string][]string{}
		for _, g := range s.engine.OutboundGroups() {
			connected[g.Tag] = g.All
		}
		visited := map[string]bool{}
		var collect func(string)
		collect = func(tag string) {
			if visited[tag] {
				return
			}
			visited[tag] = true
			if id, ok := topology.ParseProfileIDFromTag(tag); ok {
				ids = append(ids, id)
				return
			}
			for _, m := range connected[tag] {
				collect(m)
			}
		}
		collect(strings.TrimSpace(p.GroupTag))
		run := s.newMeasurement(ids)
		delays, err := s.engine.TestOutboundGroupStream(ctx, strings.TrimSpace(p.GroupTag), st.UrlTestUrl, timeoutMs, conc, func(tag string, ms int) {
			if probeCtx.Err() != nil {
				return
			}
			if pid, ok := topology.ParseProfileIDFromTag(tag); ok {
				if s.publishMeasurement(leaves[pid], ms, run, p.ProbeID, "", st, model.ProbeTiming{}) {
					atomic.StoreInt32(&dirty, 1)
				}
			}
		})
		if atomic.LoadInt32(&dirty) != 0 {
			_ = s.store.Flush()
		}
		if err != nil {
			return nil, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{
			"delays":        delays,
			"runtimeGroups": snap.RuntimeGroups,
			"state":         snap,
		}, nil

	}
	return unknownCommand(method)
}
