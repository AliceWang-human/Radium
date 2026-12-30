package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/operation"
)

type action func() (any, error)

func immediate(value any, err error) action {
	return func() (any, error) { return value, err }
}

type operationParams struct {
	ID       string `json:"operationId"`
	Instance string `json:"operationInstance"`
}

// Called by the stream reader, before scheduling the worker. Keep wire-order
// cancellation in streamDispatch, even when a stop overtakes a blocked write.
func (s *Server) scheduleRequest(owner *clientConn, req Request) action {
	switch req.Method {
	case "core/freezeWrites":
		if !s.operations.Freeze(owner) {
			return immediate(nil, operation.ErrBusy)
		}
		return immediate(true, nil)
	case "core/thawWrites":
		s.operations.Release(owner)
		return immediate(true, nil)
	case "operation/list":
		return immediate(map[string]any{"instance": s.instanceID, "items": s.operations.List(), "busy": s.operations.Busy()}, nil)
	case "operation/get", "operation/cancel", "operation/ack":
		var p operationParams
		if json.Unmarshal(req.Params, &p) != nil || p.Instance != s.instanceID || !operation.ValidID(p.ID) {
			return immediate(nil, operation.ErrUnknown)
		}
		return immediate(s.operations.Get(p.ID, req.Method == "operation/cancel", req.Method == "operation/ack"))
	// Statistics is a read. Sampling and the final stop settlement share
	// trafficMu. The desktop can retire this poll while freezing all writes.
	case "traffic/stats", "state/get", "ping", "core/stop", "urltest/cancel", "privilege/status", "logs/recent", "policy/list", "policy/runtimeGroups", "ruleset/list", "connections/list", "tailscale/status":
		return s.streamDispatch(req)
	case "ruleset/updateAll", "sync/push", "subscription/refreshAll", "backup/import", "sync/pull":
		var p operationParams
		if len(req.Params) > 0 && json.Unmarshal(req.Params, &p) != nil {
			return immediate(nil, operation.ErrInvalid)
		}
		if p.ID != "" {
			if p.Instance != s.instanceID {
				return immediate(nil, operation.ErrUnknown)
			}
			var budget time.Duration
			switch req.Method {
			case "ruleset/updateAll":
				budget = 90 * time.Second
			case "backup/import", "sync/pull":
				budget = 90 * time.Second
			case "sync/push":
				budget = 35 * time.Second
			}
			ticket, err := s.operations.Begin(req.Method, p.ID, req.Params, budget)
			if err != nil {
				return immediate(nil, err)
			}
			return func() (any, error) {
				ctx := ticket.Context()
				result, err := s.dispatchWithContext(ctx, req.Method, req.Params)
				summary, code := operationResult(result, err)
				ticket.Finish(summary, code)
				return result, err
			}
		}
	}
	// Legacy callers receive the original reply shape, but still participate
	// in update/handoff admission.
	if !s.operations.Enter() {
		return immediate(nil, operation.ErrBusy)
	}
	dispatch := s.clientDispatch(owner, req)
	if spec, ok := writeSchemas[req.Method]; ok {
		dispatch = spec.action(req.Params, dispatch)
	}
	// Each of these reads was bound to the current Mac stop generation
	// in streamDispatch. Do not wait for a network timeout to authorize Stop.
	if model.IsMacRelease() {
		switch req.Method {
		case "egress/inspect", "urltest/batch", "policy/testGroup", "tailscale/ping":
			s.operations.Leave()
			return dispatch
		}
	}
	return func() (any, error) { defer s.operations.Leave(); return dispatch() }
}

// Never cache the StateSnapshot, source configuration or raw error string.
func operationResult(result any, err error) (json.RawMessage, string) {
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, "operation_cancelled"
		}
		if errors.Is(err, errUploadReceipt) {
			return nil, errUploadReceipt.Error()
		}
		return nil, publicProblem(err).Code
	}
	if _, ok := result.(model.StateSnapshot); ok {
		return json.RawMessage(`{"ok":true}`), ""
	}
	if data, ok := result.(map[string]any); ok {
		summary := make(map[string]any)
		for _, key := range []string{"updatedGroups", "totalNodes", "results", "ok", "conflict", "missing", "token", "groupCount", "profileCount", "ruleCount", "localGroups", "localProfiles", "localRules", "updatedAtMs", "encrypted", "reconciled"} {
			if v, exists := data[key]; exists {
				if results, ok := v.([]refreshGroupResult); ok {
					clean := append([]refreshGroupResult{}, results...)
					for i := range clean {
						clean[i].Warnings = nil
					}
					v = clean
				}
				summary[key] = v
			}
		}
		result = summary
	}
	raw, e := json.Marshal(result)
	if e != nil {
		return nil, "operation_outcome_unknown"
	}
	return raw, ""
}
