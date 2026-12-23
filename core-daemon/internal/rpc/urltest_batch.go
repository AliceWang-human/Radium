package rpc

import (
	"context"
	"encoding/json"
	"runtime"
)

type activeURLTest struct {
	id     uint64
	cancel context.CancelFunc
}

type urlTestRequest struct {
	ProfileIDs []int64 `json:"profileIds"`
	ProbeID    uint64  `json:"probeId"`
}

// Register before scheduling the worker. A subsequent cancel must also cover
// a queued request, profile resolution, config compilation and the fast path.
func (s *Server) queueURLTest(parent context.Context, raw json.RawMessage) func() (any, error) {
	var req urlTestRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return func() (any, error) { return nil, err }
	}
	return s.prepareURLTest(parent, req)
}

func (s *Server) prepareURLTest(parent context.Context, req urlTestRequest) func() (any, error) {
	ctx := parent
	var batch *activeURLTest
	if len(req.ProfileIDs) > 1 {
		s.urlTestMu.Lock()
		if parent.Err() == nil {
			batch = &activeURLTest{id: req.ProbeID}
			ctx, batch.cancel = context.WithCancel(parent)
			if prev := s.urlTestBatch; prev != nil {
				prev.cancel()
			}
			s.urlTestBatch = batch
		}
		s.urlTestMu.Unlock()
	}
	return func() (any, error) {
		if batch != nil {
			defer func() {
				s.urlTestMu.Lock()
				if s.urlTestBatch == batch {
					s.urlTestBatch = nil
				}
				s.urlTestMu.Unlock()
				batch.cancel()
			}()
		}
		var result any
		var err error
		if ctx.Err() == nil {
			result, err = s.runUrlTestBatchWithContext(ctx, req)
		}
		if parent.Err() != nil {
			if runtime.GOOS == "darwin" {
				return nil, errMacProbeCancelled
			}
			return nil, parent.Err()
		}
		if ctx.Err() != nil {
			return map[string]any{"cancelled": true}, nil
		}
		return result, err
	}
}

// Apply the intent in wire order too. A delayed cancel from a renderer must
// never stop a newer batch. Older clients omit the ID to stop the current one.
func (s *Server) cancelURLTest(raw json.RawMessage) (any, error) {
	var req struct {
		ProbeID *uint64 `json:"probeId"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
	}
	s.urlTestMu.Lock()
	defer s.urlTestMu.Unlock()
	batch := s.urlTestBatch
	matched := batch != nil && (req.ProbeID == nil || batch.id == *req.ProbeID)
	if matched {
		batch.cancel()
		s.urlTestBatch = nil
	}
	return map[string]any{"ok": true, "cancelled": matched}, nil
}
