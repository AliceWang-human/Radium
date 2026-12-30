package rpc

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

type activeURLTest struct {
	id     uint64
	cancel context.CancelFunc
}

type urlTestRequest struct {
	run        string
	ProfileIDs []int64 `json:"profileIds"`
	ProbeID    uint64  `json:"probeId"`
}

// Report only eligible unfinished probes as retryable. A skipped ID has no
// usable target and a per-node failure already has a completed measurement.
func (req urlTestRequest) summary(eligible map[int64]bool, results map[int64]int, deadline bool) map[string]any {
	succeeded, failed, skipped, incomplete := []int64{}, []int64{}, []int64{}, []int64{}
	seen := make(map[int64]bool, len(req.ProfileIDs))
	for _, id := range req.ProfileIDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		ms, done := results[id]
		switch {
		case !eligible[id]:
			skipped = append(skipped, id)
		case !done:
			incomplete = append(incomplete, id)
		case ms > 0:
			succeeded = append(succeeded, id)
		default:
			failed = append(failed, id)
		}
	}
	return map[string]any{
		"run": req.run, "total": len(seen), "tested": len(succeeded) + len(failed),
		"succeeded": succeeded, "failed": failed, "skipped": skipped,
		"incomplete": incomplete, "results": results, "deadlineExceeded": deadline,
	}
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

func (s *Server) newMeasurement(ids []int64) string {
	s.measurementMu.Lock()
	defer s.measurementMu.Unlock()
	run := fmt.Sprintf("%s-%d", s.instanceID, s.probeCounter.Add(1))
	s.store.BeginProbe(ids, run)
	return run
}

func (s *Server) publishMeasurement(target model.ProxyProfile, ms int, run string, probeID uint64, detail string, settings model.AppSettings, timing model.ProbeTiming) bool {
	s.measurementMu.Lock()
	defer s.measurementMu.Unlock()
	reason := "failed"
	if strings.HasPrefix(detail, "configuration:") {
		reason = "configuration"
	} else if strings.HasSuffix(detail, ": timeout") {
		reason = "timeout"
	}
	measured, ok := s.store.RecordTimedProbe(target, ms, run, reason, timing)
	if !ok {
		return false
	}
	s.setProbeDelay(target.ID, ms, settings)
	s.broadcast("event/urlTestResult", map[string]any{"probeId": probeID, "profileId": target.ID, "latencyMs": ms, "measurement": measured, "error": detail})
	return true
}

func (s *Server) prepareURLTest(parent context.Context, req urlTestRequest) func() (any, error) {
	req.run = s.newMeasurement(req.ProfileIDs)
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
			result, err = map[string]any{"cancelled": true, "run": req.run}, nil
		}
		if summary, ok := result.(map[string]any); ok && err == nil {
			summary["deltas"] = s.store.ProbeDeltas(req.run)
			summary["probeId"] = req.ProbeID
			summary["instance"] = s.instanceID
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
