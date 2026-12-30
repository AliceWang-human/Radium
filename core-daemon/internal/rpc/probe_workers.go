package rpc

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

func (s *Server) runUrlTestBatch(profileIDs []int64) (any, error) {
	return s.prepareURLTest(context.Background(), urlTestRequest{ProfileIDs: profileIDs})()
}

// Stateful endpoints and chains must keep their live session, even when
// they are not the selected ordinary proxy.
func preferLiveProbe(p model.ProxyProfile) bool {
	if runtime.GOOS != "darwin" || p.Config.DetourRef != "" {
		return true
	}
	switch p.Config.Protocol {
	case model.ProtocolWireGuard, model.ProtocolOpenConnect, model.ProtocolOpenVPN, model.ProtocolChain:
		return true
	}
	return false
}

func (s *Server) setProbeDelay(id int64, delay int, original model.AppSettings) {
	if !s.engine.IsRunning() {
		return
	}
	tag := topology.NodeTag(id)
	if runtime.GOOS == "darwin" && !original.PolicyGroupsEnabled && original.SelectedProfileId == id && original.OutboundMode != "DIRECT" {
		// A single selected outbound is named proxy. A delayed result must
		// never be published as the delay of a newly selected profile.
		current := s.store.Settings()
		if !current.PolicyGroupsEnabled && current.SelectedProfileId == id && current.OutboundMode != "DIRECT" {
			tag = "proxy"
		}
	}
	s.engine.SetOutboundDelay(tag, delay)
}

func (s *Server) selectedProbe(ctx context.Context, p model.ProxyProfile, settings model.AppSettings, raw, tag string) (*engine.UrlTestBatchResult, bool) {
	if preferLiveProbe(p) || settings.PolicyGroupsEnabled || settings.SelectedProfileId != p.ID ||
		settings.OutboundMode == "DIRECT" || settings.UrlTestUrl == "" || !s.opMu.TryLock() {
		return nil, false
	}
	built, gen := s.activeBuilt, s.runtimeGen
	var measure func(context.Context, string) engine.UrlTestBatchResult
	if s.state == model.StateRunning && s.activeProfileID == p.ID && built != nil && !built.MultiGroupMode &&
		built.PrimaryTag == "proxy" && config.SameProbeOutbound(s.activeConfigJSON, raw, tag) {
		measure = s.engine.SelectedProbe()
	}
	s.opMu.Unlock()
	if measure == nil {
		return nil, false
	}
	result := measure(ctx, settings.UrlTestUrl)
	s.opMu.Lock()
	current := gen == s.runtimeGen && built == s.activeBuilt && s.state == model.StateRunning
	s.opMu.Unlock()
	result.Tag = tag
	return &result, current
}

func (s *Server) runUrlTestBatchWithContext(probeCtx context.Context, req urlTestRequest) (any, error) {
	profileIDs := req.ProfileIDs
	if err := probeCtx.Err(); err != nil {
		return nil, err
	}
	targets := make([]model.ProxyProfile, 0, len(profileIDs))
	eligible := make(map[int64]bool, len(profileIDs))
	byTag := make(map[string]*model.ProxyProfile)
	var tags []string
	byID := s.store.ProbeTargets(profileIDs, req.run)
	for _, id := range profileIDs {
		if err := probeCtx.Err(); err != nil {
			return nil, err
		}
		if eligible[id] {
			continue
		}
		if prof, ok := byID[id]; ok && prof.Config.Protocol != model.ProtocolCustom {
			eligible[id] = true
			targets = append(targets, prof)
			tag := fmt.Sprintf("node-%d", prof.ID)
			byTag[tag] = &targets[len(targets)-1]
			tags = append(tags, tag)
		}
	}
	if len(targets) == 0 {
		return req.summary(eligible, map[int64]int{}, false), nil
	}

	settings := s.store.Settings()
	// Fast path: when testing a single node that is already compiled inside the live running core,
	// probe it directly so HistoryStorage & runtimeGroups refresh immediately with zero temporary box spin-up.
	if len(targets) == 1 && preferLiveProbe(targets[0]) && s.engine.IsRunning() {
		pid := targets[0].ID
		started := time.Now()
		liveTag := topology.NodeTag(pid)
		pCtx, pCancel := context.WithTimeout(probeCtx, 6*time.Second)
		ms, found, testErr := s.engine.TestSingleOutbound(pCtx, liveTag, settings.UrlTestUrl, 5000)
		if !found && !settings.PolicyGroupsEnabled && settings.OutboundMode != "DIRECT" && pid == settings.SelectedProfileId {
			ms, found, testErr = s.engine.TestSingleOutbound(pCtx, "proxy", settings.UrlTestUrl, 5000)
		}
		pCancel()
		if probeCtx.Err() != nil {
			return nil, probeCtx.Err()
		}
		if found {
			if testErr != nil {
				ms = 0
			}
			detail := engine.SanitizeProbeError(testErr)
			if !s.publishMeasurement(targets[0], ms, req.run, req.ProbeID, detail, settings, model.ProbeTiming{Live: true, Total: time.Since(started).Microseconds()}) {
				return map[string]any{"superseded": true}, nil
			}
			_ = s.store.Flush()
			s.broadcast("event/stateSync", s.stateSnapshot())
			return req.summary(eligible, map[int64]int{pid: ms}, false), nil
		}
	}

	// Ordinary transports compile from the requested targets alone.
	var profiles []model.ProxyProfile
	var groups []model.PolicyGroup
	if config.ProbeNeedsTopology(targets) {
		profiles, groups = s.store.Profiles(), s.store.AllEffectivePolicyGroups()
	}
	if err := probeCtx.Err(); err != nil {
		return nil, err
	}
	cfgJson, compileErrors, err := config.BuildProbeBatch(probeCtx, targets, profiles, groups, settings)

	results := make(map[int64]int)
	var resMu sync.Mutex
	if len(compileErrors) > 0 {
		filteredTags := make([]string, 0, len(tags))
		for _, tag := range tags {
			if probeCtx.Err() != nil {
				break
			}
			id := byTag[tag].ID
			if cerr, failed := compileErrors[id]; failed {
				if s.publishMeasurement(*byTag[tag], 0, req.run, req.ProbeID, engine.SanitizeStageError("configuration", cerr), settings, model.ProbeTiming{}) {
					results[id] = 0
				}
				continue
			}
			filteredTags = append(filteredTags, tag)
		}
		tags = filteredTags
	}
	if err != nil {
		if len(results) > 0 {
			_ = s.store.Flush()
			s.broadcast("event/stateSync", s.stateSnapshot())
		}
		return nil, errors.New(engine.SanitizeStageError("configuration", err))
	}

	ctx, cancel := context.WithTimeout(probeCtx, 75*time.Second)
	defer cancel()

	if len(tags) > 0 {
		report := func(r engine.UrlTestBatchResult) {
			if ctx.Err() != nil {
				return
			}
			target := byTag[r.Tag]
			if target == nil || target.ID <= 0 {
				return
			}
			id := target.ID
			if s.publishMeasurement(*target, r.LatencyMs, req.run, req.ProbeID, r.Error, settings, r.Timing) {
				resMu.Lock()
				results[id] = r.LatencyMs
				resMu.Unlock()
			}
		}
		run := func(part []string) error {
			raw := cfgJson
			if len(part) != len(tags) {
				subset := make([]model.ProxyProfile, 0, len(part))
				for _, tag := range part {
					subset = append(subset, *byTag[tag])
				}
				var buildErr error
				raw, _, buildErr = config.BuildProbeBatch(ctx, subset, profiles, groups, settings)
				if buildErr != nil {
					return buildErr
				}
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			return s.engine.UrlTestBatch(ctx, raw, part, settings.UrlTestUrl, settings.UrlTestConcurrency, 5000, report)
		}
		reused := false
		if len(targets) == 1 && len(tags) == 1 {
			if measurement, current := s.selectedProbe(ctx, targets[0], settings, cfgJson, tags[0]); measurement != nil {
				if !current {
					return map[string]any{"superseded": true}, nil
				}
				reused = true
				report(*measurement)
			}
		}
		if !reused {
			err = runProbePartitions(ctx, tags, run, report)
		}
	}
	if probeCtx.Err() != nil {
		return nil, probeCtx.Err()
	}
	resMu.Lock()
	hasResults := len(results) > 0
	resMu.Unlock()
	if hasResults {
		_ = s.store.Flush()
	}
	if err != nil && ctx.Err() == nil {
		return nil, errors.New(engine.SanitizeProbeError(err))
	}
	if s.engine.IsRunning() {
		s.broadcast("event/stateSync", s.stateSnapshot())
	}
	return req.summary(eligible, results, errors.Is(ctx.Err(), context.DeadlineExceeded)), nil
}

// Split only failures raised before the first worker starts. Never repeat
// completed network probes or extend the original cancellation deadline.
func runProbePartitions(
	ctx context.Context,
	tags []string,
	run func([]string) error,
	report func(engine.UrlTestBatchResult),
) error {
	var probe func([]string) error
	probe = func(part []string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := run(part)
		var stage *engine.ProbeStageError
		if err == nil || ctx.Err() != nil || !errors.As(err, &stage) {
			return err
		}
		switch stage.Stage {
		case "configuration", "core setup", "core startup":
		default:
			return err
		}
		if len(part) == 1 {
			if len(tags) == 1 {
				return err
			}
			report(engine.UrlTestBatchResult{Tag: part[0], Error: engine.SanitizeProbeError(err)})
			return nil
		}
		mid := len(part) / 2
		if err := probe(part[:mid]); err != nil {
			return err
		}
		return probe(part[mid:])
	}
	return probe(tags)
}
