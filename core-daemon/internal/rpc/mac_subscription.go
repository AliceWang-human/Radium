package rpc

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

var errSubscriptionDeferred = errors.New("subscription update deferred to preserve running connections; retry when stopped or refresh manually")

// A scheduler tick must never tear down a working listener. Keep the current
// revision and timestamp when deferring. The next due tick fetches fresh data.
func (s *Server) publishMacSubscription(view *store.Store, commit func() error, remap map[int64]int64, automatic bool) (string, error) {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if !s.store.StageCurrent(view) {
		return "", store.ErrStagedRevisionConflict
	}
	if s.state != model.StateRunning {
		return "inactive", s.commitSubscription(commit, remap)
	}

	built, seq, degraded, err := s.buildAndCheckStagedRuntimeLocked("subscription refresh", view)
	if err != nil {
		return "", err
	}
	next := view.Settings()
	reason := s.subscriptionReloadReasonLocked(view, built, next)
	if reason == "" {
		return "unchanged", s.commitSubscription(commit, remap)
	}
	if automatic {
		return "deferred", errSubscriptionDeferred
	}

	// The store is still the last known good configuration until commit.
	// A preflight rejection leaves the original generation running.
	if !s.store.StageCurrent(view) {
		return "", store.ErrStagedRevisionConflict
	}
	generation := s.runtimeGen
	err = s.startCoreWithOptionsLocked(built, startCoreOptions{
		allowControllerFallback: true, sourceStore: view, builtPathsSeq: seq, hasBuiltPathsSeq: true, builtAppsDegraded: degraded,
	})
	if err == nil && next.SystemProxyEnabled && !s.activeSysProxy && s.proxyRecoveryPending.Load() {
		// Activation and its rollback both failed. The OS could still point
		// to this listener. Leave it running for recovery, never publish
		// unconfirmed nodes/metadata or try to restart through a pending lease.
		return "", fmt.Errorf("%s%w", macRestoreFailed, errMacProxyPending)
	}
	if err == nil {
		err = s.commitSubscription(commit, remap)
		if err == nil {
			return reason, nil
		}
	}
	if s.runtimeGen != generation {
		if restoreErr := s.startCoreLocked(); restoreErr != nil {
			return "", errors.Join(err, fmt.Errorf("restoring prior subscription runtime: %w", restoreErr))
		}
	}
	return "", fmt.Errorf("subscription refresh rejected; previous data retained: %w", err)
}

// Compare the candidate actually used by the running core. Subscription
// timestamps, quotas and unused group members alone never justify a restart.
func (s *Server) subscriptionReloadReasonLocked(view *store.Store, built *config.RuntimeBuildOutput, next model.AppSettings) string {
	if s.activeBuilt == nil || s.activeConfigJSON == "" {
		return "runtime"
	}
	if next.TunEnabled != s.tunActive || next.SystemProxyEnabled != s.activeSysProxy || next.ExternalController != s.activeController {
		return "services"
	}
	id := int64(-1)
	if !strings.EqualFold(next.OutboundMode, "DIRECT") {
		id = next.SelectedProfileId
		if id != s.activeProfileID {
			return "selection"
		}
	}
	if built.PrimaryTag != s.activeBuilt.PrimaryTag || !s.matchesLiveSelections(built.DesiredSelections) {
		return "selection"
	}
	if s.activeConfigJSON != built.ConfigJSON {
		if id > 0 {
			previous, _ := s.store.GetProfile(id)
			selected, _ := view.GetProfile(id)
			if !reflect.DeepEqual(previous.Config, selected.Config) {
				return "node"
			}
		}
		return "runtime"
	}
	if !reflect.DeepEqual(runtimeProfiles(view, built, id, next.ExternalController.Enabled), s.activeProfiles) {
		return "controller"
	}
	if next.SystemProxyEnabled && !slices.Equal(s.effectiveSysProxyBypassDomainsFromStore(view, next), s.effectiveSysProxyBypassDomains(s.store.Settings())) {
		return "bypass"
	}
	return ""
}

// A live selector may have been pinned without rebuilding the core.
func (s *Server) matchesLiveSelections(want map[string]string) bool {
	if reflect.DeepEqual(want, s.activeBuilt.DesiredSelections) {
		return true
	}
	if len(want) == 0 {
		return len(s.activeBuilt.DesiredSelections) == 0
	}
	for key := range s.activeBuilt.DesiredSelections {
		if _, ok := want[key]; !ok {
			return false
		}
	}
	live := s.engine.OutboundGroups()
	for tag, member := range want {
		if !slices.ContainsFunc(live, func(g model.OutboundGroupSnapshot) bool {
			return g.Tag == tag && g.Selected == member
		}) {
			return false
		}
	}
	return true
}

// This is a transient notice, never a queued or persisted copy of a subscription.
func (s *Server) markSubscriptionDeferred(id int64, deferred bool) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.deferredSubscriptions[id] == deferred {
		return
	}
	if deferred {
		if s.deferredSubscriptions == nil {
			s.deferredSubscriptions = make(map[int64]bool)
		}
		s.deferredSubscriptions[id] = true
	} else {
		delete(s.deferredSubscriptions, id)
	}
	s.stateRev.Add(1)
}
