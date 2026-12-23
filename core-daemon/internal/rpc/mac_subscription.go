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
func (s *Server) publishMacSubscription(view *store.Store, commit func() error, remap map[int64]int64, automatic bool) error {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if !s.store.StageCurrent(view) {
		return store.ErrStagedRevisionConflict
	}
	if s.state != model.StateRunning {
		return s.commitSubscription(commit, remap)
	}

	built, seq, degraded, err := s.buildAndCheckStagedRuntimeLocked("subscription refresh", view)
	if err != nil {
		return err
	}
	next := view.Settings()
	if s.sameSubscriptionRuntimeLocked(view, built, next) {
		return s.commitSubscription(commit, remap)
	}
	if automatic {
		return errSubscriptionDeferred
	}

	// The store is still the last known good configuration until commit.
	// A preflight rejection leaves the original generation running.
	if !s.store.StageCurrent(view) {
		return store.ErrStagedRevisionConflict
	}
	generation := s.runtimeGen
	err = s.startCoreWithOptionsLocked(built, startCoreOptions{
		allowControllerFallback: true, sourceStore: view, builtPathsSeq: seq, hasBuiltPathsSeq: true, builtAppsDegraded: degraded,
	})
	if err == nil && next.SystemProxyEnabled && !s.activeSysProxy && s.proxyRecoveryPending.Load() {
		// Activation and its rollback both failed. The OS could still point
		// to this listener. Leave it running for recovery, never publish
		// unconfirmed nodes/metadata or try to restart through a pending lease.
		return fmt.Errorf("%s%w", macRestoreFailed, errMacProxyPending)
	}
	if err == nil {
		err = s.commitSubscription(commit, remap)
		if err == nil {
			return nil
		}
	}
	if s.runtimeGen != generation {
		if restoreErr := s.startCoreLocked(); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("restoring prior subscription runtime: %w", restoreErr))
		}
	}
	return fmt.Errorf("subscription refresh rejected; previous data retained: %w", err)
}

func (s *Server) sameSubscriptionRuntimeLocked(view *store.Store, built *config.RuntimeBuildOutput, next model.AppSettings) bool {
	if s.activeBuilt == nil || s.activeConfigJSON == "" || s.activeConfigJSON != built.ConfigJSON ||
		built.PrimaryTag != s.activeBuilt.PrimaryTag || !s.matchesLiveSelections(built.DesiredSelections) ||
		next.TunEnabled != s.tunActive || next.SystemProxyEnabled != s.activeSysProxy ||
		next.ExternalController != s.activeController {
		return false
	}
	id := int64(-1)
	if !strings.EqualFold(next.OutboundMode, "DIRECT") {
		id = next.SelectedProfileId
		if id != s.activeProfileID {
			return false
		}
	}
	if !reflect.DeepEqual(runtimeProfiles(view, built, id, next.ExternalController.Enabled), s.activeProfiles) {
		return false
	}
	return !next.SystemProxyEnabled || slices.Equal(s.effectiveSysProxyBypassDomainsFromStore(view, next), s.effectiveSysProxyBypassDomains(s.store.Settings()))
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
