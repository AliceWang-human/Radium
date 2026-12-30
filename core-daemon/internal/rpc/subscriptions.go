package rpc

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func (s *Server) importSubscriptionURL(rawURL, customName string) (any, error) {
	return s.importSubscriptionURLWithOptions(rawURL, customName, "NODES_ONLY", "", true, 24)
}

func normalizeImportMode(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), "FULL_CONFIG") {
		return "FULL_CONFIG"
	}
	return "NODES_ONLY"
}

func (s *Server) importSubscriptionURLWithOptions(
	rawURL, customName, importMode, userAgent string,
	autoUpdate bool,
	autoUpdateIntervalHr int,
) (any, error) {
	return s.addSubscription(context.Background(), false, rawURL, customName, importMode, userAgent, autoUpdate, autoUpdateIntervalHr, subscriptionConfirmation{})
}

func (s *Server) addSubscription(ctx context.Context, proxyOnly bool,
	rawURL, customName, importMode, userAgent string, autoUpdate bool, autoUpdateIntervalHr int, confirmed subscriptionConfirmation,
) (any, error) {
	if unwrapped, ok := parser.ExtractSubscriptionURL(rawURL); ok {
		rawURL = unwrapped
	}
	route, err := s.subscriptionRoute(proxyOnly)
	if err != nil {
		return nil, err
	}
	mode := normalizeImportMode(importMode)
	cleanUA := parser.NormalizeStoredUserAgent(userAgent)
	if autoUpdateIntervalHr < 1 {
		autoUpdateIntervalHr = 24
	} else if autoUpdateIntervalHr > 720 {
		autoUpdateIntervalHr = 720
	}

	res, err := s.fetchSubscriptionWithFallback(ctx, rawURL, route, cleanUA, mode == "FULL_CONFIG", false)
	if err != nil {
		return nil, err
	}

	name := strings.TrimSpace(customName)
	if name == "" {
		name = res.Title
	}
	grp := model.ProxyGroup{
		Name:                 name,
		Type:                 model.GroupSubscription,
		SubscriptionUrl:      strings.TrimSpace(rawURL),
		UserAgent:            cleanUA,
		AutoUpdate:           autoUpdate,
		ProxyOnly:            proxyOnly,
		AutoUpdateIntervalHr: autoUpdateIntervalHr,
		LastUpdatedMs:        model.NowMs(),
		UploadBytes:          res.UserInfo.Upload,
		DownloadBytes:        res.UserInfo.Download,
		QuotaReported:        res.UserInfo.HasTotal, ExpiryReported: res.UserInfo.HasExpire,
		UsageReported: res.UserInfo.HasUpload && res.UserInfo.HasDownload,
		TotalBytes:    res.UserInfo.Total,
		ExpireMs:      res.UserInfo.ExpireMs,
		ImportMode:    mode,
	}

	if mode == "FULL_CONFIG" || res.HasProviders {
		applyCtx, applyCancel := context.WithTimeout(ctx, 20*time.Second)
		count, pgCount, ruleCount, warnings, handled, fErr := s.applyFullSubscriptionWithPublisher(applyCtx, &grp, res.RawBody, route.ProxyPort, false, nil, nil, confirmed)
		applyCancel()
		if fErr != nil {
			return nil, fErr
		}
		if handled && count > 0 {
			grp, _ = s.store.GetGroup(grp.ID)
			return map[string]any{"group": grp, "count": count, "pgCount": pgCount, "ruleCount": ruleCount, "warnings": warnings, "state": s.stateSnapshot()}, nil
		}
	}

	if len(res.Proxies) == 0 {
		return nil, fmt.Errorf("no valid proxy nodes found in subscription")
	}
	candidate, commit := s.store.PrepareSubscription()
	grp, err = candidate.CreateGroup(grp)
	if err != nil {
		return nil, err
	}

	profiles := make([]model.ProxyProfile, 0, len(res.Proxies))
	for _, p := range res.Proxies {
		profiles = append(profiles, model.ProxyProfile{
			GroupID:  grp.ID,
			Name:     p.Name,
			Protocol: p.Config.Protocol,
			Config:   p.Config,
		})
	}
	added, err := candidate.ReplaceGroupProfiles(grp.ID, profiles)
	if err != nil {
		return nil, err
	}
	if err := stageNewSubscription(candidate, grp, false); err != nil {
		return nil, err
	}
	if err := s.validateSubscriptionCandidate(candidate, grp.ID, added); err != nil {
		return nil, err
	}
	if err := s.publishNewSubscription(candidate, commit, nil); err != nil {
		return nil, err
	}
	return map[string]any{"group": grp, "count": len(added), "warnings": res.Warnings, "state": s.stateSnapshot()}, nil
}

// The group, selected scope, policies and removal of the empty default are
// one revision. A failed validation or publication may not consume any IDs.
func stageNewSubscription(view *store.Store, group model.ProxyGroup, hasPolicies bool) error {
	if _, err := view.UpdateSettings(func(st *model.AppSettings) {
		if group.Type == model.GroupSubscription || hasPolicies {
			st.SelectedGroupId = group.ID
		}
		if hasPolicies {
			st.PolicyGroupsEnabled = true
		}
	}); err != nil {
		return err
	}
	return view.PruneEmptyDefaultGroup()
}

func (s *Server) publishNewSubscription(view *store.Store, commit func() error, remap map[int64]int64) error {
	if runtime.GOOS == "darwin" {
		_, err := s.publishMacSubscription(view, commit, remap, false)
		return err
	}
	return s.commitSubscription(commit, remap)
}

func (s *Server) refreshSubscriptionGroup(grp model.ProxyGroup) (map[string]any, error) {
	return s.refreshSubscription(grp, false)
}

func (s *Server) refreshSubscription(grp model.ProxyGroup, automatic bool) (map[string]any, error) {
	return s.refreshConfirmedSubscription(context.Background(), grp, automatic, subscriptionConfirmation{})
}

func (s *Server) refreshConfirmedSubscription(ctx context.Context, grp model.ProxyGroup, automatic bool, confirmed subscriptionConfirmation) (map[string]any, error) {
	s.refreshMu.Lock()
	if s.refreshingGroups[grp.ID] {
		s.refreshMu.Unlock()
		return nil, errAlreadyRefreshing
	}
	s.refreshingGroups[grp.ID] = true
	s.refreshMu.Unlock()
	defer func() {
		s.refreshMu.Lock()
		delete(s.refreshingGroups, grp.ID)
		s.refreshMu.Unlock()
	}()

	latestAtStart, ok := s.store.GetGroup(grp.ID)
	if !ok {
		return nil, fmt.Errorf("subscription group not found")
	}
	if grp.EditRevision != "" && grp.EditRevision != groupEditRevision(s.instanceID, latestAtStart) {
		return nil, errors.New("subscription settings changed during refresh; stale response discarded")
	}
	if automatic && !isGroupDueForAutoUpdate(latestAtStart, model.NowMs(), 0) {
		return nil, fmt.Errorf("automatic subscription refresh no longer due")
	}
	grp = latestAtStart
	reqURL := strings.TrimSpace(grp.SubscriptionUrl)
	reqUA := parser.NormalizeStoredUserAgent(grp.UserAgent)
	reqMode := normalizeImportMode(grp.ImportMode)
	if reqURL == "" {
		return nil, fmt.Errorf("subscription URL is empty")
	}

	route, err := s.subscriptionRoute(grp.ProxyOnly)
	if err != nil {
		return nil, err
	}
	isFullMode := reqMode == "FULL_CONFIG"

	res, err := s.fetchSubscriptionWithFallback(ctx, reqURL, route, reqUA, isFullMode, isFullMode && s.hasSubscriptionPolicies(grp))
	if err != nil {
		return nil, err
	}

	// Re-read latest group row before applying so we never overwrite a group whose URL, UA, or import mode
	// was changed (or deleted) while the network fetch was in flight.
	verifyGroupUnchanged := func(source *store.Store) (model.ProxyGroup, error) {
		latest, exists := source.GetGroup(grp.ID)
		if !exists {
			return model.ProxyGroup{}, fmt.Errorf("subscription group was deleted during refresh")
		}
		if (automatic && !isGroupDueForAutoUpdate(latest, model.NowMs(), 0)) ||
			strings.TrimSpace(latest.SubscriptionUrl) != reqURL ||
			parser.NormalizeStoredUserAgent(latest.UserAgent) != reqUA ||
			latest.ProxyOnly != grp.ProxyOnly || normalizeImportMode(latest.ImportMode) != reqMode {
			return model.ProxyGroup{}, fmt.Errorf("subscription settings changed during refresh; stale response discarded")
		}
		return latest, nil
	}

	latest, err := verifyGroupUnchanged(s.store)
	if err != nil {
		return nil, err
	}

	applyFreshMeta := func(view *store.Store) error {
		metaGrp, mErr := verifyGroupUnchanged(view)
		if mErr != nil {
			return mErr
		}
		metaGrp.SourcePending = false
		metaGrp.LastUpdatedMs = model.NowMs()
		// Header values are a snapshot, never merge counters across refreshes.
		metaGrp.UploadBytes = res.UserInfo.Upload
		metaGrp.DownloadBytes = res.UserInfo.Download
		metaGrp.TotalBytes = res.UserInfo.Total
		metaGrp.ExpireMs = res.UserInfo.ExpireMs
		metaGrp.QuotaReported = res.UserInfo.HasTotal
		metaGrp.ExpiryReported = res.UserInfo.HasExpire
		metaGrp.UsageReported = res.UserInfo.HasUpload && res.UserInfo.HasDownload
		_, uErr := view.UpdateGroup(metaGrp)
		return uErr
	}

	// A successful timestamp belongs to the same transaction as the data.
	// Unchanged documents have no candidate and only need a metadata update.
	// A cancelled download must not publish after an update has thawed.
	// Acquire the write slot only after every remote provider has returned.
	admitted := false
	beginPublish := func() error {
		if automatic && !admitted && runtime.GOOS == "darwin" {
			if !s.operations.Enter() {
				return context.Canceled
			}
			admitted = true
		}
		return ctx.Err()
	}
	defer func() {
		if admitted {
			s.operations.Leave()
		}
	}()
	var publish subscriptionPublisher
	published := false
	impact := ""
	if runtime.GOOS == "darwin" {
		publish = func(view *store.Store, commit func() error, remap map[int64]int64) error {
			if err := beginPublish(); err != nil {
				return err
			}
			if err := applyFreshMeta(view); err != nil {
				return err
			}
			effect, err := s.publishMacSubscription(view, commit, remap, automatic)
			if err != nil {
				if errors.Is(err, errSubscriptionDeferred) {
					s.markSubscriptionDeferred(grp.ID, true)
				}
				return err
			}
			s.markSubscriptionDeferred(grp.ID, false)
			impact = effect
			published = true
			return nil
		}
	}
	finish := func(count int) error {
		if published {
			return nil
		}
		if publish != nil {
			if err := beginPublish(); err != nil {
				return err
			}
			impact = "metadata"
			meta, commit := s.store.PrepareSubscription()
			if err := applyFreshMeta(meta); err != nil {
				return err
			}
			if err := commit(); err != nil {
				return err
			}
			s.markSubscriptionDeferred(grp.ID, false)
			return nil
		}
		if err := applyFreshMeta(s.store); err != nil {
			return err
		}
		if s.engine.IsRunning() {
			if _, err := s.reloadCoreIfRunningIfChanged(); err != nil {
				return fmt.Errorf("subscription updated (%d nodes), but failed to reload running core: %w", count, err)
			}
		}
		return nil
	}

	if isFullMode || res.HasProviders {
		applyCtx, applyCancel := context.WithTimeout(ctx, 20*time.Second)
		count, pgCount, ruleCount, warnings, handled, fErr := s.applyFullSubscriptionWithPublisher(
			applyCtx,
			&latest,
			res.RawBody,
			route.ProxyPort,
			true,
			func() error {
				_, vErr := verifyGroupUnchanged(s.store)
				return vErr
			}, publish, confirmed,
		)
		applyCancel()
		if fErr != nil {
			return nil, fErr
		}
		if handled && (count > 0 || pgCount > 0) {
			if err := finish(count); err != nil {
				return nil, err
			}
			return map[string]any{"impact": impact, "count": count, "pgCount": pgCount, "ruleCount": ruleCount, "warnings": warnings, "state": s.stateSnapshot()}, nil
		}
	}

	if len(res.Proxies) == 0 {
		return nil, fmt.Errorf("no valid proxy nodes found in subscription")
	}

	profiles := make([]model.ProxyProfile, 0, len(res.Proxies))
	for _, p := range res.Proxies {
		profiles = append(profiles, model.ProxyProfile{
			GroupID:  latest.ID,
			Name:     p.Name,
			Protocol: p.Config.Protocol,
			Config:   p.Config,
		})
	}
	existingProfiles := s.groupProfiles(latest.ID)
	count := len(existingProfiles)
	if !profilesContentEqual(existingProfiles, profiles) {
		candidate, commit := s.store.PrepareSubscription()
		if _, err := verifyGroupUnchanged(s.store); err != nil {
			return nil, err
		}
		added, remap, err := candidate.ReplaceGroupProfilesWithRemap(latest.ID, profiles)
		if err != nil {
			return nil, err
		}
		if err := s.repairPolicySelections(candidate, 0, nil); err != nil {
			return nil, err
		}
		if err := s.validateSubscriptionCandidate(candidate, latest.ID, added); err != nil {
			return nil, err
		}
		if publish != nil {
			err = publish(candidate, commit, remap)
		} else {
			err = s.commitSubscription(commit, remap)
		}
		if err != nil {
			return nil, err
		}
		count = len(added)
	}
	if err := finish(count); err != nil {
		return nil, err
	}
	return map[string]any{"impact": impact, "count": count, "warnings": res.Warnings, "state": s.stateSnapshot()}, nil
}

const autoUpdateFailureBackoffMs = int64(15 * 60 * 1000)

func isGroupDueForAutoUpdate(g model.ProxyGroup, nowMs, lastAttemptMs int64) bool {
	if g.Type != model.GroupSubscription || !g.AutoUpdate || strings.TrimSpace(g.SubscriptionUrl) == "" {
		return false
	}
	if lastAttemptMs > 0 && nowMs-lastAttemptMs < autoUpdateFailureBackoffMs {
		return false
	}
	hours := g.AutoUpdateIntervalHr
	if hours < 1 {
		hours = 1
	} else if hours > 720 {
		hours = 720
	}
	intervalMs := int64(hours) * 3_600_000
	return nowMs-g.LastUpdatedMs >= intervalMs
}

func (s *Server) autoUpdateLoop() {
	initTimer := time.NewTimer(10 * time.Second)
	defer initTimer.Stop()
	select {
	case <-s.stopCh:
		return
	case <-initTimer.C:
	}

	s.checkAndAutoUpdateDueSubscriptions()

	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.checkAndAutoUpdateDueSubscriptions()
		}
	}
}

func (s *Server) checkAndAutoUpdateDueSubscriptions() int {
	ctx, ok := s.operations.Scheduled()
	if !ok {
		return 0
	}
	if runtime.GOOS != "darwin" {
		if !s.operations.Enter() {
			return 0
		}
		defer s.operations.Leave()
	}
	nowMs := model.NowMs()
	groups := s.store.Groups()
	var due []model.ProxyGroup
	s.refreshMu.Lock()
	for _, g := range groups {
		if isGroupDueForAutoUpdate(g, nowMs, s.autoUpdateAttemptMs[g.ID]) {
			due = append(due, g)
		}
	}
	s.refreshMu.Unlock()

	updated := 0
	deferred := false
	for _, g := range due {
		select {
		case <-ctx.Done():
			return updated
		case <-s.stopCh:
			return updated
		default:
		}
		s.refreshMu.Lock()
		s.autoUpdateAttemptMs[g.ID] = model.NowMs()
		s.refreshMu.Unlock()
		groupCtx, cancel := context.WithTimeout(ctx, 50*time.Second)
		_, err := s.refreshConfirmedSubscription(groupCtx, g, true, subscriptionConfirmation{})
		cancel()
		if err == nil {
			updated++
		} else if ctx.Err() != nil {
			s.refreshMu.Lock()
			delete(s.autoUpdateAttemptMs, g.ID)
			s.refreshMu.Unlock()
			break
		} else if errors.Is(err, errSubscriptionDeferred) {
			deferred = true
			s.engine.LogHub().AppendSystem(2, errSubscriptionDeferred.Error())
		} else if s.engine != nil {
			s.engine.LogHub().AppendSystem(3, fmt.Sprintf("auto-update subscription #%d failed: %s", g.ID, failedRefresh(g.ID, err).Reason))
		}
	}
	if updated > 0 || deferred {
		s.broadcast("event/stateSync", s.stateSnapshot())
	}
	return updated
}
