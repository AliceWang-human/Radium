package store

import (
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// Ownership survives an import-mode change. Scope lookups only activate these
// rows in FULL_CONFIG. Preserve the transitive dependencies of local edits,
// not an unrelated policy document or its DNS hosts and final outbound.
func (s *Store) suspendSubscriptionLocked(id int64, discard bool) {
	policies := make(map[string]model.PolicyGroup)
	retained := make(map[string]bool)
	var queue []string
	remember := func(ref string) {
		tag := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ref), "pg:"))
		if _, exists := policies[tag]; exists && !retained[tag] {
			retained[tag] = true
			queue = append(queue, tag)
		}
	}
	for _, pg := range s.data.PolicyGroups {
		if pg.OriginGroupId == id {
			policies[pg.Tag] = pg
		}
	}
	rules := make([]model.RoutingRule, 0, len(s.data.Rules))
	for _, r := range s.data.Rules {
		if r.OriginGroupId == id {
			if discard || !(r.UserManaged || strings.TrimSpace(r.ProfileID) == "__user__") {
				continue
			}
			r.UserManaged = true
			remember(r.Outbound)
		}
		rules = append(rules, r)
	}
	if !discard {
		for tag, pg := range policies {
			if pg.UserManaged {
				retained[tag] = true
				queue = append(queue, tag)
			}
		}
	}
	for i := 0; i < len(queue); i++ {
		pg := policies[queue[i]]
		remember(pg.Selected)
		for _, ref := range pg.MemberRefs {
			remember(ref)
		}
	}
	groups := make([]model.PolicyGroup, 0, len(s.data.PolicyGroups))
	for _, pg := range s.data.PolicyGroups {
		if pg.OriginGroupId != id || retained[pg.Tag] {
			groups = append(groups, pg)
		}
	}
	s.data.PolicyGroups, s.data.Rules = groups, rules
}

// Callers that don't explicitly opt in always retain local content.
func (s *Store) UpdateGroup(g model.ProxyGroup) (model.ProxyGroup, error) {
	return s.updateGroup(g, false)
}

// A destructive edit must be part of the exact candidate the user reviewed.
func (s *Store) DiscardGroupRouting(g model.ProxyGroup, revision uint64) (model.ProxyGroup, error) {
	if !s.staged || revision != s.stageRevision || g.ImportMode != "NODES_ONLY" {
		return model.ProxyGroup{}, ErrStagedRevisionConflict
	}
	old, ok := s.GetGroup(g.ID)
	if !ok || old.Type != model.GroupSubscription || !strings.EqualFold(old.ImportMode, "FULL_CONFIG") {
		return model.ProxyGroup{}, ErrStagedRevisionConflict
	}
	return s.updateGroup(g, true)
}

func resetSourceMetadata(g *model.ProxyGroup) {
	g.LastUpdatedMs, g.ExpireMs = 0, 0
	g.QuotaReported, g.UsageReported, g.ExpiryReported = false, false, false
	g.UploadBytes, g.DownloadBytes, g.TotalBytes = 0, 0, 0
	g.SourcePending = true
}
