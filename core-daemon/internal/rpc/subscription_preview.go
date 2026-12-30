package rpc

import (
	"context"
	"slices"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
	"github.com/hacrubin/hacbox/core-shared/subscription"
)

// The interactive editor has one outstanding preview. Its provider expansion,
// response metadata and warnings are one snapshot. Keep it off disk and never
// let a scheduled or batch refresh replace a pending user decision.
type subscriptionPreview struct {
	id, source, approval string
	revision             uint64
	expires              time.Time
	warnings             []string
	response             *parser.SubscriptionFetchResult
	bundle               *subscription.ParsedBundle
}

const previewLifetime = 3 * time.Minute

func (s *Server) keepSubscriptionPreview(p *subscriptionPreview) {
	p.expires = time.Now().Add(previewLifetime)
	s.refreshMu.Lock()
	s.subscriptionPreview = p
	s.refreshMu.Unlock()
	id := p.id
	time.AfterFunc(previewLifetime, func() {
		s.refreshMu.Lock()
		defer s.refreshMu.Unlock()
		if active := s.subscriptionPreview; active != nil && active.id == id {
			s.subscriptionPreview = nil
		}
	})
}

func (s *Server) subscriptionInput(ctx context.Context, group model.ProxyGroup, route subscription.Route, requirePolicies bool, c *subscriptionConfirmation) (*parser.SubscriptionFetchResult, error) {
	full := normalizeImportMode(group.ImportMode) == "FULL_CONFIG"
	if c.interactive && full {
		key := groupEditRevision(s.instanceID, group)
		rev := s.store.ConfigRevision()
		s.refreshMu.Lock()
		p := s.subscriptionPreview
		if p != nil && c.PreviewID == p.id && p.source == key && p.revision == rev && time.Now().Before(p.expires) && slices.Equal(p.warnings, c.Warnings) {
			s.subscriptionPreview = nil
			s.refreshMu.Unlock()
			c.preview = p
			return p.response, ctx.Err()
		}
		s.refreshMu.Unlock()
		c.preview = &subscriptionPreview{source: key, revision: rev}
	}
	res, err := s.fetchSubscriptionWithFallback(ctx, group.SubscriptionUrl, route, group.UserAgent, full, requirePolicies)
	if c.preview != nil {
		c.preview.response = res
	}
	return res, err
}
