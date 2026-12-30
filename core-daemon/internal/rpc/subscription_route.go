package rpc

import (
	"context"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
	"github.com/hacrubin/hacbox/core-shared/subscription"
)

func (s *Server) subscriptionRoute(proxyOnly bool) (subscription.Route, error) {
	settings := s.store.Settings()
	running := s.engine.IsRunning() && !strings.EqualFold(settings.OutboundMode, "DIRECT")
	if proxyOnly {
		if !running || s.engine.IsOutboundDirect("") {
			return subscription.Route{}, engine.ErrSubscriptionProxy
		}
		return subscription.Route{DialProxy: s.engine.DialSubscription}, nil
	}
	if running {
		return subscription.Route{ProxyPort: settings.MixedPort}, nil
	}
	return subscription.Route{}, nil
}

func (s *Server) fetchSubscriptionWithFallback(ctx context.Context, rawURL string, route subscription.Route, userAgent string, allowFullConfig, requirePolicies bool) (*parser.SubscriptionFetchResult, error) {
	fetch := func(r subscription.Route) (*parser.SubscriptionFetchResult, error) {
		attempt, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if err := attempt.Err(); err != nil {
			return nil, err
		}
		result, err := parser.FetchSubscriptionVia(attempt, rawURL, r, userAgent, allowFullConfig, requirePolicies)
		s.logSubscriptionRoute("document", r, err == nil)
		return result, err
	}
	res, err := fetch(route)
	if err != nil && route.DialProxy == nil && route.ProxyPort > 0 && ctx.Err() == nil {
		return fetch(subscription.Route{})
	}
	return res, err
}

// Mixed-port requests still obey the user's rules. Only a pinned TCP leaf
// guarantees proxy-only delivery. Do not log a URL, provider, node or error.
func (s *Server) logSubscriptionRoute(phase string, route subscription.Route, ok bool) {
	path := "direct"
	switch {
	case route.DialProxy != nil:
		path = "selected proxy"
	case route.ProxyPort > 0:
		path = "local rules"
	}
	status := "ok"
	if !ok {
		status = "failed"
	}
	s.engine.LogHub().AppendSystem(2, "subscription "+phase+" via "+path+" "+status)
}
