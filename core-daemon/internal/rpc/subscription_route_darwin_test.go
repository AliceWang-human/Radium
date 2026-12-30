package rpc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/subscription"
)

func TestSubscriptionOnlyUsesPinnedProxy(t *testing.T) {
	s := newTestRPCServer(t)
	var hits, dials atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "socks5://example.invalid:1080#test")
	}))
	defer target.Close()
	route := subscription.Route{DialProxy: func(ctx context.Context, n, addr string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("offline")
	}}
	if _, err := s.fetchSubscriptionWithFallback(t.Context(), target.URL, route, "", false, false); err == nil || dials.Load() == 0 {
		t.Fatal("expected proxy failure")
	}
	got := dials.Load()
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.fetchSubscriptionWithFallback(cancelled, target.URL, route, "", false, false); !errors.Is(err, context.Canceled) || dials.Load() != got {
		t.Fatal("cancelled request dialed")
	}
	found := false
	for _, v := range s.engine.LogHub().Recent() {
		if strings.Contains(v.Message, target.URL) || strings.Contains(v.Message, "offline") {
			t.Fatal("private data in activity")
		}
		found = found || v.Message == "subscription document via selected proxy failed"
	}
	if !found {
		t.Fatal("missing path and phase")
	}

	bundle := &subscription.ParsedBundle{ProxyProviders: []subscription.ProxyProviderSpec{{Name: "example", Type: "http", URL: target.URL + "/child"}}}
	route.FetchProviders(t.Context(), bundle, "", target.URL)
	if dials.Load() <= got || len(bundle.ProviderFetchFailures) != 1 {
		t.Fatal("child did not use proxy")
	}
	if _, err := auditRPC(t, s, "subscription/add", map[string]any{"url": target.URL, "proxyOnly": true}); err == nil {
		t.Fatal("unconnected strict import")
	}
	grp, err := s.store.CreateGroup(model.ProxyGroup{Name: "private", Type: model.GroupSubscription, ProxyOnly: true, SubscriptionUrl: target.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.refreshConfirmedSubscription(t.Context(), grp, false, subscriptionConfirmation{}); err == nil {
		t.Fatal("unconnected strict refresh")
	}
	if hits.Load() != 0 {
		t.Fatalf("unexpected direct requests: %d", hits.Load())
	}
	if _, err := s.fetchSubscriptionWithFallback(t.Context(), target.URL, subscription.Route{}, "", false, false); err != nil || hits.Load() == 0 {
		t.Fatal("compatibility route should work", err)
	}
}
func TestMacSubscriptionProxyOnlyTransport(t *testing.T) {
	if !model.IsMacRelease() {
		t.Skip("macOS release")
	}
	var proxied, direct atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { direct.Add(1); w.WriteHeader(500) }))
	defer target.Close()
	via := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != target.Listener.Addr().String() {
			w.WriteHeader(403)
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		q, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil || q.Method != "GET" {
			return
		}
		q.Body.Close()
		proxied.Add(1)
		body := "socks5://example.invalid:1080#fixture"
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	}))
	defer via.Close()
	s, _ := continuityServer(t)
	if _, err := s.store.SaveProfile(model.ProxyProfile{Name: "Fixture", Protocol: model.ProtocolHTTP, Config: model.ProxyConfig{Protocol: model.ProtocolHTTP, Server: "127.0.0.1", ServerPort: via.Listener.Addr().(*net.TCPAddr).Port}}); err != nil {
		t.Fatal(err)
	}
	runContinuity(t, s, "RULE")
	route, err := s.subscriptionRoute(true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.fetchSubscriptionWithFallback(t.Context(), target.URL, route, "", false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := auditRPC(t, s, "settings/update", map[string]any{"settings": map[string]string{"outboundMode": "DIRECT"}, "fields": []string{"outboundMode"}, "reloadIfRunning": true}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.subscriptionRoute(true); err == nil {
		t.Fatal("accepted DIRECT")
	}
	if _, err := s.fetchSubscriptionWithFallback(t.Context(), target.URL, route, "", false, false); err == nil {
		t.Fatal("stale route")
	}
	if direct.Load() != 0 || proxied.Load() != 1 {
		t.Fatal("unexpected route", direct.Load(), proxied.Load())
	}
}
