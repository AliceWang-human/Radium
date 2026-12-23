package rpc

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func TestRefreshRetainsNodeTraffic(t *testing.T) {
	for _, mode := range []string{"NODES_ONLY", "FULL_CONFIG"} {
		t.Run(mode, func(t *testing.T) {
			var changed atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, "proxies:\n  - {name: Original, type: socks5, server: 192.0.2.1, port: 1080}\n")
				if changed.Load() {
					io.WriteString(w, "  - {name: Added, type: socks5, server: 192.0.2.2, port: 1080}\n")
				}
				if mode == "FULL_CONFIG" {
					io.WriteString(w, "proxy-groups:\n  - {name: Main, type: select, include-all: true}\nrules:\n  - MATCH,Main\n")
				}
			}))
			defer srv.Close()
			s := newTestRPCServer(t)
			s.traffic = store.OpenTrafficStore(t.TempDir())
			if _, err := s.importSubscriptionURLWithOptions(srv.URL, "Local", mode, "", false, 24); err != nil {
				t.Fatal(err)
			}
			var sub model.ProxyGroup
			for _, g := range s.store.Groups() {
				if g.Type == model.GroupSubscription {
					sub = g
					break
				}
			}
			before := s.groupProfiles(sub.ID)
			if len(before) != 1 {
				t.Fatalf("expected one imported node, got %d", len(before))
			}
			now := time.Now()
			s.traffic.Record(now, []model.AppTrafficDelta{{ProfileID: before[0].ID, ProxyDown: 80}})
			changed.Store(true)
			if _, err := s.refreshSubscriptionGroup(sub); err != nil {
				t.Fatal(err)
			}
			after := s.groupProfiles(sub.ID)
			if len(after) != 2 || after[0].ID == before[0].ID || after[0].Name != "Original" {
				t.Fatal("refresh did not replace the subscription")
			}
			s.traffic.Record(now, []model.AppTrafficDelta{{ProfileID: after[0].ID, ProxyDown: 10}})
			if nodes := s.traffic.Query("day", now).Nodes; len(nodes) != 1 || nodes[after[0].ID].RxBytes != 90 {
				t.Fatalf("fragmented node history: %v", nodes)
			}
		})
	}
}

func TestSubscriptionTrafficWaitsForCommit(t *testing.T) {
	s := newTestRPCServer(t)
	dir := t.TempDir()
	s.traffic = store.OpenTrafficStore(dir)
	now := time.Now()
	s.traffic.Record(now, []model.AppTrafficDelta{{ProfileID: 1, ProxyDown: 50}})
	remap := map[int64]int64{1: 5}
	failure := errors.New("stale subscription")
	if err := s.commitSubscription(func() error { return failure }, remap); !errors.Is(err, failure) {
		t.Fatalf("unexpected commit result: %v", err)
	}
	s.traffic.Record(now, []model.AppTrafficDelta{{ProfileID: 1, ProxyDown: 25}})
	if nodes := s.traffic.Query("day", now).Nodes; len(nodes) != 1 || nodes[1].RxBytes != 75 {
		t.Fatalf("failed commit moved traffic: %v", nodes)
	}
	if err := s.commitSubscription(func() error { return nil }, remap); err != nil {
		t.Fatal(err)
	}
	if nodes := store.OpenTrafficStore(dir).Query("day", now).Nodes; len(nodes) != 1 || nodes[5].RxBytes != 75 {
		t.Fatalf("missing remapped traffic: %v", nodes)
	}
}
