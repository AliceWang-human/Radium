package rpc

import (
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func TestSubscriptionCompatibilityRollback(t *testing.T) {
	for _, mode := range []string{"NODES_ONLY", "FULL_CONFIG"} {
		t.Run(mode, func(t *testing.T) {
			var bad atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				// An invalid packet encoding parses successfully but fails inside box.New.
				if bad.Load() {
					fmt.Fprint(w, `proxies:
  - {name: Edge, type: vless, server: 192.0.2.8, port: 12345, uuid: 11111111-2222-3333-4444-555555555555, packet-encoding: invalid}
`)
				} else {
					fmt.Fprint(w, `proxies:
  - {name: Edge, type: ss, server: 192.0.2.8, port: 12345, cipher: aes-128-gcm, password: sample, plugin: obfs, plugin-opts: {mode: tls, host: cdn.example.org}}
`)
				}
				fmt.Fprint(w, "proxy-groups:\n  - {name: Pick, type: select, proxies: [Edge]}\nrules:\n  - MATCH,Pick\n")
			}))
			defer srv.Close()
			s := newTestRPCServer(t)
			if _, err := s.importSubscriptionURLWithOptions(srv.URL, "fixture", mode, "", false, 24); err != nil {
				t.Fatal(err)
			}
			before := s.store.Snapshot()
			group, ok := s.store.GetGroup(before.Settings.SelectedGroupId)
			if !ok || group.Type != model.GroupSubscription {
				t.Fatal("missing subscription")
			}
			bad.Store(true)
			if _, err := s.refreshSubscriptionGroup(group); err == nil {
				t.Fatal("accepted invalid replacement")
			}
			if !reflect.DeepEqual(s.store.Snapshot(), before) {
				t.Fatal("failed refresh changed the live store")
			}
			reopened, err := store.Open(s.dataDir)
			if err != nil {
				t.Fatal(err)
			}
			settings := reopened.Settings()
			selected, ok := reopened.GetProfile(settings.SelectedProfileId)
			if !ok || selected.Config.Plugin != "obfs-local" || selected.Config.PluginOpts != "obfs=tls;obfs-host=cdn.example.org" {
				t.Fatal("lost last working profile")
			}
			built, err := s.buildRuntimeFromStore(reopened, selected.ID, settings, "")
			if err != nil {
				t.Fatal(err)
			}
			if err = s.engine.CheckConfig(built.ConfigJSON); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSubscriptionCompatibilityMixedBatch(t *testing.T) {
	// All three listeners are loopback-only. The fixture checks the plugin Host
	// before forwarding the encrypted payload to a real Shadowsocks inbound.
	s := newTestRPCServer(t)
	server := engine.New(t.TempDir(), t.TempDir())
	port := s.store.Settings().MixedPort
	inbound := fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[{"type":"shadowsocks","listen":"127.0.0.1","listen_port":%d,"method":"aes-128-gcm","password":"sample","network":"tcp"}],"outbounds":[{"type":"direct","tag":"direct"}]}`, port)
	if err := server.Start(inbound); err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	var served, wrapped atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		served.Add(1)
		time.Sleep(5 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	obfs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Host, "cdn.example.org:") || r.Header.Get("Upgrade") != "websocket" {
			http.Error(w, "missing plugin headers", http.StatusBadRequest)
			return
		}
		upstream, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err != nil {
			return
		}
		defer upstream.Close()
		client, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		deadline := time.Now().Add(6 * time.Second)
		_ = client.SetDeadline(deadline)
		_ = upstream.SetDeadline(deadline)
		wrapped.Add(1)
		if _, err := io.WriteString(client, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"); err != nil {
			return
		}
		go func() { _, _ = io.Copy(upstream, buf.Reader); _ = upstream.Close() }()
		_, _ = io.Copy(client, upstream)
	}))
	defer obfs.Close()
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		raw := fmt.Sprintf(`proxies:
  - {name: Unsupported, type: ss, server: 127.0.0.1, port: 1, cipher: aes-128-gcm, password: sample, plugin: kcptun}
  - {name: Edge, type: ss, server: 127.0.0.1, port: %d, cipher: aes-128-gcm, password: sample, plugin: obfs, plugin-opts: {mode: http, host: cdn.example.org}}
  - {name: Malformed, type: vless, server: 127.0.0.1, port: 1, uuid: 11111111-2222-3333-4444-555555555555, packet-encoding: invalid}
`, obfs.Listener.Addr().(*net.TCPAddr).Port)
		fmt.Fprint(w, base64.StdEncoding.EncodeToString([]byte(raw)))
	}))
	defer feed.Close()
	if _, err := s.store.UpdateSettings(func(settings *model.AppSettings) { settings.UrlTestUrl = target.URL }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.importSubscriptionURLWithOptions(feed.URL, "test", "NODES_ONLY", "", false, 24); err != nil {
		t.Fatal(err)
	}
	profiles := s.store.Profiles()
	if len(profiles) != 3 || profiles[1].ID != s.store.Settings().SelectedProfileId {
		t.Fatal("a broken node displaced the valid default")
	}
	resp, err := s.runUrlTestBatch([]int64{profiles[0].ID, profiles[1].ID, profiles[2].ID})
	if err != nil {
		t.Fatal(err)
	}
	results := resp.(map[string]any)["results"].(map[int64]int)
	t.Logf("plugin handshakes=%d target hits=%d batch=%v", wrapped.Load(), served.Load(), results)
	if len(results) != 3 || results[profiles[1].ID] <= 0 || results[profiles[0].ID] != 0 || results[profiles[2].ID] != 0 || served.Load() == 0 || wrapped.Load() == 0 {
		t.Fatal("mixed batch did not isolate invalid nodes")
	}
}

func TestSubscriptionCompatibilityFormatChange(t *testing.T) {
	const links = "ss://YWVzLTEyOC1nY206c2FtcGxl@192.0.2.8:12345/?plugin=obfs-local%3Bobfs%3Dtls#Edge"
	var full atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if full.Load() {
			io.WriteString(w, `proxies:
  - {name: Edge, type: ss, server: 192.0.2.8, port: 443, cipher: aes-128-gcm, password: sample}
proxy-groups:
  - {name: Pick, type: select, proxies: [Edge]}
rules:
  - MATCH,Pick
`)
			return
		}
		io.WriteString(w, base64.StdEncoding.EncodeToString([]byte(links)))
	}))
	defer srv.Close()
	for _, startFull := range []bool{false, true} {
		full.Store(startFull)
		s := newTestRPCServer(t)
		if _, err := s.importSubscriptionURLWithOptions(srv.URL, "fixture", "FULL_CONFIG", "", false, 24); err != nil {
			t.Fatal(err)
		}
		group, ok := s.store.GetGroup(s.store.Settings().SelectedGroupId)
		if !ok || len(s.groupProfiles(group.ID)) != 1 {
			t.Fatal("missing subscription")
		}
		before := s.store.Snapshot()
		full.Store(false)
		_, err := s.refreshSubscriptionGroup(group)
		if startFull {
			if err == nil || !reflect.DeepEqual(before, s.store.Snapshot()) {
				t.Fatal("node list replaced an existing policy document")
			}
		} else if err != nil {
			t.Fatal(err)
		}
	}
}

func TestSubscriptionCompatibilityPolicyUserAgent(t *testing.T) {
	var fetching atomic.Bool
	var fallback atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		io.WriteString(w, "proxies:\n  - {name: Edge, type: ss, server: 192.0.2.8, port: 443, cipher: aes-128-gcm, password: sample}\n")
		if fetching.Load() {
			if req.UserAgent() == "Fixture" {
				return
			}
			fallback.Store(true)
		}
		io.WriteString(w, "proxy-groups:\n  - {name: Pick, type: select, proxies: [Edge]}\nrules:\n  - MATCH,Pick\n")
	}))
	defer srv.Close()
	s := newTestRPCServer(t)
	if _, err := s.importSubscriptionURLWithOptions(srv.URL, "fixture", "FULL_CONFIG", "Fixture", false, 24); err != nil {
		t.Fatal(err)
	}
	grp, ok := s.store.GetGroup(s.store.Settings().SelectedGroupId)
	if !ok || !s.hasSubscriptionPolicies(grp) {
		t.Fatal("missing full configuration")
	}
	fetching.Store(true)
	if _, err := s.refreshSubscriptionGroup(grp); err != nil || !fallback.Load() || !s.hasSubscriptionPolicies(grp) {
		t.Fatalf("did not recover policies with fallback UA: %v", err)
	}
}
