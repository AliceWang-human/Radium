package rpc

import (
	"bufio"
	"encoding/json"
	"errors"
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

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

// No native preferences, external hosts, fixed listening ports or saved credentials.
type continuityDriver struct {
	active, deny, denyRollback bool
	starts, stops, failAt      int
}

func continuityServer(t *testing.T) (*Server, *continuityDriver) {
	t.Helper()
	s := newTestRPCServer(t)
	d := new(continuityDriver)
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return d.active },
		enable: func(string, int, []string, string) error {
			d.starts++
			if !model.IsMacRelease() {
				t.Fatal("Lab attempted system takeover")
			}
			if d.starts == d.failAt {
				if d.denyRollback {
					d.active = true
					d.deny = true
				}
				return errors.New("simulated late activation failure")
			}
			d.active = true
			return nil
		},
		disable: func(string) error {
			d.stops++
			if d.deny && d.active {
				return errors.New("simulated busy preferences")
			}
			d.active = false
			return nil
		},
	}
	t.Cleanup(func() { d.deny = false; _ = s.stopCore() })
	return s, d
}

func runContinuity(t *testing.T, s *Server, mode string) {
	t.Helper()
	_, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.OutboundMode = mode
		st.PolicyGroupsEnabled = false
		st.SystemProxyEnabled = model.IsMacRelease()
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.startCore(); err != nil {
		t.Fatal(err)
	}
}

// Exercise the exact same already-established HTTP CONNECT tunnel on both
// sides of each action. A replacement listener cannot pass this assertion.
func persistentTunnel(t *testing.T, s *Server) func() {
	t.Helper()
	check, _ := persistentTunnelConn(t, s)
	return check
}

func persistentTunnelConn(t *testing.T, s *Server) (func(), net.Conn) {
	t.Helper()
	origin, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { origin.Close() })
	go func() {
		c, err := origin.Accept()
		if err == nil {
			defer c.Close()
			io.Copy(c, c)
		}
	}()
	c, err := net.DialTimeout("tcp4", localAddress(s.store.Settings().MixedPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", origin.Addr(), origin.Addr())
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, &http.Request{Method: "CONNECT"})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("test tunnel: %v %v", resp, err)
	}
	check := func() {
		t.Helper()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := io.WriteString(c, "alive\n"); err != nil {
			t.Fatal(err)
		}
		if line, err := r.ReadString('\n'); err != nil || line != "alive\n" {
			t.Fatalf("tunnel lost: %q %v", line, err)
		}
	}
	check()
	return check, c
}

func TestMacContinuityRepeatedActions(t *testing.T) {
	s, d := continuityServer(t)
	runContinuity(t, s, "DIRECT")
	check := persistentTunnel(t, s)
	gen, before := s.runtimeGen, *d
	for range 3 {
		if _, err := s.dispatch("core/start", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := s.dispatch("settings/update", json.RawMessage(`{"settings":{"outboundMode":"DIRECT"},"fields":["outboundMode"],"reloadIfRunning":true}`)); err != nil {
			t.Fatal(err)
		}
		check()
	}
	if gen != s.runtimeGen || *d != before {
		t.Fatal("repeated actions touched the runtime")
	}
}

func TestMacContinuityFailedStopAndRetry(t *testing.T) {
	s, d := continuityServer(t)
	if !model.IsMacRelease() {
		runContinuity(t, s, "DIRECT")
		check := persistentTunnel(t, s)
		if _, err := s.dispatch("settings/update", json.RawMessage(`{"settings":{"systemProxyEnabled":true},"fields":["systemProxyEnabled"]}`)); err == nil || d.active || d.starts != 0 {
			t.Fatal("Lab accepted system mode")
		}
		check()
		return
	}
	runContinuity(t, s, "DIRECT")
	check := persistentTunnel(t, s)
	gen, since := s.runtimeGen, s.connectedSinceMs
	d.deny = true
	for _, operation := range []string{"core/stop", "core/stop", "core/reload"} {
		if _, err := s.dispatch(operation, nil); err == nil {
			t.Fatal("restore failure ignored")
		}
		if s.runtimeGen != gen || s.connectedSinceMs != since || s.state != model.StateRunning || !s.proxyRecoveryPending.Load() || !d.active || !strings.Contains(s.lastError, macRestoreFailed) {
			t.Fatal("lost live session during rejected stop")
		}
		check()
	}
	d.deny = false
	if err := s.stopCore(); err != nil {
		t.Fatal(err)
	}
	if s.engine.IsRunning() || d.active || s.proxyRecoveryPending.Load() || s.lastError != "" {
		t.Fatal("retry failed")
	}
}

func continuitySubscription(t *testing.T, s *Server, mode string) (model.ProxyGroup, *atomic.Int32) {
	t.Helper()
	port := new(atomic.Int32)
	port.Store(1080)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "proxies:\n  - {name: Stable, type: socks5, server: 127.0.0.1, port: %d}\n", port.Load())
		if mode == "FULL_CONFIG" {
			io.WriteString(w, "proxy-groups:\n  - {name: Main, type: select, proxies: [Stable]}\nrules:\n  - MATCH,Main\n")
		}
	}))
	t.Cleanup(server.Close)
	if _, err := s.importSubscriptionURLWithOptions(server.URL, "Isolated", mode, "", true, 1); err != nil {
		t.Fatal(err)
	}
	for _, g := range s.store.Groups() {
		if g.Type == model.GroupSubscription {
			g.LastUpdatedMs = model.NowMs() - 7200000
			if _, err := s.store.UpdateGroup(g); err != nil {
				t.Fatal(err)
			}
			return g, port
		}
	}
	t.Fatal("missing subscription")
	return model.ProxyGroup{}, port
}

func TestMacContinuityNodeAndLastRemoval(t *testing.T) {
	s, d := continuityServer(t)
	g, _ := continuitySubscription(t, s, "NODES_ONLY")
	runContinuity(t, s, "RULE")
	id := s.activeProfileID
	gen := s.runtimeGen
	params := json.RawMessage(fmt.Sprintf(`{"profileId":%d}`, id))
	if _, err := s.dispatch("profile/select", params); err != nil || s.runtimeGen != gen {
		t.Fatalf("same node restarted: %v", err)
	}
	if model.IsMacRelease() {
		d.deny = true
		for _, op := range []struct {
			method string
			args   json.RawMessage
		}{
			{"profile/delete", params}, {"group/delete", json.RawMessage(fmt.Sprintf(`{"groupId":%d,"confirmed":true,"revision":%d,"baseRevision":%q}`, g.ID, s.stateSnapshot().ConfigRevision, editRevisionFor(t, s, g.ID)))},
		} {
			if _, err := s.dispatch(op.method, op.args); err == nil {
				t.Fatal("unrestored deletion committed")
			}
			if _, ok := s.store.GetProfile(id); !ok || s.runtimeGen != gen || !d.active || !s.engine.IsRunning() {
				t.Fatal("lost node or session")
			}
		}
		d.deny = false
	}
	if _, err := s.dispatch("profile/delete", params); err != nil || s.engine.IsRunning() || d.active {
		t.Fatalf("final removal failed: %v", err)
	}
}

func TestMacContinuitySubscription(t *testing.T) {
	for _, mode := range []string{"NODES_ONLY", "FULL_CONFIG"} {
		t.Run(mode, func(t *testing.T) {
			s, d := continuityServer(t)
			g, port := continuitySubscription(t, s, mode)
			runContinuity(t, s, "RULE")
			gen, initial, driver := s.runtimeGen, s.store.Profiles(), *d
			port.Store(2081)
			if got := s.checkAndAutoUpdateDueSubscriptions(); got != 0 {
				t.Fatalf("automatic change interrupted a live session: %d", got)
			}
			after, _ := s.store.GetGroup(g.ID)
			if !reflect.DeepEqual(initial, s.store.Profiles()) || after.LastUpdatedMs != g.LastUpdatedMs || s.runtimeGen != gen || *d != driver || !s.engine.IsRunning() {
				t.Fatal("deferred change affected state")
			}
			if !reflect.DeepEqual(s.stateSnapshot().DeferredSubscriptionIDs, []int64{g.ID}) {
				t.Fatal("missing deferred notice")
			}
			if !checkLocalHandshake(s.store.Settings().MixedPort) {
				t.Fatal("lost listener")
			}
			if model.IsMacRelease() {
				d.failAt = d.starts + 1
				old := s.activeConfigJSON
				if _, err := s.refreshSubscriptionGroup(g); err == nil || !strings.Contains(err.Error(), "simulated late") {
					t.Fatalf("late failure: %v", err)
				}
				saved, err := store.Open(s.dataDir)
				if err != nil {
					t.Fatal(err)
				}
				disk, _ := saved.GetGroup(g.ID)
				if !reflect.DeepEqual(initial, saved.Profiles()) || disk.LastUpdatedMs != g.LastUpdatedMs || s.activeConfigJSON != old || !s.engine.IsRunning() || !d.active {
					t.Fatal("failed refresh replaced working data")
				}
			}
			if err := s.stopCore(); err != nil {
				t.Fatal(err)
			}
			if _, err := s.refreshSubscription(g, true); err != nil {
				t.Fatal(err)
			}
			after, _ = s.store.GetGroup(g.ID)
			if len(s.stateSnapshot().DeferredSubscriptionIDs) != 0 {
				t.Fatal("stale deferred notice")
			}
			if after.LastUpdatedMs <= g.LastUpdatedMs || reflect.DeepEqual(initial, s.store.Profiles()) || s.engine.IsRunning() {
				t.Fatal("stopped refresh failed to publish")
			}
		})
	}
}

func TestMacContinuityStaleCommit(t *testing.T) {
	s, _ := continuityServer(t)
	runContinuity(t, s, "DIRECT")
	check := persistentTunnel(t, s)
	staged, commit := s.store.PrepareSubscription()
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) { st.AutoLightweight = !st.AutoLightweight }); err != nil {
		t.Fatal(err)
	}
	if _, err := s.publishMacSubscription(staged, commit, nil, true); !errors.Is(err, store.ErrStagedRevisionConflict) {
		t.Fatalf("stale commit: %v", err)
	}
	check()
}

func TestMacContinuityUnrelatedRefresh(t *testing.T) {
	s, d := continuityServer(t)
	g, port := continuitySubscription(t, s, "NODES_ONLY")
	runContinuity(t, s, "DIRECT")
	check := persistentTunnel(t, s)
	before := *d
	port.Store(2081)
	if updated := s.checkAndAutoUpdateDueSubscriptions(); updated != 1 {
		t.Fatal("unrelated update should publish")
	}
	group, _ := s.store.GetGroup(g.ID)
	if group.LastUpdatedMs <= g.LastUpdatedMs || *d != before || len(s.stateSnapshot().DeferredSubscriptionIDs) != 0 {
		t.Fatal("background update changed proxy or failed to publish")
	}
	check()
}

func TestMacContinuitySubscriptionDecisions(t *testing.T) {
	s, driver := continuityServer(t)
	g, port := continuitySubscription(t, s, "NODES_ONLY")
	runContinuity(t, s, "RULE")
	generation := s.runtimeGen
	before := *driver
	result, err := s.refreshSubscriptionGroup(g)
	if err != nil || result["impact"] != "unchanged" && result["impact"] != "metadata" || generation != s.runtimeGen || *driver != before {
		t.Fatalf("unchanged: %v, %v", result["impact"], err)
	}
	port.Store(2095)
	g, _ = s.store.GetGroup(g.ID)
	result, err = s.refreshSubscriptionGroup(g)
	if err != nil || result["impact"] != "node" && result["impact"] != "selection" || generation == s.runtimeGen {
		t.Fatalf("changed selected node: %v, %v", result["impact"], err)
	}
}
