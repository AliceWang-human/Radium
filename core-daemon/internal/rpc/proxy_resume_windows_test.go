//go:build windows

package rpc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestBackgroundProxyRequiresDetachedRunningGeneration(t *testing.T) {
	s := newIsolatedRPCServer(t)
	s.state = model.StateRunning
	s.runtimeGen, s.powerEpoch = 8, 2
	s.activeSysProxy = true
	update := func(enabled bool, mode string) {
		t.Helper()
		if _, err := s.store.UpdateSettings(func(cfg *model.AppSettings) {
			cfg.AutoLightweight = true
			cfg.LightweightMode = mode
			cfg.SystemProxyEnabled = enabled
			cfg.MixedPort = 7890
		}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(gen, epoch uint64, want bool) {
		t.Helper()
		var called bool
		err := s.syncBackgroundProxy(gen, epoch, false, func(_ context.Context, target string, _ []string, clear bool) error {
			if clear || target != "127.0.0.1:7890" {
				t.Fatal(target)
			}
			called = true
			return nil
		})
		if err != nil || called != want {
			t.Fatalf("background check called=%v, want %v, err=%v", called, want, err)
		}
	}

	update(true, "CORE")
	check(8, 2, true)
	check(7, 2, false)
	check(8, 1, false)
	s.deviceSuspended = true
	check(8, 2, false)
	s.deviceSuspended = false
	s.clients = map[*clientConn]struct{}{{authed: true}: {}}
	check(8, 2, false)
	s.clients = nil
	s.state = model.StateStopped
	check(8, 2, false)
	var clears int
	clear := func(_ context.Context, target string, _ []string, remove bool) error {
		if !remove || target != "127.0.0.1:7890" {
			t.Fatal("unexpected cleanup target")
		}
		clears++
		return nil
	}
	s.wantRunningAfterRecovery = true
	s.syncBackgroundProxy(8, 2, true, clear)
	s.wantRunningAfterRecovery = false
	s.syncBackgroundProxy(8, 2, true, clear)
	if s.activeSysProxy {
		t.Fatal("successful cleanup retained the old proxy state")
	}
	s.activeSysProxy = true
	s.state = model.StateRunning
	s.syncBackgroundProxy(8, 2, true, clear)
	if clears != 1 {
		t.Fatalf("cleared %d times after failed recovery", clears)
	}
	update(true, "TRAY")
	check(8, 2, false)
	update(false, "CORE")
	check(8, 2, false)
}

func newDetachedProxyServer(t *testing.T) *Server {
	t.Helper()
	s := newTestPowerServer(t)
	s.store = newIsolatedRPCServer(t).store
	s.activeWinBridge = false
	s.activeSysProxy = true
	if _, err := s.store.UpdateSettings(func(cfg *model.AppSettings) {
		cfg.AutoLightweight = true
		cfg.LightweightMode = "CORE"
		cfg.SystemProxyEnabled = true
		cfg.MixedPort = 7890
	}); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestBackgroundProxyWaitReleasesLocksAndCancels(t *testing.T) {
	for _, stop := range []string{"shutdown", "suspend", "stop"} {
		t.Run(stop, func(t *testing.T) {
			s := newDetachedProxyServer(t)
			started := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				done <- s.syncBackgroundProxy(1, 0, false, func(ctx context.Context, _ string, _ []string, _ bool) error {
					close(started)
					<-ctx.Done()
					return ctx.Err()
				})
			}()
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("worker did not start")
			}
			if !s.opMu.TryLock() {
				t.Fatal("proxy helper held the core lock")
			}
			s.opMu.Unlock()
			switch stop {
			case "shutdown":
				close(s.stopCh)
			case "suspend":
				defer close(s.stopCh)
				s.HandlePowerEvent("suspend", "test")
			case "stop":
				defer close(s.stopCh)
				if err := s.stopCore(); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("unexpected result: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("worker ignored cancellation")
			}
		})
	}
}

func TestBackgroundProxyIgnoresLateClear(t *testing.T) {
	s := newDetachedProxyServer(t)
	defer close(s.stopCh)
	s.state = model.StateStopped
	err := s.syncBackgroundProxy(1, 0, true, func(_ context.Context, _ string, _ []string, _ bool) error {
		s.opMu.Lock()
		s.runtimeGen++
		s.state = model.StateRunning
		s.opMu.Unlock()
		return nil
	})
	if err != nil || !s.activeSysProxy {
		t.Fatalf("stale cleanup changed the new generation: %v", err)
	}
}

func TestBackgroundProxyWaitsForRecoveryExhaustion(t *testing.T) {
	s := newDetachedProxyServer(t)
	defer close(s.stopCh)
	s.networkProbeFn = func() networkReadiness { return networkReadiness{HasIPv4DefaultRoute: true} }
	cleared := make(chan bool, 2)
	driver := defaultSysProxyDriver
	driver.syncUser = func(_ context.Context, _ string, _ []string, clear bool) error {
		cleared <- clear
		return nil
	}
	s.sysProxy = &driver
	s.recoverCoreLockedFn = func() error {
		s.runtimeGen++
		s.state = model.StateStopped
		return errors.New("test restart failed")
	}
	s.executeControlledRecovery(1, 0, 0, "test", nil, false)
	s.opMu.Lock()
	pending := s.pendingResume
	waiting := s.currentStatus().SystemProxyWaiting
	s.opMu.Unlock()
	if !pending.active || !waiting || len(cleared) != 0 {
		t.Fatal("lost proxy during retry window")
	}
	s.executeControlledRecoveryWithBudget(pending.expectedGen, 0, 0, "test", nil, false, recoveryDelayedRetryMax, recoveryMaxTotalAttempts-1)
	select {
	case clear := <-cleared:
		if !clear {
			t.Fatal("attempted to restore an exhausted proxy")
		}
	case <-time.After(time.Second):
		t.Fatal("missing cleanup after exhaustion")
	}
	waitForCondition(t, time.Second, "owned proxy released", func() bool {
		s.opMu.Lock()
		defer s.opMu.Unlock()
		return !s.activeSysProxy && !s.currentStatus().SystemProxyWaiting
	})
}

func TestSystemProxyWaitingWithoutBridge(t *testing.T) {
	s := newTestPowerServer(t)
	defer close(s.stopCh)
	settings := model.AppSettings{SystemProxyEnabled: true}
	s.wantRunningAfterRecovery, s.recoveryCycleActive = true, true
	if !s.currentStatusWithSettings(settings).SystemProxyWaiting {
		t.Fatal("initial network wait should be visible without the bridge")
	}
	s.recoveryCycleActive = false
	s.pendingResume.active = true
	if !s.currentStatusWithSettings(settings).SystemProxyWaiting {
		t.Fatal("route timeout should keep the waiting indicator")
	}
	s.pendingResume.active = false
	s.wantRunningAfterRecovery = false
	if s.currentStatusWithSettings(settings).SystemProxyWaiting {
		t.Fatal("recovery left the system proxy waiting")
	}
}

func TestProxySessionRequiresInstallationOwner(t *testing.T) {
	if token, err := proxySessionToken(""); err == nil || token != 0 {
		t.Fatal("missing owner must never select an arbitrary desktop session")
	}
}

func TestServiceShutdownCleansProxyAcrossAllModes(t *testing.T) {
	cases := []struct {
		name            string
		autoLightweight bool
		lightweightMode string
		authedClient    bool
		activeSysProxy  bool
		wantTarget      string
	}{
		{"normal with UI attached", false, "TRAY", true, true, "127.0.0.1:7890"},
		{"normal with UI detached", false, "TRAY", false, true, "127.0.0.1:7890"},
		{"tray with UI attached", true, "TRAY", true, true, "127.0.0.1:7890"},
		{"tray with UI detached", true, "TRAY", false, true, "127.0.0.1:7890"},
		{"core with UI attached", true, "CORE", true, true, "127.0.0.1:7890"},
		{"core with UI detached", true, "CORE", false, true, "127.0.0.1:7890"},
		{"proxy inactive skips cleanup", false, "TRAY", false, false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newIsolatedRPCServer(t)
			s.state = model.StateRunning
			s.activeSysProxy = tc.activeSysProxy
			if _, err := s.store.UpdateSettings(func(cfg *model.AppSettings) {
				cfg.AutoLightweight = tc.autoLightweight
				cfg.LightweightMode = tc.lightweightMode
				cfg.SystemProxyEnabled = true
				cfg.MixedPort = 7890
			}); err != nil {
				t.Fatal(err)
			}
			if tc.authedClient {
				s.clients = map[*clientConn]struct{}{{authed: true}: {}}
			}
			s.opMu.Lock()
			ctx, cancel, target := s.beginShutdownProxyCleanupLocked()
			s.opMu.Unlock()
			if cancel != nil {
				defer cancel()
			}
			if tc.wantTarget == "" {
				if ctx != nil || target != "" {
					t.Fatalf("expected no shutdown cleanup, got target=%q", target)
				}
				return
			}
			if ctx == nil || target != tc.wantTarget {
				t.Fatalf("expected shutdown cleanup target %q, got ctx=%v target=%q", tc.wantTarget, ctx != nil, target)
			}
		})
	}
}

func TestCoreProbeStatusDoesNotAuthenticateOrCancelBackgroundProxy(t *testing.T) {
	s, err := NewServer(t.TempDir(), "", "")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer s.Shutdown()
	s.opMu.Lock()
	s.state = model.StateRunning
	_ = s.commitStatusLocked()
	s.opMu.Unlock()

	var canceled bool
	s.clientsMu.Lock()
	s.proxyCancel = func() { canceled = true }
	s.clientsMu.Unlock()

	stopCh := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.ServeTCPService(stopCh)
	}()
	defer func() {
		close(stopCh)
		<-errCh
	}()

	epPath := filepath.Join(s.dataDir, "service-endpoint.json")
	var ep ServiceEndpointFile
	waitForCondition(t, 2*time.Second, "service endpoint published", func() bool {
		raw, err := os.ReadFile(epPath)
		if err != nil {
			return false
		}
		return json.Unmarshal(raw, &ep) == nil && ep.Addr != "" && ep.Token != ""
	})

	// Unauthorized probe must be rejected.
	badConn, err := net.DialTimeout("tcp4", ep.Addr, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	reqBad, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "core/probeStatus", "params": map[string]string{"token": "wrong"}})
	_, _ = badConn.Write(append(reqBad, '\n'))
	badLine, err := bufio.NewReader(badConn).ReadBytes('\n')
	_ = badConn.Close()
	if err != nil {
		t.Fatalf("read bad probe: %v", err)
	}
	var badResp Response
	if err := json.Unmarshal(badLine, &badResp); err != nil || badResp.Error == nil || badResp.Error.Code != -32001 {
		t.Fatalf("expected -32001 unauthorized for bad token, got %s", string(badLine))
	}

	// Authorized probe returns live state without canceling detached proxy worker or marking client authed.
	conn, err := net.DialTimeout("tcp4", ep.Addr, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	reqGood, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "core/probeStatus", "params": map[string]string{"token": ep.Token}})
	_, _ = conn.Write(append(reqGood, '\n'))
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatalf("read good probe: %v", err)
	}
	var resp struct {
		Result struct {
			State              string `json:"state"`
			SystemProxyWaiting bool   `json:"systemProxyWaiting"`
			OpInProgress       bool   `json:"opInProgress"`
		} `json:"result"`
		Error *RPCError `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil || resp.Error != nil {
		t.Fatalf("unexpected probe response: %s", string(line))
	}
	if resp.Result.State != string(model.StateRunning) || resp.Result.OpInProgress {
		t.Fatalf("unexpected probe status: %+v", resp.Result)
	}
	if canceled {
		t.Fatal("core/probeStatus must never cancel detached wake proxy worker")
	}
	s.clientsMu.RLock()
	for c := range s.clients {
		if c.authed {
			s.clientsMu.RUnlock()
			t.Fatal("core/probeStatus must not mark probe client as authenticated desktop")
		}
	}
	s.clientsMu.RUnlock()
}
