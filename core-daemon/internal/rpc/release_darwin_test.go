//go:build mac_release

package rpc

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacReleaseSwitchGuards(t *testing.T) {
	s := newIsolatedRPCServer(t)
	before := s.store.Settings()
	called := false
	s.sysProxy = &sysProxyDriver{isActive: func() bool { return false }, enable: func(string, int, []string, string) error { called = true; return nil }}
	for _, tc := range []struct {
		proxy, tun, pending bool
		want                error
	}{
		{true, true, false, errMacTunPermission},
		{true, true, true, errMacProxyPending},
		{false, true, false, errMacTunPermission},
		{true, false, true, errMacProxyPending},
		{false, true, true, errMacProxyPending},
	} {
		s.proxyRecoveryPending.Store(tc.pending)
		msg := fmt.Sprintf(`{"settings":{"tunEnabled":%t,"systemProxyEnabled":%t,"mixedPort":20123},"fields":["systemProxyEnabled","tunEnabled","mixedPort"]}`, tc.tun, tc.proxy)
		if _, err := s.dispatch("settings/update", json.RawMessage(msg)); !errors.Is(err, tc.want) {
			t.Fatalf("want %v got %v", tc.want, err)
		}
		if called || !reflect.DeepEqual(before, s.store.Settings()) {
			t.Fatal("rejection had side effects")
		}
	}
}

func TestMacReleaseProxyTransaction(t *testing.T) {
	s := newIsolatedRPCServer(t)
	var active, denyClear bool
	var ops []string
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return active },
		enable: func(h string, p int, b []string, sid string) error {
			if h != "127.0.0.1" || p != 17891 || sid != "" {
				t.Error("wrong endpoint")
			}
			active = true
			ops = append(ops, "enable")
			return nil
		},
		disable: func(string) error {
			ops = append(ops, "disable")
			if denyClear {
				return errors.New("mock permission denied")
			}
			active = false
			return nil
		},
	}
	change := func(enable bool) error {
		_, err := s.dispatch("settings/update", json.RawMessage(fmt.Sprintf(`{"fields":["systemProxyEnabled"],"settings":{"systemProxyEnabled":%t}}`, enable)))
		return err
	}
	if err := change(true); err != nil || len(ops) != 0 {
		t.Fatal("stopped preference touched network", err)
	}
	if err := change(false); err != nil {
		t.Fatal(err)
	}
	if err := s.engine.Start(`{"outbounds":[{"type":"direct","tag":"direct"}]}`); err != nil {
		t.Fatal(err)
	}
	defer s.engine.Stop()
	s.state = model.StateRunning
	s.activeConfigJSON = `{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":18888}]}`
	if err := change(true); err == nil || !strings.Contains(err.Error(), "mac_proxy_listener_required") || len(ops) > 0 {
		t.Fatal("foreign listener accepted", err)
	}
	s.activeConfigJSON = `{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":17891}]}`
	if err := change(true); err != nil || !active || !s.activeSysProxy || s.activeSysProxyTarget != "127.0.0.1:17891" {
		t.Fatal(err)
	}
	denyClear = true
	if err := change(false); err == nil || !s.store.Settings().SystemProxyEnabled || !s.currentStatus().ProxyRecoveryPending || !s.engine.IsRunning() {
		t.Fatal("failed restore lost session or record")
	}
	denyClear = false
	s.dataDir = t.TempDir()
	if err := change(false); err != nil || active || s.currentStatus().ProxyRecoveryPending || s.activeSysProxy {
		t.Fatal("restore retry failed", err)
	}
	if !reflect.DeepEqual(ops, []string{"enable", "disable", "disable"}) {
		t.Fatal(ops)
	}
}

// Use a live, ephemeral mixed listener, but replace every preference operation
// with an in-memory driver. No destination is ever requested by the probe.
func TestMacReleaseLiveListenerAndRejectedTransitions(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s := newIsolatedRPCServer(t)
	s.dataDir = t.TempDir()
	s.rules = engine.NewRuleSetManager(s.dataDir, filepath.Join("..", "..", "..", "app", "src", "main", "assets", "rulesets"))
	reserved, port := testPortListener(t)
	if err := reserved.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := s.store.UpdateSettings(func(st *model.AppSettings) { st.MixedPort = port; st.OutboundMode = "DIRECT" })
	if err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf(`{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":%d}],"outbounds":[{"type":"direct","tag":"direct"}]}`, port)
	active, edits := false, 0
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return active },
		enable: func(h string, p int, _ []string, _ string) error {
			if h != "127.0.0.1" || p != port || !checkLocalHandshake(port) {
				return errors.New("wrong listener")
			}
			edits++
			active = true
			return nil
		},
		disable: func(string) error {
			if active {
				edits++
				active = false
			}
			return nil
		},
	}
	if err = s.engine.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer s.engine.Stop()
	s.activeConfigJSON = cfg
	s.state = model.StateRunning
	if _, err = s.dispatch("settings/update", json.RawMessage(`{"settings":{"systemProxyEnabled":true},"fields":["systemProxyEnabled"]}`)); err != nil || !active {
		t.Fatal("activation failed", err)
	}
	_, busy := testPortListener(t)
	for _, tc := range []struct{ body, code string }{
		{`{"settings":{"tunEnabled":true,"systemProxyEnabled":false},"fields":["tunEnabled","systemProxyEnabled"],"reloadIfRunning":true}`, "mac_tun_authorization_required"},
		{fmt.Sprintf(`{"settings":{"mixedPort":%d},"fields":["mixedPort"]}`, busy), "local_port_busy"},
		{`{"settings":{"tunEnabled":true},"fields":["tunEnabled"]}`, "mac_tun_authorization_required"},
	} {
		if _, err = s.dispatch("settings/update", json.RawMessage(tc.body)); err == nil || !strings.Contains(err.Error(), tc.code) {
			t.Fatalf("expected %s, got %v", tc.code, err)
		}
		st := s.store.Settings()
		if !checkLocalHandshake(port) || !st.SystemProxyEnabled || st.TunEnabled || st.MixedPort != port || !active || edits != 1 {
			t.Fatal("losing a working session on rejected edit")
		}
	}
	if err := s.stopCore(); err != nil || active || edits != 2 || s.engine.IsRunning() {
		t.Fatal("shutdown did not restore proxy", err)
	}
}

func TestMacReleaseFailedActivationAndCleanup(t *testing.T) {
	s, d := continuityServer(t)
	g, port := continuitySubscription(t, s, "NODES_ONLY")
	runContinuity(t, s, "RULE")
	initial := s.store.Profiles()
	d.failAt = d.starts + 1
	d.denyRollback = true
	port.Store(2081)
	if _, err := s.refreshSubscriptionGroup(g); !errors.Is(err, errMacProxyPending) {
		t.Fatalf("expected pending error: %v", err)
	}
	saved, _ := s.store.GetGroup(g.ID)
	if saved.LastUpdatedMs != g.LastUpdatedMs || !reflect.DeepEqual(initial, s.store.Profiles()) || !s.proxyRecoveryPending.Load() || !checkLocalHandshake(s.store.Settings().MixedPort) {
		t.Fatal("failed activation published data or lost listener")
	}
	d.deny = false
	if err := s.stopCore(); err != nil || s.proxyRecoveryPending.Load() {
		t.Fatalf("stop retry: %v", err)
	}
}
