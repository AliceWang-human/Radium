package rpc

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacExplicitConnect(t *testing.T) {
	s, driver := continuityServer(t)
	s.state = model.StateStopped
	start := Request{Method: "core/start", Params: json.RawMessage(`{"macMode":"systemProxy"}`)}
	dual := Request{Method: "core/start", Params: json.RawMessage(`{"macMode":"tun"}`)}
	for _, params := range []string{`{"macMode":"bad"}`, `{"macMode":true}`, `{"macMode":null}`, `{"macMode":""}`} {
		if _, err := s.dispatch(start.Method, json.RawMessage(params)); err == nil {
			t.Fatal("invalid mode accepted", params)
		}
	}
	if !model.IsMacRelease() {
		for _, req := range []Request{start, dual} {
			if _, err := s.streamDispatch(req)(); err == nil {
				t.Fatal("Lab accepted takeover")
			}
		}
		return
	}
	save := func(proxy, tun bool) {
		t.Helper()
		if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
			st.OutboundMode = "DIRECT"
			st.PolicyGroupsEnabled = false
			st.SystemProxyEnabled = proxy
			st.TunEnabled = tun
		}); err != nil {
			t.Fatal(err)
		}
	}
	save(false, false)
	original := s.store.Settings()
	checkUnchanged := func() {
		t.Helper()
		if driver.active || s.engine.IsRunning() || s.state != model.StateStopped || !reflect.DeepEqual(s.store.Settings(), original) {
			t.Fatal("failed start changed proxy, engine or settings")
		}
	}
	s.proxyRecoveryPending.Store(true)
	if _, err := s.streamDispatch(start)(); !errors.Is(err, errMacProxyPending) {
		t.Fatal("pending recovery", err)
	}
	s.proxyRecoveryPending.Store(false)
	checkUnchanged()
	if _, err := s.streamDispatch(dual)(); !errors.Is(err, errMacTunPermission) {
		t.Fatal("dual without grant", err)
	}
	checkUnchanged()
	queued := s.streamDispatch(start)
	if _, err := s.streamDispatch(Request{Method: "core/stop"})(); err != nil {
		t.Fatal(err)
	}
	if _, err := queued(); !errors.Is(err, errMacStartCancelled) {
		t.Fatal("cancelled start", err)
	}
	checkUnchanged()
	driver.failAt = 1
	if _, err := s.dispatch(start.Method, start.Params); err == nil {
		t.Fatal("accepted failed takeover")
	}
	checkUnchanged()
	for _, prev := range [][2]bool{{false, false}, {true, true}, {false, true}, {true, false}} {
		save(prev[0], prev[1])
		got, err := s.streamDispatch(start)()
		if err != nil {
			t.Fatal(err)
		}
		snap := got.(model.StateSnapshot)
		if !driver.active || !snap.Settings.SystemProxyEnabled || snap.Settings.TunEnabled || !snap.Status.SystemProxyActive || snap.Status.TunActive || snap.Status.State != model.StateRunning {
			t.Fatalf("bad start from %v: %+v", prev, snap.Status)
		}
		checks := driver.starts
		if _, err := s.dispatch(start.Method, start.Params); err != nil || driver.starts != checks {
			t.Fatal("duplicate start", err)
		}
		got, err = s.dispatch("core/stop", nil)
		if err != nil {
			t.Fatal(err)
		}
		stopped := got.(model.StateSnapshot).Status
		if driver.active || stopped.SystemProxyActive || stopped.TunActive || stopped.State != model.StateStopped {
			t.Fatal("stop left active takeover")
		}
	}
	save(false, false)
	if _, err := s.dispatch("core/start", json.RawMessage(`{}`)); err != nil || !s.engine.IsRunning() || driver.active {
		t.Fatal("legacy explicit local-only start", err)
	}
}

func TestMacFailedConnectKeepsListenerUntilRestore(t *testing.T) {
	if !model.IsMacRelease() {
		t.Skip("requires proxy driver")
	}
	for _, reload := range []bool{false, true} {
		s, d := continuityServer(t)
		s.state = model.StateStopped
		prev, err := s.store.UpdateSettings(func(st *model.AppSettings) {
			st.OutboundMode = "DIRECT"
			st.SystemProxyEnabled = false
		})
		if err != nil {
			t.Fatal(err)
		}
		d.failAt, d.denyRollback = 1, true
		if reload {
			if err := s.startCore(); err != nil {
				t.Fatal(err)
			}
			_, err = s.dispatch("settings/update", json.RawMessage(`{"settings":{"systemProxyEnabled":true},"fields":["systemProxyEnabled"],"reloadIfRunning":true}`))
		} else {
			_, err = s.dispatch("core/start", json.RawMessage(`{"macMode":"systemProxy"}`))
		}
		if !errors.Is(err, errMacProxyPending) || !s.proxyRecoveryPending.Load() || s.activeSysProxy || !d.active || !checkLocalHandshake(prev.MixedPort) || s.store.Settings().SystemProxyEnabled {
			t.Fatalf("reload=%v uncertain takeover reported success or lost listener: %v", reload, err)
		}
		d.deny = false
		if err = s.stopCore(); err != nil || d.active || s.proxyRecoveryPending.Load() || s.engine.IsRunning() {
			t.Fatal("recovery retry", err)
		}
	}
}
