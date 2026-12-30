package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/operation"
)

func TestMacQuitCancelsMeasurementsAcrossWriteFreeze(t *testing.T) {
	if !model.IsMacRelease() {
		t.Skip("mac release only")
	}
	s, _ := continuityServer(t)
	cc := &clientConn{}
	defer s.operations.Release(cc)
	var pending []action
	for _, method := range []string{"egress/inspect", "urltest/batch", "policy/testGroup", "tailscale/ping"} {
		pending = append(pending, s.scheduleRequest(cc, Request{Method: method, Params: json.RawMessage(`{}`)}))
	}
	if _, err := s.scheduleRequest(cc, Request{Method: "core/freezeWrites"})(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.scheduleRequest(cc, Request{Method: "core/stop"})(); err != nil {
		t.Fatal(err)
	}
	for _, p := range pending {
		if _, err := p(); !errors.Is(err, errMacProbeCancelled) {
			t.Fatal("probe not cancelled", err)
		}
	}
}

func TestMacStopCancelsEgressAcrossWriteFreeze(t *testing.T) {
	if !model.IsMacRelease() {
		t.Skip("mac release only")
	}
	s, _ := continuityServer(t)
	cc := &clientConn{}
	defer s.operations.Release(cc)
	// These actions are deliberately delayed until after Stop. The test does
	// not contact an IP provider or rely on an actual network timeout.
	probe := Request{Method: "egress/inspect", Params: json.RawMessage(`{"idleOnce":true}`)}
	idle := s.scheduleRequest(cc, probe)
	live := s.scheduleRequest(cc, Request{Method: "egress/inspect"})
	active := s.macProbeContext()
	if _, err := s.scheduleRequest(cc, Request{Method: "core/freezeWrites"})(); err != nil {
		t.Fatalf("read-only IP lookup prevented quit: %v", err)
	}
	for _, req := range []Request{probe, {Method: "settings/update"}} {
		if _, err := s.scheduleRequest(cc, req)(); !errors.Is(err, operation.ErrBusy) {
			t.Fatalf("admitted %s after freeze: %v", req.Method, err)
		}
	}
	stop := s.scheduleRequest(cc, Request{Method: "core/stop"})
	if active.Err() == nil {
		t.Fatal("active egress lookup survived Stop")
	}
	if _, err := stop(); err != nil {
		t.Fatal(err)
	}
	for _, call := range []action{idle, live} {
		if _, err := call(); !errors.Is(err, errMacProbeCancelled) {
			t.Fatalf("late lookup started after Stop: %v", err)
		}
	}
	if _, err := s.scheduleRequest(cc, Request{Method: "core/thawWrites"})(); err != nil {
		t.Fatal(err)
	}
	write := s.scheduleRequest(cc, Request{Method: "settings/update", Params: json.RawMessage(`{"fields":[]}`)})
	if _, err := s.scheduleRequest(cc, Request{Method: "core/freezeWrites"})(); !errors.Is(err, operation.ErrBusy) {
		t.Fatalf("pending write did not block quit: %v", err)
	}
	_, _ = write()
}

func TestMacStopCancelsMeasurementsInWireOrder(t *testing.T) {
	s, _ := continuityServer(t)
	active, cancel := context.WithTimeout(s.macProbeContext(), time.Minute)
	defer cancel()
	// An empty batch has no destinations and never creates a test engine.
	req := Request{Method: "urltest/batch", Params: json.RawMessage(`{"profileIds":[]}`)}
	queued := s.streamDispatch(req)
	stop := s.streamDispatch(Request{Method: "core/stop"})
	if !errors.Is(active.Err(), context.Canceled) {
		t.Fatal("in-flight probe was not cancelled when Stop arrived")
	}
	during := s.streamDispatch(req)
	if _, err := stop(); err != nil {
		t.Fatal(err)
	}
	for _, call := range []func() (any, error){queued, during} {
		if _, err := call(); !errors.Is(err, errMacProbeCancelled) {
			t.Fatalf("delayed probe started after Stop: %v", err)
		}
	}
	if _, err := s.streamDispatch(req)(); err != nil || s.macProbeContext().Err() != nil {
		t.Fatalf("a new user-requested probe could not run: %v", err)
	}
}

// Schedule in wire order and deliberately run workers out of order.
func TestMacStopWinsDelayedStart(t *testing.T) {
	s, d := continuityServer(t)
	runContinuity(t, s, "DIRECT")
	before := d.starts
	late := s.streamDispatch(Request{Method: "core/start"})
	stop := s.streamDispatch(Request{Method: "core/stop"})
	whileStopping := s.streamDispatch(Request{Method: "core/start"})
	if _, err := stop(); err != nil {
		t.Fatal(err)
	}
	for _, queued := range []func() (any, error){late, whileStopping} {
		if _, err := queued(); !errors.Is(err, errMacStartCancelled) {
			t.Fatalf("delayed start returned %v", err)
		}
	}
	if s.engine.IsRunning() || d.active || d.starts != before || s.macStops.Load() != 0 {
		t.Fatal("late worker reopened stopped session")
	}
	if _, err := s.streamDispatch(Request{Method: "core/start"})(); err != nil || !s.engine.IsRunning() {
		t.Fatalf("fresh start was blocked: %v", err)
	}
}

func TestMacStopRetryFromProxyCard(t *testing.T) {
	if !model.IsMacRelease() {
		return
	}
	s, d := continuityServer(t)
	runContinuity(t, s, "DIRECT")
	check, c := persistentTunnelConn(t, s)
	addr := localAddress(s.store.Settings().MixedPort)
	d.deny = true
	if _, err := s.dispatch("core/stop", nil); err == nil {
		t.Fatal("unexpected success while the proxy still needs its listener")
	}
	event := s.lastStatus.Load()
	if event == nil || !event.MacStopDeferred || !event.ProxyRecoveryPending || event.State != model.StateRunning {
		t.Fatalf("first failure event lost stop intent: %+v", event)
	}
	off := json.RawMessage(`{"settings":{"systemProxyEnabled":false},"fields":["systemProxyEnabled"]}`)
	if _, err := s.dispatch("settings/update", off); err == nil || !s.store.Settings().SystemProxyEnabled {
		t.Fatal("rejected retry overwrote the next connection mode")
	}
	check()
	late := s.streamDispatch(Request{Method: "core/start"})
	d.deny = false
	if _, err := s.dispatch("settings/update", off); err != nil {
		t.Fatal(err)
	}
	if _, err := late(); !errors.Is(err, errMacStartCancelled) {
		t.Fatalf("stale start survived recovery: %v", err)
	}
	st := s.currentStatus()
	if st.State != model.StateStopped || st.MacStopDeferred || st.ProxyRecoveryPending || st.SystemProxyActive ||
		st.TunActive || st.ConnectedSinceMs != 0 || st.ActiveProfileName != "" || st.LastError != "" ||
		d.active || s.engine.IsRunning() || s.macStops.Load() != 0 || !s.store.Settings().SystemProxyEnabled {
		t.Fatalf("incomplete stop or preference loss: %+v", st)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil || isTimeout(err) {
		t.Fatalf("established tunnel survived stop: %d, %v", n, err)
	}
	if probe, err := net.DialTimeout("tcp4", addr, 300*time.Millisecond); err == nil {
		probe.Close()
		t.Fatal("listener survived stop")
	}
	if err := s.startCore(); err != nil || !d.active {
		t.Fatalf("explicit restart did not restore the selected mode: %v", err)
	}
}

func isTimeout(err error) bool {
	var networkErr net.Error
	return errors.As(err, &networkErr) && networkErr.Timeout()
}

func TestMacStopProxyOffRetryKeepsLocalSession(t *testing.T) {
	if !model.IsMacRelease() {
		return
	}
	s, d := continuityServer(t)
	runContinuity(t, s, "DIRECT")
	check := persistentTunnel(t, s)
	off := json.RawMessage(`{"settings":{"systemProxyEnabled":false},"fields":["systemProxyEnabled"]}`)
	d.deny = true
	if _, err := s.dispatch("settings/update", off); err == nil || s.currentStatus().MacStopDeferred {
		t.Fatal("mode-only restore became a full stop")
	}
	d.deny = false
	if _, err := s.dispatch("settings/update", off); err != nil {
		t.Fatal(err)
	}
	check()
	if d.active || s.store.Settings().SystemProxyEnabled || !s.engine.IsRunning() || s.currentStatus().ProxyRecoveryPending {
		t.Fatal("proxy-only retry did not leave a working local listener")
	}
}

func TestMacStopPreemptsWakeEvenWhenRestoreDeferred(t *testing.T) {
	if !model.IsMacRelease() {
		return
	}
	s, d := continuityServer(t)
	runContinuity(t, s, "DIRECT")
	check := persistentTunnel(t, s)
	d.deny = true
	s.wantRunningAfterRecovery = true
	s.pendingResume.active = true
	s.pendingHeal.active = true
	if err := s.stopCore(); err == nil {
		t.Fatal("still owned, expected deferred restore")
	}
	if s.isRecoveryTargetLocked() || s.pendingResume.active || s.pendingHeal.active || !s.macStopDeferred || s.wantRunningAfterRecovery {
		t.Fatal("manual stop left recovery enabled")
	}
	if err := s.startCore(); !errors.Is(err, errMacProxyPending) {
		t.Fatalf("pending owner restarted: %v", err)
	}
	check()
	d.deny = false
	if err := s.stopCore(); err != nil || s.macStopDeferred || d.active || s.engine.IsRunning() {
		t.Fatalf("retry did not finish: %v", err)
	}
}

// Exercise a real engine with ephemeral loopback listeners, never real proxy settings.
func TestMacStopRepeatedReleasesListener(t *testing.T) {
	s, d := continuityServer(t)
	for n := 0; n < 100; n++ {
		runContinuity(t, s, "DIRECT")
		addr := localAddress(s.store.Settings().MixedPort)
		if !checkLocalHandshake(s.store.Settings().MixedPort) {
			t.Fatalf("cycle %d inbound unavailable", n)
		}
		if err := s.stopCore(); err != nil || s.engine.IsRunning() || d.active || s.state != model.StateStopped {
			t.Fatalf("cycle %d stop: %v", n, err)
		}
		if c, err := net.DialTimeout("tcp4", addr, 300*time.Millisecond); err == nil {
			c.Close()
			t.Fatalf("cycle %d listener survived", n)
		}
	}
}
