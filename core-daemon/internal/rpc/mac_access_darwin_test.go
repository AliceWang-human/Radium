package rpc

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacPerAppEditWithoutTakeover(t *testing.T) {
	s := newIsolatedRPCServer(t)
	const selection = `{"settings":{"perAppEnabled":true,"perAppBypassMode":true,"perAppEntries":[{"enabled":true,"matchMode":"bundle_prefix","execPath":"/Applications/Example.app"}]},"fields":["perAppEnabled","perAppBypassMode","perAppEntries"]}`
	_, err := s.dispatch("settings/update", json.RawMessage(selection))
	if !model.IsMacRelease() {
		if err == nil || s.store.Settings().PerAppEnabled {
			t.Fatal("Lab accepted application routing")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, bypass := range []bool{false, true} {
		b, _ := json.Marshal(map[string]any{"settings": map[string]bool{"perAppBypassMode": bypass}, "fields": []string{"perAppBypassMode"}})
		if _, err = s.dispatch("settings/update", b); err != nil {
			t.Fatal(err)
		}
		got := s.store.Settings()
		if !got.PerAppEnabled || got.PerAppBypassMode != bypass || (len(got.PerAppEntries) == 1) != bypass ||
			got.SystemProxyEnabled || got.TunEnabled || s.engine.IsRunning() || s.state != model.StateStopped {
			t.Fatal("list switching failed or changed network state")
		}
	}
	if !s.stateSnapshot().Status.MacNetwork.PerApp {
		t.Fatal("release did not advertise the feature")
	}
}

func TestMacRevokeOnlyWhenIdle(t *testing.T) {
	s := newIsolatedRPCServer(t)
	deny := func(string) error { t.Fatal("unexpected authorization"); return nil }
	if !model.IsMacRelease() {
		if s.revokeMacService(deny) == nil {
			t.Fatal("unexpected Lab authorization")
		}
		return
	}
	for _, mode := range []model.CoreState{model.StateStarting, model.StateRunning, model.StateStopping} {
		s.state = mode
		if !errors.Is(s.revokeMacService(deny), errMacServiceBusy) {
			t.Fatal(mode)
		}
	}
	s.state = model.StateStopped
	for _, flag := range []*bool{&s.activeSysProxy, &s.tunActive, &s.wantRunningAfterRecovery, &s.pendingResume.active, &s.pendingHeal.active, &s.macStopDeferred} {
		*flag = true
		if s.revokeMacService(deny) == nil {
			t.Fatal("ignored live network state")
		}
		*flag = false
	}
	s.proxyRecoveryPending.Store(true)
	if !errors.Is(s.revokeMacService(deny), errMacProxyPending) {
		t.Fatal("ignored recovery")
	}
	s.proxyRecoveryPending.Store(false)
	s.opMu.Lock()
	if s.revokeMacService(deny) == nil {
		t.Fatal("ignored transition")
	}
	s.opMu.Unlock()
}

func TestMacRevokeInvalidatesQueuedStartAndPreservesRules(t *testing.T) {
	if !model.IsMacRelease() {
		return
	}
	s := newIsolatedRPCServer(t)
	if _, err := s.store.UpdateSettings(func(a *model.AppSettings) {
		a.TunEnabled = true
		a.PerAppEnabled = true
		a.PerAppEntries = []model.PerAppEntry{{Name: "Example", Enabled: true}}
	}); err != nil {
		t.Fatal(err)
	}
	cancel := errors.New("cancelled")
	if !errors.Is(s.revokeMacService(func(string) error { return cancel }), cancel) || !s.store.Settings().TunEnabled {
		t.Fatal("cancelled prompt modified the saved mode")
	}
	queued := s.streamDispatch(Request{Method: "core/start"})
	var during func() (any, error)
	err := s.revokeMacService(func(string) error {
		if !s.opMu.TryLock() {
			t.Fatal("approval blocked quit")
		}
		s.opMu.Unlock()
		if s.revokeMacService(func(string) error { t.Fatal("duplicate approval"); return nil }) == nil {
			t.Fatal("duplicate request")
		}
		during = s.streamDispatch(Request{Method: "core/start"})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, start := range []func() (any, error){queued, during} {
		if _, err := start(); !errors.Is(err, errMacStartCancelled) {
			t.Fatalf("start during revoke: %v", err)
		}
	}
	got := s.store.Settings()
	if got.TunEnabled || got.SystemProxyEnabled || !got.PerAppEnabled || len(got.PerAppEntries) != 1 || s.macStops.Load() != 0 {
		t.Fatal("revocation did not preserve lists or clear mode and busy state")
	}
}
