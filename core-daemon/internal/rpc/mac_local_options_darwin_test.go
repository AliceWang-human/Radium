package rpc

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func TestMacLocalOptionsRequireExplicitEdits(t *testing.T) {
	s := newTestRPCServer(t)
	assertLocal := func(st model.AppSettings, low, dns bool) {
		t.Helper()
		if st.LowOverheadMode != low || st.CampusBootstrapEnabled != dns {
			t.Fatalf("local options = %t, %t, want %t, %t", st.LowOverheadMode, st.CampusBootstrapEnabled, low, dns)
		}
	}
	edit := func(raw json.RawMessage) {
		t.Helper()
		if _, err := s.dispatch("settings/update", raw); err != nil {
			t.Fatal(err)
		}
	}
	initial := s.store.Settings()
	assertLocal(initial, false, false)
	other := initial
	other.LowOverheadMode, other.CampusBootstrapEnabled = true, true
	assertLocal(model.MergeMacPortableSettings(initial, other), false, false)
	assertLocal(model.MergeMacPortableSettings(other, initial), true, true)
	portable := model.MacPortableSettings(other)
	for _, key := range []string{"lowOverheadMode", "campusBootstrapEnabled"} {
		if _, found := portable[key]; found {
			t.Fatalf("exported local setting %s", key)
		}
	}
	// A stale full snapshot must neither enable nor undo a local opt-in.
	full := func(st model.AppSettings) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{"settings": st})
		if err != nil {
			t.Fatal(err)
		}
		edit(raw)
	}
	full(other)
	assertLocal(s.store.Settings(), false, false)
	edit(json.RawMessage(`{"settings":{"lowOverheadMode":true,"campusBootstrapEnabled":true},"fields":["lowOverheadMode"]}`))
	assertLocal(s.store.Settings(), true, false)
	edit(json.RawMessage(`{"settings":{"campusBootstrapEnabled":true},"fields":["campusBootstrapEnabled"]}`))
	full(initial)
	assertLocal(s.store.Settings(), true, true)
	reopened, err := store.Open(s.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	assertLocal(reopened.Settings(), true, true)
	g, port := continuitySubscription(t, s, "FULL_CONFIG")
	assertLocal(s.store.Settings(), true, true)
	port.Store(2081)
	if _, err := s.refreshSubscriptionGroup(g); err != nil {
		t.Fatal(err)
	}
	assertLocal(s.store.Settings(), true, true)
	edit(json.RawMessage(`{"settings":{"lowOverheadMode":false,"campusBootstrapEnabled":false},"fields":["lowOverheadMode","campusBootstrapEnabled"]}`))
	assertLocal(s.store.Settings(), false, false)
}

func TestMacLocalOptionsReloadAndRollback(t *testing.T) {
	s, d := continuityServer(t)
	runContinuity(t, s, "DIRECT")
	check := func(low, dns bool) {
		t.Helper()
		st := s.store.Settings()
		if !s.engine.IsRunning() || st.LowOverheadMode != low || st.CampusBootstrapEnabled != dns || d.active != model.IsMacRelease() {
			t.Fatal("lost the live runtime or the committed preferences")
		}
		var cfg struct {
			Route struct {
				FindProcess *bool `json:"find_process"`
			} `json:"route"`
		}
		if err := json.Unmarshal([]byte(s.activeConfigJSON), &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.Route.FindProcess == nil || *cfg.Route.FindProcess != !low {
			t.Fatalf("active process lookup disagrees with lowOverheadMode=%t", low)
		}
	}
	check(false, false)
	// The daemon also reloads when an RPC client omits reloadIfRunning.
	if _, err := s.dispatch("settings/update", json.RawMessage(`{"settings":{"lowOverheadMode":true},"fields":["lowOverheadMode"]}`)); err != nil {
		t.Fatal(err)
	}
	check(true, false)
	dns := json.RawMessage(`{"settings":{"campusBootstrapEnabled":true},"fields":["campusBootstrapEnabled"]}`)
	if model.IsMacRelease() {
		d.failAt = d.starts + 1
		if _, err := s.dispatch("settings/update", dns); err == nil || !strings.Contains(err.Error(), "simulated late") {
			t.Fatalf("expected simulated activation failure, got %v", err)
		}
		check(true, false)
	}
	if _, err := s.dispatch("settings/update", dns); err != nil {
		t.Fatal(err)
	}
	check(true, true)
	if _, err := s.dispatch("settings/update", json.RawMessage(`{"settings":{"lowOverheadMode":false},"fields":["lowOverheadMode"]}`)); err != nil {
		t.Fatal(err)
	}
	check(false, true)
}
