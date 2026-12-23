//go:build mac_release

package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacStoppedRetryVerifiesLegacyRecord(t *testing.T) {
	s := newIsolatedRPCServer(t)
	s.dataDir = t.TempDir()
	path := filepath.Join(s.dataDir, "boreal-mac-proxy-v1.json")
	if err := os.WriteFile(path, []byte("mock record"), 0600); err != nil {
		t.Fatal(err)
	}
	s.proxyRecoveryPending.Store(true)
	s.lastError = macRestoreFailed + "pending"
	checks := 0
	disableErr := errors.New("lease retained")
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		disable:  func(string) error { return disableErr },
		recoverStale: func(_ context.Context, dir string, fromRunOnce bool) error {
			if dir != s.dataDir || fromRunOnce || s.state != model.StateStopped || disableErr != nil {
				t.Fatal("verification before release or in wrong profile")
			}
			checks++
			if checks == 1 {
				return errors.New("manual repair incomplete")
			}
			return os.Rename(path, path+".verified")
		},
	}
	if err := s.stopCore(); !errors.Is(err, disableErr) || checks != 0 || !s.proxyRecoveryPending.Load() {
		t.Fatal("failed release allowed a legacy review", err)
	}
	disableErr = nil
	s.state = model.StateRunning
	if err := s.disableProxy(); err != nil || checks != 0 || !s.proxyRecoveryPending.Load() {
		t.Fatal("review while running", err)
	}
	s.state = model.StateStopped
	if err := s.stopCore(); err != nil || checks != 1 || !s.currentStatus().ProxyRecoveryPending {
		t.Fatal("incomplete repair must retain the warning", err)
	}
	if err := s.stopCore(); err != nil || checks != 2 || s.currentStatus().ProxyRecoveryPending || s.lastError != "" {
		t.Fatal("second verification did not clear recovery", err)
	}
	if err := s.stopCore(); err != nil || checks != 2 || s.engine.IsRunning() {
		t.Fatal("repeat stop was not idempotent", err)
	}
}

func TestMacPerAppRejectInvalidEdit(t *testing.T) {
	s := newIsolatedRPCServer(t)
	update := func(settings map[string]any, invalid bool) {
		t.Helper()
		var fields []string
		for field := range settings {
			fields = append(fields, field)
		}
		raw, err := json.Marshal(map[string]any{"fields": fields, "settings": settings})
		if err != nil {
			t.Fatal(err)
		}
		before := s.store.Settings()
		_, err = s.dispatch("settings/update", raw)
		if invalid {
			if err == nil || err.Error() != "mac_per_app_invalid_match" || !reflect.DeepEqual(before, s.store.Settings()) {
				t.Fatalf("invalid edit was not rejected atomically: %v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
	}
	bad := model.PerAppEntry{MatchMode: model.MatchModeRegex, Pattern: "[", Enabled: true}
	good := model.PerAppEntry{MatchMode: model.MatchModeRegex, Pattern: "^/Applications/", Enabled: true}
	for _, bypass := range []bool{true, false} {
		for _, e := range []model.PerAppEntry{
			bad, {MatchMode: model.MatchModeRegex, Pattern: "(?=App)"},
			{MatchMode: model.MatchModeProcessName, Pattern: " ", Enabled: true},
			{MatchMode: model.MatchModeBundlePrefix, Pattern: "/Applications/Editor.apps", Enabled: true},
			{MatchMode: "unknown", Pattern: "/bin/name", Enabled: true},
		} {
			update(map[string]any{"perAppBypassMode": bypass, "perAppEntries": []model.PerAppEntry{good, e}}, true)
		}
		update(map[string]any{"perAppBypassMode": bypass, "perAppEntries": []model.PerAppEntry{good}}, false)
	}
	// An old malformed entry must not lock the user out of cleanup.
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.PerAppEnabled = true
		st.PerAppEntries = []model.PerAppEntry{bad, good}
		st.PerAppProxyEntries = st.PerAppEntries
	}); err != nil {
		t.Fatal(err)
	}
	update(map[string]any{"sniffEnabled": !s.store.Settings().SniffEnabled}, false)
	update(map[string]any{"perAppEnabled": false}, false)
	update(map[string]any{"perAppEnabled": true}, true)
	disabled := bad
	disabled.Enabled = false
	update(map[string]any{"perAppEntries": []model.PerAppEntry{disabled, good}}, false)
	update(map[string]any{"perAppEnabled": true}, false)
	update(map[string]any{"perAppEntries": []model.PerAppEntry{bad, good}}, true)
	update(map[string]any{"perAppEntries": []model.PerAppEntry{good}}, false)
	if s.engine.IsRunning() || s.state != model.StateStopped {
		t.Fatal("edit unexpectedly activated network")
	}
}
