package rpc

import (
	"encoding/json"
	"fmt"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"github.com/hacrubin/hacbox/core-shared/controller"
)

func TestExternalControllerLocalSettings(t *testing.T) {
	s := newTestRPCServer(t)
	settings := s.store.Settings()
	if settings.ExternalController != controller.Defaults() {
		t.Fatal("unexpected initial settings")
	}
	update := func() error {
		params, err := json.Marshal(map[string]any{"settings": settings})
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.dispatch("settings/update", params)
		return err
	}
	c := &settings.ExternalController
	c.Enabled = true
	c.Secret = strings.Repeat("7", 32)
	c.Port = settings.MixedPort
	if update() == nil {
		t.Fatal("accepted mixed port conflict")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c.Port = ln.Addr().(*net.TCPAddr).Port
	if update() == nil || s.store.Settings().ExternalController.Enabled {
		t.Fatal("busy port changed saved settings")
	}
	ln.Close()
	c.PanelURL = "https://panel.example/private"
	c.Native.Enabled = true
	c.Native.Secret = strings.Repeat("8", 32)
	c.Native.Port = c.Port
	if update() == nil {
		t.Fatal("accepted duplicate control port")
	}
	ln2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	c.Native.Port = ln2.Addr().(*net.TCPAddr).Port
	if update() == nil {
		t.Fatal("accepted occupied native API port")
	}
	ln2.Close()
	if err := update(); err != nil {
		t.Fatal(err)
	}
	disk, err := store.Open(s.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if disk.Settings().ExternalController != *c {
		t.Fatal("controller settings did not persist")
	}
	raw, err := s.store.ExportBackupJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, c.Secret) || strings.Contains(raw, c.Native.Secret) || strings.Contains(raw, c.PanelURL) {
		t.Fatal("backup contains local controller data")
	}
	if err := s.store.ImportBackupJSON(raw); err != nil {
		t.Fatal(err)
	}
	if s.store.Settings().ExternalController != *c {
		t.Fatal("restore changed local control settings")
	}
	settings.MixedPort = c.Port
	if update() == nil || s.store.Settings().MixedPort == c.Port {
		t.Fatal("accepted mixed port edit over controller")
	}
}

func TestExternalControllerReloadRollback(t *testing.T) {
	s := newTestRPCServer(t)
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		enable:   func(string, int, []string, string) error { return nil },
		disable:  func(string) error { return nil },
	}
	previous, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.OutboundMode = "DIRECT"
		st.AllowLan = false
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.startCore(); err != nil {
		t.Fatal(err)
	}
	defer s.stopCore()

	// Simulate another process acquiring the listener between probe and reload.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	next, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.ExternalController.Native = controller.NativeSettings{
			Enabled: true, Port: ln.Addr().(*net.TCPAddr).Port, Secret: strings.Repeat("z", 32),
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	err = s.reloadControllers(previous.ExternalController, next.ExternalController)
	if err == nil {
		t.Fatal("occupied port unexpectedly started")
	}
	if !strings.Contains(err.Error(), "controller_port_busy:native:") {
		t.Fatalf("expected structured controller_port_busy:native error, got: %v", err)
	}
	if s.store.Settings().ExternalController != previous.ExternalController || !s.engine.IsRunning() {
		t.Fatal("failed to restore the running core after port collision")
	}
}

func TestImportBackupMixedPortConflictPreservesControllerSecret(t *testing.T) {
	s := newTestRPCServer(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	clashPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	secret := strings.Repeat("s", 32)
	panel := "https://panel.example/ui"
	_, err = s.store.UpdateSettings(func(st *model.AppSettings) {
		st.ExternalController.Enabled = true
		st.ExternalController.Port = clashPort
		st.ExternalController.Secret = secret
		st.ExternalController.PanelURL = panel
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := s.store.ExportBackupJSON()
	if err != nil {
		t.Fatal(err)
	}
	// Modify backup's mixedPort to collide with local Clash API port.
	var backup map[string]any
	if err := json.Unmarshal([]byte(raw), &backup); err != nil {
		t.Fatal(err)
	}
	backup["settings"].(map[string]any)["mixedPort"] = clashPort
	modified, err := json.Marshal(backup)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.store.ImportBackupJSON(string(modified)); err != nil {
		t.Fatal(err)
	}
	got := s.store.Settings().ExternalController
	if runtime.GOOS == "darwin" {
		if !got.Enabled || s.store.Settings().MixedPort == clashPort {
			t.Fatal("import must preserve both local listeners")
		}
	} else if got.Enabled {
		t.Fatal("conflicting controller should be disabled on backup import")
	}
	if got.Secret != secret || got.PanelURL != panel || got.Port != clashPort {
		t.Fatalf("backup import wiped saved local controller settings: %+v", got)
	}
}

func TestCrossAPICustomConfigConflictAndRuntimeStatus(t *testing.T) {
	s := newTestRPCServer(t)
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		enable:   func(string, int, []string, string) error { return nil },
		disable:  func(string) error { return nil },
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	customPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	patchBytes, err := json.Marshal(map[string]any{
		"services": []map[string]any{{
			"type":        "api",
			"listen":      "127.0.0.1",
			"listen_port": customPort,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	overrideBytes, err := json.Marshal(map[string]any{
		"enabled":        true,
		"jsonMergePatch": string(patchBytes),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.store.UpdateSettings(func(st *model.AppSettings) {
		st.OutboundMode = "DIRECT"
		st.AllowLan = false
		st.PolicyGroupsEnabled = true
		st.OverrideJson = string(overrideBytes)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.startCore(); err != nil {
		t.Fatal(err)
	}
	defer s.stopCore()

	// Enabling Clash API on the custom native API port must be rejected structurally before reload.
	stClash := s.store.Settings()
	stClash.ExternalController.Enabled = true
	stClash.ExternalController.Port = customPort
	stClash.ExternalController.Secret = strings.Repeat("c", 32)
	params, _ := json.Marshal(map[string]any{"settings": stClash, "reloadIfRunning": true})
	if _, err := s.dispatch("settings/update", params); err == nil || !strings.Contains(err.Error(), "controller_port_busy:clash:") {
		t.Fatalf("expected controller_port_busy:clash for cross-API collision, got: %v", err)
	}

	// Enabling sing-box API on the same custom native API port is a valid same-kind takeover.
	stNative := s.store.Settings()
	stNative.ExternalController.Native = controller.NativeSettings{
		Enabled:   true,
		Port:      customPort,
		Secret:    strings.Repeat("n", 32),
		Dashboard: true,
	}
	params, _ = json.Marshal(map[string]any{"settings": stNative, "reloadIfRunning": true})
	res, err := s.dispatch("settings/update", params)
	if err != nil {
		t.Fatalf("same-kind native API takeover failed: %v", err)
	}
	snap, ok := res.(model.StateSnapshot)
	if !ok {
		t.Fatalf("expected StateSnapshot, got %T", res)
	}
	if snap.Status.ActiveNativePort != customPort {
		t.Fatalf("expected ActiveNativePort=%d, got %d", customPort, snap.Status.ActiveNativePort)
	}
	if snap.Status.NativeDashboardReady {
		t.Fatal("expected NativeDashboardReady=false when no bundled dashboard exists in test temp dirs")
	}
	if snap.Status.ControllerEpoch == 0 {
		t.Fatal("expected non-zero ControllerEpoch after running core start")
	}
}

func TestOverrideConflictAfterControllerPreservesCoreAndSettings(t *testing.T) {
	s := newTestRPCServer(t)
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		enable:   func(string, int, []string, string) error { return nil },
		disable:  func(string) error { return nil },
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	const clashSecret = "super-secret-clash-local-key"
	_, err = s.store.UpdateSettings(func(st *model.AppSettings) {
		st.OutboundMode = "DIRECT"
		st.PolicyGroupsEnabled = true
		st.AllowLan = false
		st.SystemProxyEnabled = false
		st.TunEnabled = false
		st.WinBridgeEnabled = false
		st.ExternalController.Enabled = true
		st.ExternalController.Port = port
		st.ExternalController.Secret = clashSecret
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.startCore(); err != nil {
		t.Fatal(err)
	}
	defer s.stopCore()

	st := s.store.Settings()
	prevOverride := st.OverrideJson
	patchBytes, _ := json.Marshal(map[string]any{
		"services": []map[string]any{{
			"type":        "api",
			"listen":      "127.0.0.1",
			"listen_port": port,
			"secret":      "custom-api-secret",
		}},
	})
	ovBytes, _ := json.Marshal(map[string]any{
		"enabled":        true,
		"jsonMergePatch": string(patchBytes),
	})
	st.OverrideJson = string(ovBytes)

	// Preview must reject the collision AND still hide device-local Clash secret.
	previewParams, _ := json.Marshal(map[string]any{"overrideJson": st.OverrideJson})
	previewRes, err := s.dispatch("core/previewConfig", previewParams)
	if err != nil {
		t.Fatal(err)
	}
	previewMap := previewRes.(map[string]any)
	if valid, _ := previewMap["valid"].(bool); valid {
		t.Fatalf("preview unexpectedly reported valid=true for conflicting override: %+v", previewMap)
	}
	if cfgOut, _ := previewMap["configJson"].(string); strings.Contains(cfgOut, clashSecret) {
		t.Fatal("preview leaked device-local controller secret")
	}

	// Saving the conflicting override must fail cleanly while keeping the running core
	// alive and preserving the previous stored OverrideJson.
	updateParams, _ := json.Marshal(map[string]any{"settings": st, "reloadIfRunning": true})
	if _, err := s.dispatch("settings/update", updateParams); err == nil || !strings.Contains(err.Error(), "controller_port_busy:clash:") {
		t.Fatalf("expected controller_port_busy:clash error, got: %v", err)
	}
	if !s.engine.IsRunning() {
		t.Fatal("conflicting override displaced a healthy running core")
	}
	if s.store.Settings().OverrideJson != prevOverride {
		t.Fatal("conflicting override was persisted despite rejection")
	}

	// Simultaneous edit of controller port AND conflicting override must inspect the
	// candidate override (not the old running config) and reject cleanly.
	ln2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port2 := ln2.Addr().(*net.TCPAddr).Port
	ln2.Close()
	sim := s.store.Settings()
	sim.ExternalController.Port = port2
	patch2, _ := json.Marshal(map[string]any{
		"services": []map[string]any{{
			"type":        "api",
			"listen":      "127.0.0.1",
			"listen_port": port2,
		}},
	})
	ov2, _ := json.Marshal(map[string]any{"enabled": true, "jsonMergePatch": string(patch2)})
	sim.OverrideJson = string(ov2)
	simParams, _ := json.Marshal(map[string]any{"settings": sim, "reloadIfRunning": true})
	if _, err := s.dispatch("settings/update", simParams); err == nil || !strings.Contains(err.Error(), "controller_port_busy:clash:") {
		t.Fatalf("expected conflict on simultaneous controller + override edit, got: %v", err)
	}
	if !s.engine.IsRunning() || s.store.Settings().ExternalController.Port != port || s.store.Settings().OverrideJson != prevOverride {
		t.Fatal("simultaneous conflicting edit mutated running core or persisted settings")
	}

	// Toggling PolicyGroupsEnabled from false -> true when a dormant conflicting override
	// exists must also reject before displacing the running core.
	_, err = s.store.UpdateSettings(func(cur *model.AppSettings) {
		cur.PolicyGroupsEnabled = false
		cur.OverrideJson = string(ovBytes)
	})
	if err != nil {
		t.Fatal(err)
	}
	toggle := s.store.Settings()
	toggle.PolicyGroupsEnabled = true
	toggleParams, _ := json.Marshal(map[string]any{"settings": toggle, "reloadIfRunning": true})
	if _, err := s.dispatch("settings/update", toggleParams); err == nil || !strings.Contains(err.Error(), "controller_port_busy:clash:") {
		t.Fatalf("expected conflict when activating dormant override via policyGroupsEnabled, got: %v", err)
	}
	if !s.engine.IsRunning() || s.store.Settings().PolicyGroupsEnabled {
		t.Fatal("activating dormant conflicting override displaced core or persisted flag")
	}
}

func TestStoppedCoreDoesNotClaimOccupiedPort(t *testing.T) {
	s := newTestRPCServer(t)
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		enable:   func(string, int, []string, string) error { return nil },
		disable:  func(string) error { return nil },
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	busyPort := ln.Addr().(*net.TCPAddr).Port

	st, err := s.store.UpdateSettings(func(cur *model.AppSettings) {
		cur.OutboundMode = "DIRECT"
		cur.AllowLan = false
		cur.SystemProxyEnabled = false
		cur.WinBridgeEnabled = false
		cur.TunEnabled = false
		cur.ExternalController.Enabled = true
		cur.ExternalController.Port = busyPort
		cur.ExternalController.Secret = "previous-test-key"
	})
	if err != nil {
		t.Fatal(err)
	}
	st.ExternalController.Secret = "updated-test-key"
	params, _ := json.Marshal(map[string]any{"settings": st, "reloadIfRunning": true})
	if _, err := s.dispatch("settings/update", params); err == nil || !strings.Contains(err.Error(), "controller_port_busy:clash:") {
		t.Fatalf("stopped core must not claim externally occupied port; got err=%v", err)
	}
	if s.store.Settings().ExternalController.Secret != "previous-test-key" {
		t.Fatal("failed stopped-core update mutated stored secret")
	}

	// Direct cold-start on an occupied controller port degrades only the failing controller
	// so the proxy core still comes up, while reporting a clear warning and preserving config.
	if err := s.startCore(); err != nil {
		t.Fatalf("expected cold start to degrade occupied Clash API and keep proxy running, got: %v", err)
	}
	defer s.stopCore()
	stAfter := s.stateSnapshot().Status
	if stAfter.State != model.StateRunning || stAfter.ActiveClashPort != 0 {
		t.Fatalf("expected RUNNING with Clash API degraded, got state=%s clashPort=%d", stAfter.State, stAfter.ActiveClashPort)
	}
	if !strings.Contains(strings.ToLower(stAfter.LastError), "clash api disabled") {
		t.Fatalf("expected degradation warning in LastError, got %q", stAfter.LastError)
	}
	if s.store.Settings().ExternalController.Port != busyPort || !s.store.Settings().ExternalController.Enabled {
		t.Fatalf("cold-start degradation must preserve saved Clash settings")
	}
}

func TestLateOverrideBindFailureRollsBackAndRestoresCore(t *testing.T) {
	s := newTestRPCServer(t)
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		enable:   func(string, int, []string, string) error { return nil },
		disable:  func(string) error { return nil },
	}
	_, err := s.store.UpdateSettings(func(cur *model.AppSettings) {
		cur.OutboundMode = "DIRECT"
		cur.PolicyGroupsEnabled = true
		cur.AllowLan = false
		cur.SystemProxyEnabled = false
		cur.WinBridgeEnabled = false
		cur.TunEnabled = false
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.startCore(); err != nil {
		t.Fatal(err)
	}
	defer s.stopCore()

	// Occupy a port externally; add an override inbound on that busy port so static
	// CheckConfig passes but runtime Start() fails to bind.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	busyPort := ln.Addr().(*net.TCPAddr).Port

	st := s.store.Settings()
	prevOverride := st.OverrideJson
	patchBytes, _ := json.Marshal(map[string]any{
		"inbounds": []map[string]any{{
			"type":        "socks",
			"tag":         "busy-socks",
			"listen":      "127.0.0.1",
			"listen_port": busyPort,
		}},
	})
	ovBytes, _ := json.Marshal(map[string]any{"enabled": true, "jsonMergePatch": string(patchBytes)})
	st.OverrideJson = string(ovBytes)
	params, _ := json.Marshal(map[string]any{"settings": st, "reloadIfRunning": true})
	if _, err := s.dispatch("settings/update", params); err == nil {
		t.Fatal("expected late bind error for override inbound on externally occupied port")
	}
	if !s.engine.IsRunning() {
		t.Fatal("late override bind failure failed to restore previous running core")
	}
	if s.store.Settings().OverrideJson != prevOverride {
		t.Fatal("late override bind failure did not roll back stored OverrideJson")
	}
}

func TestRollbackPreservesIndependentConcurrentCommit(t *testing.T) {
	s := newTestRPCServer(t)
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		enable:   func(string, int, []string, string) error { return nil },
		disable:  func(string) error { return nil },
	}
	_, err := s.store.UpdateSettings(func(cur *model.AppSettings) {
		cur.OutboundMode = "DIRECT"
		cur.PolicyGroupsEnabled = true
		cur.AllowLan = false
		cur.SystemProxyEnabled = false
		cur.WinBridgeEnabled = false
		cur.TunEnabled = false
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.startCore(); err != nil {
		t.Fatal(err)
	}
	defer s.stopCore()

	// Interleave an independent store commit (simulating cloud sync completion) while
	// reload has stopped the old core and before the new bind attempt fails.
	committed := false
	s.sysProxy.disable = func(string) error {
		if committed {
			return nil
		}
		next, updateErr := s.store.UpdateSettings(func(st *model.AppSettings) {
			st.SyncLastAtMs = 123456789
			st.SyncLastDevice = "review-device"
		})
		if updateErr != nil {
			t.Fatal(updateErr)
		}
		committed = next.SyncLastAtMs == 123456789 && next.SyncLastDevice == "review-device"
		return nil
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	busyPort := ln.Addr().(*net.TCPAddr).Port

	st := s.store.Settings()
	prevOverride := st.OverrideJson
	patchBytes, _ := json.Marshal(map[string]any{
		"inbounds": []map[string]any{{
			"type":        "socks",
			"tag":         "busy-socks",
			"listen":      "127.0.0.1",
			"listen_port": busyPort,
		}},
	})
	ovBytes, _ := json.Marshal(map[string]any{"enabled": true, "jsonMergePatch": string(patchBytes)})
	st.OverrideJson = string(ovBytes)
	params, _ := json.Marshal(map[string]any{"settings": st, "reloadIfRunning": true})
	if _, err := s.dispatch("settings/update", params); err == nil {
		t.Fatal("expected late bind failure on externally occupied override port")
	}
	if !s.engine.IsRunning() {
		t.Fatal("failed to restore running core after rollback")
	}
	got := s.store.Settings()
	if got.OverrideJson != prevOverride {
		t.Fatal("failed to roll back OverrideJson")
	}
	if committed && (got.SyncLastAtMs != 123456789 || got.SyncLastDevice != "review-device") {
		t.Fatalf("rollback overwrote independent sync commit: got SyncLastAtMs=%d SyncLastDevice=%q", got.SyncLastAtMs, got.SyncLastDevice)
	}

	// Direct unit check on field-level rollback & diff helpers (platform-independent).
	base := model.DefaultAppSettings()
	attempted := base
	attempted.OverrideJson = `{"enabled":true}`
	cur := attempted
	cur.SyncLastAtMs = 987654321
	cur.SyncLastDevice = "sync-peer"
	rollbackAppSettingsFields(&cur, base, attempted)
	if cur.OverrideJson != base.OverrideJson {
		t.Fatalf("OverrideJson was not reverted: %q", cur.OverrideJson)
	}
	if cur.SyncLastAtMs != 987654321 || cur.SyncLastDevice != "sync-peer" {
		t.Fatalf("independent fields were overwritten by rollback: %d %q", cur.SyncLastAtMs, cur.SyncLastDevice)
	}
}

func TestStaleSnapshotPreservesPreDispatchCommitsAndTemplateValidation(t *testing.T) {
	s := newTestRPCServer(t)
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		enable:   func(string, int, []string, string) error { return nil },
		disable:  func(string) error { return nil },
	}
	_, err := s.store.UpdateSettings(func(cur *model.AppSettings) {
		cur.OutboundMode = "DIRECT"
		cur.PolicyGroupsEnabled = true
		cur.AllowLan = false
		cur.SystemProxyEnabled = false
		cur.WinBridgeEnabled = false
		cur.TunEnabled = false
		cur.BypassLan = true
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Legacy full-snapshot call (no `fields`) after cloud sync committed metadata BEFORE dispatch.
	stale := s.store.Settings()
	if _, err := s.store.UpdateSettings(func(cur *model.AppSettings) {
		cur.SyncLastAtMs = 999888777
		cur.SyncLastDevice = "peer-phone"
	}); err != nil {
		t.Fatal(err)
	}
	ov1, _ := json.Marshal(map[string]any{"enabled": true, "jsonMergePatch": `{"log":{"level":"warn"}}`})
	stale.OverrideJson = string(ov1)
	params1, _ := json.Marshal(map[string]any{"settings": stale, "reloadIfRunning": false})
	if _, err := s.dispatch("settings/update", params1); err != nil {
		t.Fatalf("expected stale full-snapshot save to succeed, got: %v", err)
	}
	got1 := s.store.Settings()
	if got1.OverrideJson != string(ov1) {
		t.Fatalf("expected overrideJson saved, got %q", got1.OverrideJson)
	}
	if got1.SyncLastAtMs != 999888777 || got1.SyncLastDevice != "peer-phone" {
		t.Fatalf("stale full snapshot overwrote server-owned sync metadata: got %d %q", got1.SyncLastAtMs, got1.SyncLastDevice)
	}

	// 2. Explicit field-level patch (`fields: ["overrideJson"]`) preserves ALL unrelated pre-dispatch commits.
	stale2 := s.store.Settings()
	if _, err := s.store.UpdateSettings(func(cur *model.AppSettings) {
		cur.SyncLastAtMs = 111222333
		cur.SyncLastDevice = "peer-laptop"
		cur.BypassLan = false
		cur.SelectedProfileId = 42
	}); err != nil {
		t.Fatal(err)
	}
	ov2, _ := json.Marshal(map[string]any{"enabled": true, "jsonMergePatch": `{"log":{"level":"error"}}`})
	stale2.OverrideJson = string(ov2)
	params2, _ := json.Marshal(map[string]any{
		"settings":        stale2,
		"fields":          []string{"overrideJson"},
		"reloadIfRunning": false,
	})
	if _, err := s.dispatch("settings/update", params2); err != nil {
		t.Fatalf("expected field-scoped settings/update to succeed, got: %v", err)
	}
	got2 := s.store.Settings()
	if got2.OverrideJson != string(ov2) {
		t.Fatalf("expected overrideJson updated to ov2, got %q", got2.OverrideJson)
	}
	if got2.SyncLastAtMs != 111222333 || got2.SyncLastDevice != "peer-laptop" || got2.BypassLan != false || got2.SelectedProfileId != 42 {
		t.Fatalf("field-scoped update clobbered unrelated pre-dispatch commits: %+v", got2)
	}

	// 3. policy/applyTemplate must validate dormant conflicting override BEFORE writing policy groups or flipping PolicyGroupsEnabled.
	clashLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	clashPort := clashLn.Addr().(*net.TCPAddr).Port
	_ = clashLn.Close()
	conflictPatch, _ := json.Marshal(map[string]any{
		"services": []map[string]any{{
			"type":        "api",
			"listen":      "127.0.0.1",
			"listen_port": clashPort,
			"secret":      "review-only",
		}},
	})
	conflictOv, _ := json.Marshal(map[string]any{"enabled": true, "jsonMergePatch": string(conflictPatch)})
	if _, err := s.store.UpdateSettings(func(cur *model.AppSettings) {
		cur.PolicyGroupsEnabled = false
		cur.OverrideJson = string(conflictOv)
		cur.ExternalController = controller.Settings{
			Enabled: true,
			Port:    clashPort,
			Secret:  "clash-secret-1234",
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.startCore(); err != nil {
		t.Fatalf("start core before applyTemplate failed: %v", err)
	}
	defer s.stopCore()

	if _, err := s.dispatch("policy/applyTemplate", []byte(`{"language":"EN"}`)); err == nil {
		t.Fatal("expected policy/applyTemplate to reject dormant override colliding with Clash API")
	}
	if s.store.Settings().PolicyGroupsEnabled {
		t.Fatal("policy/applyTemplate flipped PolicyGroupsEnabled to true despite validation failure")
	}
	if len(s.store.PolicyGroups()) != 0 {
		t.Fatalf("policy/applyTemplate persisted %d policy groups despite validation failure", len(s.store.PolicyGroups()))
	}
	if !s.engine.IsRunning() {
		t.Fatal("policy/applyTemplate validation failure stopped the running core")
	}
}

func TestCustomHostColdStartFallbackLiveRejectAndAtomicPortHandoff(t *testing.T) {
	s := newTestRPCServer(t)
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		enable:   func(string, int, []string, string) error { return nil },
		disable:  func(string) error { return nil },
	}
	freePort := func() int {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return p
	}
	clashPort := freePort()
	nativePort := freePort()
	// 203.0.113.254 (RFC 5737 TEST-NET-3) is guaranteed not bound on a local NIC.
	staleLanIP := "203.0.113.254"

	// 1. Cold start with stale LAN Clash IP + valid Native API must degrade ONLY Clash API,
	// keep the proxy core + Native API running, preserve saved host, and report a warning.
	if _, err := s.store.UpdateSettings(func(cur *model.AppSettings) {
		cur.OutboundMode = "DIRECT"
		cur.SystemProxyEnabled = false
		cur.WinBridgeEnabled = false
		cur.TunEnabled = false
		cur.ExternalController = controller.Settings{
			Enabled: true,
			Host:    staleLanIP,
			Port:    clashPort,
			Secret:  "clash-secret-1234",
			Native: controller.NativeSettings{
				Enabled:   true,
				Port:      nativePort,
				Secret:    "native-secret-1234",
				Dashboard: false,
			},
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.startCore(); err != nil {
		t.Fatalf("cold start with stale Clash IP should degrade Clash API and start core, got: %v", err)
	}
	defer s.stopCore()

	st := s.stateSnapshot().Status
	if st.State != model.StateRunning {
		t.Fatalf("expected RUNNING state, got %s", st.State)
	}
	if st.ActiveClashPort != 0 || st.ActiveClashHost != "" {
		t.Fatalf("expected Clash API degraded, got host=%q port=%d", st.ActiveClashHost, st.ActiveClashPort)
	}
	if st.ActiveNativePort != nativePort {
		t.Fatalf("expected Native API to stay active on %d, got %d", nativePort, st.ActiveNativePort)
	}
	if runtime.GOOS == "darwin" && s.store.Settings().ExternalController.Enabled {
		t.Fatal("macOS retained a non-local listener")
	}
	if !strings.Contains(strings.ToLower(st.LastError), "clash api disabled") {
		t.Fatalf("expected clear warning when Clash API degrades, got %q", st.LastError)
	}
	if s.store.Settings().ExternalController.Host != staleLanIP {
		t.Fatalf("cold-start degradation must preserve saved host %q, got %q", staleLanIP, s.store.Settings().ExternalController.Host)
	}

	// 2. Live settings/update with an unavailable host must be rejected as host-unavailable
	// (never misclassified as port-busy) while keeping the running core alive.
	next := s.store.Settings()
	next.ExternalController.Host = "127.0.0.1"
	next.ExternalController.Enabled = true
	next.ExternalController.Port = clashPort
	next.ExternalController.Native.Enabled = false
	params, _ := json.Marshal(map[string]any{"settings": next, "reloadIfRunning": true})
	if _, err := s.dispatch("settings/update", params); err != nil {
		t.Fatalf("switching Clash API to 127.0.0.1 failed: %v", err)
	}
	bad := s.store.Settings()
	bad.ExternalController.Host = staleLanIP
	badParams, _ := json.Marshal(map[string]any{"settings": bad, "reloadIfRunning": true})
	_, err := s.dispatch("settings/update", badParams)
	if err == nil {
		t.Fatal("expected live update to unavailable IP to fail")
	}
	if runtime.GOOS == "darwin" {
		if err != model.ErrLabLAN {
			t.Fatalf("expected rejection before bind, got: %v", err)
		}
	} else if !strings.Contains(err.Error(), "controller_host_unavailable:clash:") {
		t.Fatalf("expected controller_host_unavailable error tag, got: %v", err)
	}
	if strings.Contains(err.Error(), "controller_port_busy") {
		t.Fatalf("unavailable IP must not be misclassified as port busy: %v", err)
	}
	if s.stateSnapshot().Status.ActiveClashHost != "127.0.0.1" {
		t.Fatalf("failed live edit should preserve active Clash host 127.0.0.1, got %q", s.stateSnapshot().Status.ActiveClashHost)
	}

	// 3. Atomic same-port handoff: move Clash from 127.0.0.1:P to [::1]:P while enabling Native on 127.0.0.1:P.
	if ln6, err6 := net.Listen("tcp6", "[::1]:0"); err6 == nil {
		_ = ln6.Close()
		swap := s.store.Settings()
		swap.ExternalController.Enabled = true
		swap.ExternalController.Host = "::1"
		swap.ExternalController.Port = clashPort
		swap.ExternalController.Native.Enabled = true
		swap.ExternalController.Native.Port = clashPort
		swap.ExternalController.Native.Secret = "native-secret-1234"
		swap.ExternalController.Native.Dashboard = false
		swapParams, _ := json.Marshal(map[string]any{"settings": swap, "reloadIfRunning": true})
		if _, err := s.dispatch("settings/update", swapParams); err != nil {
			t.Fatalf("atomic cross-API port handoff (Clash -> [::1]:%d, Native -> 127.0.0.1:%d) failed: %v", clashPort, clashPort, err)
		}
		after := s.stateSnapshot().Status
		if after.ActiveClashHost != "::1" || after.ActiveClashPort != clashPort || after.ActiveNativePort != clashPort {
			t.Fatalf("unexpected status after atomic swap: %+v", after)
		}
	}
}

func degradedControllerTestServer(t *testing.T) *Server {
	t.Helper()
	s := newTestRPCServer(t)
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		enable:   func(string, int, []string, string) error { return nil },
		disable:  func(string) error { return nil },
	}
	return s
}

func freeControllerPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func controllerListening(port int) bool {
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func TestDegradedControllerSuppressesOverrideAndAllowsUnrelatedReloads(t *testing.T) {
	s := degradedControllerTestServer(t)
	overrideClashPort := freeControllerPort(t)
	managedClashPort := freeControllerPort(t)
	nativePort := freeControllerPort(t)
	staleLanIP := "203.0.113.254"

	patchBytes, _ := json.Marshal(map[string]any{
		"experimental": map[string]any{
			"clash_api": map[string]any{
				"external_controller": fmt.Sprintf("127.0.0.1:%d", overrideClashPort),
				"secret":              "override-secret-1234",
			},
		},
	})
	ovBytes, _ := json.Marshal(map[string]any{
		"enabled":        true,
		"jsonMergePatch": string(patchBytes),
	})

	// Step 1: Normal managed Clash API takes over the override clash_api listener.
	if _, err := s.store.UpdateSettings(func(cur *model.AppSettings) {
		cur.OutboundMode = "DIRECT"
		cur.PolicyGroupsEnabled = true
		cur.OverrideJson = string(ovBytes)
		cur.SniffEnabled = true
		cur.SystemProxyEnabled = false
		cur.WinBridgeEnabled = false
		cur.TunEnabled = false
		cur.ExternalController = controller.Settings{
			Enabled: true,
			Host:    "127.0.0.1",
			Port:    managedClashPort,
			Secret:  "managed-secret-1234",
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.startCore(); err != nil {
		t.Fatalf("normal start failed: %v", err)
	}
	if controllerListening(overrideClashPort) || !controllerListening(managedClashPort) {
		t.Fatal("override clash_api port should not be listening while managed Clash API is active")
	}
	_ = s.stopCore()

	// Step 2: Saved managed Clash IP becomes unavailable -> cold start degrades Clash API,
	// AND must NOT resurrect the taken-over override clash_api listener.
	if _, err := s.store.UpdateSettings(func(cur *model.AppSettings) {
		cur.ExternalController.Host = staleLanIP
	}); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "darwin" {
		// Both desktop editions disable non-loopback listeners before bind.
		// A cold reopen must still distinguish this from a user opt-out.
		reopened, err := store.Open(s.dataDir)
		if err != nil {
			t.Fatal(err)
		}
		saved := reopened.Settings().ExternalController
		if saved.Enabled || !saved.SuppressCustom || saved.Host != staleLanIP {
			t.Fatal("lost managed Clash ownership after disabling an old LAN listener")
		}
	}
	if err := s.startCore(); err != nil {
		t.Fatalf("degraded cold start failed: %v", err)
	}
	defer s.stopCore()

	if st := s.stateSnapshot().Status; st.State != model.StateRunning || st.ActiveClashPort != 0 {
		t.Fatalf("expected RUNNING with Clash degraded, got %+v", st)
	}
	if controllerListening(overrideClashPort) {
		t.Fatal("degraded managed Clash API unexpectedly resurrected taken-over override clash_api listener")
	}

	// Step 3: While Clash API is degraded, toggling an unrelated setting (Sniff) MUST succeed
	// and keep the override listener suppressed.
	sniffEdit := s.store.Settings()
	sniffEdit.SniffEnabled = false
	sniffEdit.ExternalController.SuppressCustom = false // Older clients omit the server-owned marker.
	sniffParams, _ := json.Marshal(map[string]any{"settings": sniffEdit, "reloadIfRunning": true})
	if _, err := s.dispatch("settings/update", sniffParams); err != nil {
		t.Fatalf("toggling SniffEnabled while Clash API is degraded failed: %v", err)
	}
	if s.store.Settings().SniffEnabled != false {
		t.Fatal("SniffEnabled change was not persisted")
	}
	if st := s.stateSnapshot().Status; st.State != model.StateRunning || st.ActiveClashPort != 0 {
		t.Fatalf("expected RUNNING with Clash still degraded after Sniff reload, got %+v", st)
	}
	if controllerListening(overrideClashPort) {
		t.Fatal("override clash_api listener resurrected after unrelated Sniff reload")
	}

	// Step 4: While Clash API is degraded, enabling the other healthy sing-box API MUST succeed.
	nativeEdit := s.store.Settings()
	nativeEdit.ExternalController.Native.Enabled = true
	nativeEdit.ExternalController.Native.Port = nativePort
	nativeEdit.ExternalController.Native.Secret = "native-secret-1234"
	nativeEdit.ExternalController.Native.Dashboard = false
	nativeParams, _ := json.Marshal(map[string]any{"settings": nativeEdit, "reloadIfRunning": true})
	if _, err := s.dispatch("settings/update", nativeParams); err != nil {
		t.Fatalf("enabling healthy sing-box API while Clash API is degraded failed: %v", err)
	}
	if st := s.stateSnapshot().Status; st.State != model.StateRunning || st.ActiveNativePort != nativePort || st.ActiveClashPort != 0 {
		t.Fatalf("expected Native active on %d with Clash still degraded, got %+v", nativePort, st)
	}
	if controllerListening(overrideClashPort) {
		t.Fatal("override clash_api listener resurrected after enabling Native API")
	}

	// Step 5: Explicitly editing the degraded Clash API to another invalid IP MUST still reject.
	badClashEdit := s.store.Settings()
	badClashEdit.ExternalController.Enabled = true
	badClashEdit.ExternalController.Host = "203.0.113.253"
	badClashParams, _ := json.Marshal(map[string]any{"settings": badClashEdit, "reloadIfRunning": true})
	_, err := s.dispatch("settings/update", badClashParams)
	if runtime.GOOS == "darwin" {
		if err != model.ErrLabLAN {
			t.Fatalf("non-loopback Clash address must be rejected before bind, got %v", err)
		}
	} else if err == nil || !strings.Contains(err.Error(), "controller_host_unavailable:clash:") {
		t.Fatalf("explicitly editing degraded Clash API to invalid IP must fail with controller_host_unavailable, got: %v", err)
	}
	if s.store.Settings().ExternalController.Host != staleLanIP || controllerListening(overrideClashPort) {
		t.Fatal("rejected edit altered saved host or enabled the override")
	}

	// Step 6: Restoring a valid Clash IP brings managed Clash API back cleanly, still suppressing override.
	fixClashEdit := s.store.Settings()
	fixClashEdit.ExternalController.Enabled = true
	fixClashEdit.ExternalController.Host = "127.0.0.1"
	fixClashParams, _ := json.Marshal(map[string]any{"settings": fixClashEdit, "reloadIfRunning": true})
	if _, err := s.dispatch("settings/update", fixClashParams); err != nil {
		t.Fatalf("restoring valid Clash IP failed: %v", err)
	}
	if st := s.stateSnapshot().Status; st.ActiveClashHost != "127.0.0.1" || st.ActiveClashPort != managedClashPort || st.ActiveNativePort != nativePort {
		t.Fatalf("unexpected active controllers after restoring valid Clash IP: %+v", st)
	}
	if controllerListening(overrideClashPort) || !controllerListening(managedClashPort) {
		t.Fatal("override clash_api listener should stay suppressed after restoring managed Clash API")
	}

	// Step 7: User explicitly disabling managed Clash API respects the custom override listener again.
	userDisable := s.store.Settings()
	userDisable.ExternalController.Enabled = false
	disableParams, _ := json.Marshal(map[string]any{"settings": userDisable, "reloadIfRunning": true})
	if _, err := s.dispatch("settings/update", disableParams); err != nil {
		t.Fatalf("user disabling managed Clash API failed: %v", err)
	}
	if !controllerListening(overrideClashPort) || controllerListening(managedClashPort) {
		t.Fatal("user-disabled managed Clash API should allow custom override clash_api listener to run")
	}
}

func TestDegradedControllerNativeMigration(t *testing.T) {
	s := degradedControllerTestServer(t)
	port := freeControllerPort(t)
	patch := fmt.Sprintf(`{"services":[{"type":"api","listen":"127.0.0.1","listen_port":%d,"secret":"override-native"}]}`, port)
	override, _ := json.Marshal(map[string]any{"enabled": true, "jsonMergePatch": patch})
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.OutboundMode = "DIRECT"
		st.PolicyGroupsEnabled = true
		st.OverrideJson = string(override)
		st.ExternalController.Native = controller.NativeSettings{Enabled: true, Port: port, Secret: "short"}
	}); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(s.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	s.store = reopened
	if n := s.store.Settings().ExternalController.Native; n.Enabled || !n.SuppressCustom || n.Port != port {
		t.Fatal("invalid saved credentials lost ownership of the native API")
	}
	if err := s.startCore(); err != nil {
		t.Fatal(err)
	}
	defer s.stopCore()
	if controllerListening(port) || !strings.Contains(s.stateSnapshot().Status.LastError, "sing-box API disabled") {
		t.Fatal("invalid saved credentials should suppress the native override and warn the user")
	}
	update := func(edit func(*model.AppSettings)) {
		t.Helper()
		st := s.store.Settings()
		edit(&st)
		params, _ := json.Marshal(map[string]any{"settings": st, "reloadIfRunning": true})
		if _, err := s.dispatch("settings/update", params); err != nil {
			t.Fatal(err)
		}
	}
	update(func(st *model.AppSettings) {
		st.SniffEnabled = !st.SniffEnabled
		st.ExternalController.Native.SuppressCustom = false
	})
	if controllerListening(port) || !s.store.Settings().ExternalController.Native.SuppressCustom {
		t.Fatal("unrelated edit cleared native suppression")
	}
	update(func(st *model.AppSettings) {
		st.ExternalController.Native.Enabled = true
		st.ExternalController.Native.Secret = "valid-native-secret"
	})
	if !controllerListening(port) || s.stateSnapshot().Status.ActiveNativePort != port || s.store.Settings().ExternalController.Native.SuppressCustom {
		t.Fatal("valid credentials did not restore the managed native API")
	}
	update(func(st *model.AppSettings) {
		st.ExternalController.Native.Enabled = false
		st.ExternalController.Native.SuppressCustom = true // Ignore forged or stale client state.
	})
	if !controllerListening(port) || s.stateSnapshot().Status.ActiveNativePort != 0 || s.store.Settings().ExternalController.Native.SuppressCustom {
		t.Fatal("explicit user opt-out did not restore the native override")
	}
}
