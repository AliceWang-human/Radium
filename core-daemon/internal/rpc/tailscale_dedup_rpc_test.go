package rpc

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestRPCExportLinksDeduplicateAndTailscaleEndpoints(t *testing.T) {
	s := newIsolatedRPCServer(t)
	s.rules = engine.NewRuleSetManager(t.TempDir(), "")
	g := s.store.Groups()[0]

	cfg := model.ProxyConfig{
		Protocol:   model.ProtocolVLESS,
		Server:     "198.51.100.7",
		ServerPort: 443,
		UUID:       "22222222-2222-2222-2222-222222222222",
		TlsEnabled: true,
		Sni:        "cdn.example.com",
	}
	added, err := s.store.AddProfiles(g.ID, []model.ProxyProfile{
		{GroupID: g.ID, Name: "Dup One", Protocol: model.ProtocolVLESS, Config: cfg},
		{GroupID: g.ID, Name: "Dup Two", Protocol: model.ProtocolVLESS, Config: cfg},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = s.store.UpdateProfileLatency(added[0].ID, 120)
	_ = s.store.UpdateProfileLatency(added[1].ID, 60)
	_, _ = s.store.UpdateSettings(func(st *model.AppSettings) {
		st.SelectedProfileId = -1
	})

	// 1. Export all links before dedup -> 2 lines
	expRaw, _ := json.Marshal(map[string]any{"groupId": g.ID})
	expRes, err := s.dispatch("profiles/exportLinks", expRaw)
	if err != nil {
		t.Fatalf("profiles/exportLinks failed: %v", err)
	}
	expMap := expRes.(map[string]any)
	if expMap["exported"].(int) != 2 || expMap["skipped"].(int) != 0 {
		t.Fatalf("unexpected export result: %+v", expMap)
	}
	if len(strings.Split(expMap["links"].(string), "\n")) != 2 {
		t.Fatalf("expected 2 exported links, got %q", expMap["links"])
	}

	// 2. Deduplicate -> removes 1, keeps faster 60ms node
	dedupRes, err := s.dispatch("profiles/deduplicate", expRaw)
	if err != nil {
		t.Fatalf("profiles/deduplicate failed: %v", err)
	}
	if dedupRes.(map[string]any)["removed"].(int) != 1 {
		t.Fatalf("expected 1 duplicate removed, got %+v", dedupRes)
	}
	if len(s.store.Profiles()) != 1 || s.store.Profiles()[0].LatencyMs != 60 {
		t.Fatalf("expected faster duplicate kept, got %+v", s.store.Profiles())
	}

	// 3. Invalid tailscale.controlUrl rejected on settings/update
	badTS, _ := json.Marshal(map[string]any{
		"settings": map[string]any{
			"tailscale": map[string]any{
				"enabled":    true,
				"controlUrl": "javascript:alert(1)",
			},
		},
		"fields": []string{"tailscale"},
	})
	if _, err := s.dispatch("settings/update", badTS); err == nil {
		t.Fatalf("expected settings/update to reject invalid tailscale.controlUrl")
	}

	// 4. Valid tailscale settings saved & authKey redacted from core/previewConfig!
	goodTS, _ := json.Marshal(map[string]any{
		"settings": map[string]any{
			"tailscale": map[string]any{
				"enabled":    true,
				"hostname":   "desk-node",
				"controlUrl": "https://headscale.example.org",
				"authKey":    "example-local-auth-key-redacted",
				"detourMode": "PROXY",
			},
		},
		"fields": []string{"tailscale"},
	})
	if _, err := s.dispatch("settings/update", goodTS); err != nil {
		t.Fatalf("valid tailscale settings/update failed: %v", err)
	}
	previewRes, err := s.dispatch("core/previewConfig", json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("core/previewConfig failed: %v", err)
	}
	previewMap := previewRes.(map[string]any)
	if !previewMap["valid"].(bool) {
		t.Fatalf("expected valid previewConfig with Tailscale enabled, error=%q", previewMap["error"])
	}
	cfgText := previewMap["configJson"].(string)
	if strings.Contains(cfgText, "example-local-auth-key-redacted") {
		t.Fatalf("tailscale authKey MUST NOT appear in core/previewConfig output!")
	}
	if !strings.Contains(cfgText, `"https://headscale.example.org"`) {
		t.Fatalf("expected control_url in previewConfig, got: %s", cfgText)
	}

	// 5. tailscale/setExitNode persists exitNode when stopped
	exitRaw, _ := json.Marshal(map[string]any{"stableId": "n123", "exitNode": "100.64.0.8"})
	if _, err := s.dispatch("tailscale/setExitNode", exitRaw); err != nil {
		t.Fatalf("tailscale/setExitNode failed: %v", err)
	}
	if s.store.Settings().Tailscale.ExitNode != "100.64.0.8" {
		t.Fatalf("expected saved exitNode=100.64.0.8, got %q", s.store.Settings().Tailscale.ExitNode)
	}
	clearRaw, _ := json.Marshal(map[string]any{"stableId": "", "exitNode": ""})
	if _, err := s.dispatch("tailscale/setExitNode", clearRaw); err != nil {
		t.Fatalf("clear tailscale/setExitNode failed: %v", err)
	}
	if s.store.Settings().Tailscale.ExitNode != "" {
		t.Fatalf("expected cleared exitNode, got %q", s.store.Settings().Tailscale.ExitNode)
	}
}

func TestRPCTailscaleSubfieldDiffAndRollbackPreserveConcurrentLogout(t *testing.T) {
	s := newIsolatedRPCServer(t)
	s.rules = engine.NewRuleSetManager(t.TempDir(), "")

	before, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.Tailscale = model.TailscaleConfig{
			Enabled:  true,
			Hostname: "first",
			AuthKey:  "fictional-local-sentinel",
			ExitNode: "100.64.0.5",
		}
	})
	if err != nil {
		t.Fatal(err)
	}

	// Simulate logout clearing AuthKey & ExitNode concurrently.
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.Tailscale.AuthKey = ""
		st.Tailscale.ExitNode = ""
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Sub-field diff merge for hostname-only change must not resurrect AuthKey/ExitNode.
	updated := before
	updated.Tailscale.Hostname = "renamed"
	final, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		applyAppSettingsDiff(st, before, updated)
	})
	if err != nil {
		t.Fatal(err)
	}
	if final.Tailscale.Hostname != "renamed" || final.Tailscale.AuthKey != "" || final.Tailscale.ExitNode != "" {
		t.Fatalf("applyAppSettingsDiff clobbered concurrent logout: %+v", final.Tailscale)
	}

	// 2. settings/update with tailscaleFields=["hostname"] ignores stale AuthKey/ExitNode in payload.
	reqRaw, _ := json.Marshal(map[string]any{
		"settings": map[string]any{
			"tailscale": map[string]any{
				"enabled":  true,
				"hostname": "renamed-again",
				"authKey":  "stale-key-from-renderer",
				"exitNode": "100.64.0.99",
			},
		},
		"fields":          []string{"tailscale"},
		"tailscaleFields": []string{"hostname"},
	})
	if _, err := s.dispatch("settings/update", reqRaw); err != nil {
		t.Fatalf("settings/update with tailscaleFields failed: %v", err)
	}
	got := s.store.Settings().Tailscale
	if got.Hostname != "renamed-again" || got.AuthKey != "" || got.ExitNode != "" {
		t.Fatalf("tailscaleFields projection resurrected stale credentials: %+v", got)
	}

	// 3. Rollback never resurrects a cleared AuthKey or reverts ExitNode.
	cur := model.AppSettings{
		Tailscale: model.TailscaleConfig{Enabled: true, Hostname: "renamed-again", AuthKey: "", ExitNode: "100.64.0.77"},
	}
	prev := model.AppSettings{
		Tailscale: model.TailscaleConfig{Enabled: true, Hostname: "first", AuthKey: "old-secret", ExitNode: "100.64.0.5"},
	}
	attempted := model.AppSettings{
		Tailscale: model.TailscaleConfig{Enabled: true, Hostname: "renamed-again", AuthKey: "", ExitNode: "100.64.0.77"},
	}
	rollbackAppSettingsFields(&cur, prev, attempted)
	if cur.Tailscale.Hostname != "first" || cur.Tailscale.AuthKey != "" || cur.Tailscale.ExitNode != "100.64.0.77" {
		t.Fatalf("rollbackAppSettingsFields unexpectedly touched cleared AuthKey or ExitNode: %+v", cur.Tailscale)
	}
}
