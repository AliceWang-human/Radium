package store

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestProfileDNSFallbackIsolation(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const backup = "https://backup.example/dns-query"
	p, err := s.SaveProfile(model.ProxyProfile{
		Config: model.ProxyConfig{ServerDnsFallbacks: []string{backup}},
	})
	if err != nil {
		t.Fatal(err)
	}
	p.Config.ServerDnsFallbacks[0] = "changed after save"
	s.Profiles()[0].Config.ServerDnsFallbacks[0] = "changed in list"
	clonePersistedData(s.data).Profiles[0].Config.ServerDnsFallbacks[0] = "changed in rollback"
	got, ok := s.GetProfile(p.ID)
	if !ok || len(got.Config.ServerDnsFallbacks) != 1 || got.Config.ServerDnsFallbacks[0] != backup {
		t.Fatal("caller mutated stored DNS fallbacks through a shared slice")
	}
}

func TestOpenPreservesUnreadableState(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "hacbox-state.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("opened a default store after a read error")
	}
	if _, err := os.Stat(filepath.Join(dir, "hacbox-state.json.tmp")); !os.IsNotExist(err) {
		t.Fatal("attempted to replace unreadable state")
	}
}

func TestMacOpenPreservesInvalidState(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Mac Lab only")
	}
	for _, tc := range []struct{ name, raw string }{
		{"empty", ""},
		{"truncated", `{"version":1,"settings":{"webdavPassword":"private-marker"`},
		{"invalid field", `{"version":1,"settings":{"mixedPort":"private-marker"}}`},
		{"missing version", `{"settings":{}}`},
		{"zero version", `{"version":0}`},
		{"negative version", `{"version":-1}`},
		{"invalid version type", `{"version":"private-marker"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "hacbox-state.json")
			if err := os.WriteFile(path, []byte(tc.raw), 0o600); err != nil {
				t.Fatal(err)
			}
			s, err := Open(dir)
			if s != nil || err == nil {
				t.Error("invalid state opened as a new store")
			} else if !strings.Contains(err.Error(), "original file preserved") || strings.Contains(err.Error(), "private-marker") {
				t.Error("expected a preservation message without configuration values")
			}
			got, readErr := os.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if string(got) != tc.raw {
				t.Fatalf("original state changed (%d bytes before, %d after)", len(tc.raw), len(got))
			}
		})
	}
}

func TestMacOpenDistinguishesMissingAndInaccessibleState(t *testing.T) {
	if runtime.GOOS != "darwin" || os.Geteuid() == 0 {
		t.Skip("requires an unprivileged Mac user")
	}
	dir := t.TempDir()
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "hacbox-state.json")
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(dir); s != nil || !os.IsPermission(err) {
		t.Fatalf("expected permission error, got %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err != nil {
		t.Fatalf("reopen after restoring access: %v", err)
	}
}

func TestSubscriptionCommitKeepsLiveMeasurements(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.SaveProfile(model.ProxyProfile{Name: "Other group"})
	if err != nil {
		t.Fatal(err)
	}
	view, commit := s.PrepareSubscription()
	if _, err := view.UpdateSettings(func(st *model.AppSettings) { st.LightweightDelaySec = 90 }); err != nil {
		t.Fatal(err)
	}
	s.SetProfileLatencyMemory(p.ID, 42)
	s.AddProfileTraffic(p.ID, 7, 9)
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	if got, ok := s.GetProfile(p.ID); !ok || got.LatencyMs != 42 || got.TxBytes != 7 || got.RxBytes != 9 || s.Settings().LightweightDelaySec != 90 {
		t.Fatal("lost a concurrent measurement or staged settings")
	}
	_, stale := s.PrepareSubscription()
	if _, err := s.UpdateSettings(func(st *model.AppSettings) { st.LightweightDelaySec = 120 }); err != nil {
		t.Fatal(err)
	}
	if stale() == nil || s.Settings().LightweightDelaySec != 120 {
		t.Fatal("overwrote a concurrent settings edit")
	}
}

func TestSubscriptionCommitDoesNotCopyStatsToReplacement(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.SaveProfile(model.ProxyProfile{Name: "Edge", GroupID: 1})
	if err != nil {
		t.Fatal(err)
	}
	view, commit := s.PrepareSubscription()
	added, err := view.ReplaceGroupProfiles(1, []model.ProxyProfile{{Name: "Edge"}})
	if err != nil {
		t.Fatal(err)
	}
	s.SetProfileLatencyMemory(p.ID, 50)
	s.AddProfileTraffic(p.ID, 100, 200)
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.GetProfile(p.ID); ok {
		t.Fatal("old row survived replacement")
	}
	if next, ok := s.GetProfile(added[0].ID); !ok || next.LatencyMs != -1 || next.TxBytes != 0 || next.RxBytes != 0 {
		t.Fatal("measurements leaked to the new ID")
	}
}

func TestResetAllProfileTrafficClearsCounters(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p1, err := s.SaveProfile(model.ProxyProfile{Name: "Node A", GroupID: 1})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := s.SaveProfile(model.ProxyProfile{Name: "Node B", GroupID: 1})
	if err != nil {
		t.Fatal(err)
	}
	s.AddProfileTraffic(p1.ID, 1024, 2048)
	s.AddProfileTraffic(p2.ID, 512, 4096)

	if err := s.ResetAllProfileTraffic(); err != nil {
		t.Fatalf("ResetAllProfileTraffic failed: %v", err)
	}
	for _, id := range []int64{p1.ID, p2.ID} {
		got, ok := s.GetProfile(id)
		if !ok || got.TxBytes != 0 || got.RxBytes != 0 {
			t.Fatalf("profile %d traffic not reset: tx=%d rx=%d", id, got.TxBytes, got.RxBytes)
		}
	}
}

func TestOpenDefaultsAutoCheckUpdateForLegacyStore(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"version":1,"nextGroupId":2,"nextProfileId":1,"nextRuleId":1,"settings":{"outboundMode":"RULE","mixedPort":2080},"groups":[],"profiles":[],"rules":[]}`
	if err := os.WriteFile(filepath.Join(dir, "hacbox-state.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Settings().AutoCheckUpdate != model.DefaultAppSettings().AutoCheckUpdate {
		t.Fatal("legacy state should use the platform update default")
	}

	if _, err := s.UpdateSettings(func(st *model.AppSettings) {
		st.AutoCheckUpdate = false
		st.DismissedUpdateVersion = "0.2.8"
	}); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Settings().AutoCheckUpdate {
		t.Fatal("explicit autoCheckUpdate=false was overwritten on reopen")
	}
	if reopened.Settings().DismissedUpdateVersion != "0.2.8" {
		t.Fatalf("dismissedUpdateVersion lost on reopen: got %q", reopened.Settings().DismissedUpdateVersion)
	}
}

func TestRoutingProfilesLifecycleAndEffectiveResolution(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	rps := s.RoutingProfiles()
	if len(rps) == 0 || rps[0].ID != model.DefaultRoutingProfileID {
		t.Fatalf("expected seeded default routing profile, got %+v", rps)
	}

	// Update default profile fallback to direct so we verify stale-ID fallthrough honors it.
	if _, err := s.SaveRoutingProfile(model.RoutingProfile{
		ID:              model.DefaultRoutingProfileID,
		Name:            "Default",
		DefaultOutbound: "direct",
	}, false); err != nil {
		t.Fatal(err)
	}

	// Create custom profile with seeded default rules and proxy fallback.
	work, err := s.SaveRoutingProfile(model.RoutingProfile{
		Name:            "Work",
		DefaultOutbound: "proxy",
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	if work.ID == "" || work.ID == model.DefaultRoutingProfileID {
		t.Fatalf("unexpected work profile id: %q", work.ID)
	}

	// Duplicate custom profile.
	dup, err := s.DuplicateRoutingProfile(work.ID, "Work Copy")
	if err != nil {
		t.Fatal(err)
	}
	if dup.ID == "" || dup.ID == work.ID {
		t.Fatalf("unexpected duplicate profile id: %q", dup.ID)
	}

	// Bind a group to Work profile; active global stays default.
	grp, err := s.CreateGroup(model.ProxyGroup{
		Name:             "Corp Sub",
		Type:             model.GroupSubscription,
		RoutingProfileID: work.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	rules, fallback := s.EffectiveRoutingForGroup(grp.ID, false, model.DefaultRoutingProfileID)
	if fallback != "proxy" || len(rules) == 0 {
		t.Fatalf("expected Work profile rules with proxy fallback, got len=%d fallback=%q", len(rules), fallback)
	}

	// Unbound group with stale globalProfileID must fall through to default (direct).
	_, staleFallback := s.EffectiveRoutingForGroup(0, false, "nonexistent_profile")
	if staleFallback != "direct" {
		t.Fatalf("stale global profile should fall through to default (direct), got %q", staleFallback)
	}

	// Set global active to Work, then delete Work -> group unbinds & global resets to default.
	if _, err := s.UpdateSettings(func(st *model.AppSettings) {
		st.ActiveRoutingProfileID = work.ID
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRoutingProfile(work.ID); err != nil {
		t.Fatal(err)
	}
	if got := s.Settings().ActiveRoutingProfileID; got != model.DefaultRoutingProfileID {
		t.Fatalf("expected activeRoutingProfileId reset to default, got %q", got)
	}
	reloadedGrp, ok := s.GetGroup(grp.ID)
	if !ok || reloadedGrp.RoutingProfileID != "" {
		t.Fatalf("expected deleted profile unbound from group, got %+v", reloadedGrp)
	}

	// Default profile cannot be deleted.
	if err := s.DeleteRoutingProfile(model.DefaultRoutingProfileID); err == nil {
		t.Fatal("expected error when deleting built-in default routing profile")
	}
}

func TestResetDefaultRulesRejectsEmptyProfileAndPreservesOtherSources(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	grp, err := s.CreateGroup(model.ProxyGroup{Name: "FullSub", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveRule(model.RoutingRule{Name: "sub-owned", OriginGroupId: grp.ID, Enabled: true, Outbound: "proxy"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveRule(model.RoutingRule{Name: "personal-default", ProfileID: model.DefaultRoutingProfileID, Enabled: true, Outbound: "direct"}); err != nil {
		t.Fatal(err)
	}

	// Empty explicit profileID must be rejected and leave all personal & subscription rules untouched.
	if _, err := s.ResetDefaultRules(""); err == nil {
		t.Fatal("expected error when ResetDefaultRules receives empty profileID")
	}
	var hasPersonal, hasSub bool
	for _, r := range s.Rules() {
		if r.Name == "personal-default" {
			hasPersonal = true
		}
		if r.Name == "sub-owned" && r.OriginGroupId == grp.ID {
			hasSub = true
		}
	}
	if !hasPersonal || !hasSub {
		t.Fatalf("empty profileID reset mutated rules: hasPersonal=%v hasSub=%v", hasPersonal, hasSub)
	}

	// Explicit default reset replaces default rules while preserving subscription-owned rules.
	if _, err := s.ResetDefaultRules(model.DefaultRoutingProfileID); err != nil {
		t.Fatalf("explicit default reset failed: %v", err)
	}
	hasPersonal, hasSub = false, false
	for _, r := range s.Rules() {
		if r.Name == "personal-default" {
			hasPersonal = true
		}
		if r.Name == "sub-owned" && r.OriginGroupId == grp.ID {
			hasSub = true
		}
	}
	if hasPersonal || !hasSub {
		t.Fatalf("explicit default reset mismatch: hasPersonal=%v hasSub=%v", hasPersonal, hasSub)
	}
}

func TestFullSubRefreshPreservesManualQuickRules(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	grp, err := s.CreateGroup(model.ProxyGroup{Name: "Plan", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
	if err != nil {
		t.Fatal(err)
	}
	feed := []model.RoutingRule{{Name: "feed", Enabled: true, Domains: "news.example", Outbound: "proxy"}}
	if err := s.ReplaceSubscriptionFullConfig(grp.ID, nil, feed, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveRule(model.RoutingRule{
		OriginGroupId: grp.ID,
		ProfileID:     "default",
		Enabled:       true,
		Name:          "quick-block",
		Domains:       "ads.example",
		Outbound:      "block",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceSubscriptionFullConfig(grp.ID, nil, feed, ""); err != nil {
		t.Fatal(err)
	}
	eff, _ := s.EffectiveRoutingForGroup(grp.ID, true, "default")
	if len(eff) != 2 || eff[0].Name != "quick-block" || eff[1].Name != "feed" {
		t.Fatalf("expected manual quick rule preserved ahead of refreshed feed rules, got %+v", eff)
	}
}

func TestR5StoreRegressions(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// 1. SavePolicyGroup rejects Go-RE2-invalid lookahead regexes even when core is stopped.
	if _, err := s.SavePolicyGroup(model.PolicyGroup{
		Tag:             "Main",
		Type:            "selector",
		IncludeAllNodes: true,
		IncludeRegex:    "^(?!trial)",
	}); err == nil {
		t.Fatal("expected invalid include regex to be rejected by SavePolicyGroup")
	}

	// 2. Duplicate rule IDs imported via sync are deduplicated so DeleteRule removes only one rule.
	if err := s.ReplaceSyncedDataWithRoutingProfiles(
		s.Settings(),
		s.Groups(),
		s.Profiles(),
		[]model.RoutingRule{
			{ID: 11, Name: "Mobile", Enabled: true, Domains: "m.example.org", Outbound: "direct"},
			{ID: 11, Name: "Desktop", Enabled: true, ProcessNames: "demo.exe", Domains: "d.example.org", Outbound: "direct"},
		},
		nil,
		nil,
	); err != nil {
		t.Fatal(err)
	}
	rules := s.Rules()
	if len(rules) != 2 || rules[0].ID == rules[1].ID {
		t.Fatalf("expected unique rule IDs after import, got %+v", rules)
	}
	if err := s.DeleteRule(rules[0].ID); err != nil {
		t.Fatal(err)
	}
	if len(s.Rules()) != 1 || s.Rules()[0].Name != "Desktop" {
		t.Fatalf("expected deleting Mobile rule to preserve Desktop rule, got %+v", s.Rules())
	}

	// 3. Staged cloud pull replacing an endpoint that reuses an existing ID must NOT inherit stale metrics.
	grp, err := s.CreateGroup(model.ProxyGroup{Name: "Sub", Type: model.GroupManual})
	if err != nil {
		t.Fatal(err)
	}
	oldProf, err := s.SaveProfile(model.ProxyProfile{
		GroupID:  grp.ID,
		Name:     "Old",
		Protocol: model.ProtocolSOCKS5,
		Config:   model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "198.51.100.1", ServerPort: 1080},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddProfileTraffic(oldProf.ID, 0, 500); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateProfileLatency(oldProf.ID, -1); err != nil {
		t.Fatal(err)
	}
	staged, commit := s.PrepareSubscription()
	newProf := model.ProxyProfile{
		ID:        oldProf.ID,
		GroupID:   grp.ID,
		Name:      "NewEndpoint",
		Protocol:  model.ProtocolSOCKS5,
		LatencyMs: 55,
		RxBytes:   18,
		Config:    model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "203.0.113.9", ServerPort: 1080},
	}
	if err := staged.ReplaceSyncedDataWithRoutingProfiles(staged.Settings(), staged.Groups(), []model.ProxyProfile{newProf}, staged.Rules(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	got, ok := s.GetProfile(oldProf.ID)
	if !ok || got.RxBytes != 18 || got.LatencyMs != 55 {
		t.Fatalf("expected replaced endpoint to keep synced metrics (18, 55), got (%d, %d)", got.RxBytes, got.LatencyMs)
	}
}
