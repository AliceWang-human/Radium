package store_test

import (
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func TestDeduplicateProfilesPreservesSelectedAndRemapsRefs(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	g1 := st.Groups()[0]
	g2, err := st.CreateGroup(model.ProxyGroup{Name: "Other", Type: model.GroupManual})
	if err != nil {
		t.Fatal(err)
	}

	baseCfg := model.ProxyConfig{
		Protocol:        model.ProtocolVLESS,
		Server:          "Edge.Example.com",
		ServerPort:      443,
		UUID:            "11111111-1111-1111-1111-111111111111",
		Transport:       "ws",
		TransportPath:   "/ws",
		TlsEnabled:      true,
		Sni:             "edge.example.com",
		SourceProvider:  "sub-a",
		SourceName:      "orig-1",
	}
	dupSameCfg := baseCfg
	dupSameCfg.Server = "edge.example.com"
	dupSameCfg.SourceProvider = "sub-b"
	dupSameCfg.SourceName = "orig-2"

	diffPathCfg := baseCfg
	diffPathCfg.TransportPath = "/other"

	added1, err := st.AddProfiles(g1.ID, []model.ProxyProfile{
		{GroupID: g1.ID, Name: "Node A Slow", Protocol: model.ProtocolVLESS, Config: baseCfg, LatencyMs: 220, TxBytes: 100, RxBytes: 200},
		{GroupID: g1.ID, Name: "Node A Selected", Protocol: model.ProtocolVLESS, Config: dupSameCfg, LatencyMs: 180, TxBytes: 50, RxBytes: 60},
		{GroupID: g1.ID, Name: "Node A TimedOut", Protocol: model.ProtocolVLESS, Config: dupSameCfg, LatencyMs: 0, TxBytes: 10, RxBytes: 20},
		{GroupID: g1.ID, Name: "Node B Distinct", Protocol: model.ProtocolVLESS, Config: diffPathCfg, LatencyMs: 90},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddProfiles(g2.ID, []model.ProxyProfile{
		{GroupID: g2.ID, Name: "Same In Group 2", Protocol: model.ProtocolVLESS, Config: baseCfg, LatencyMs: 80},
	}); err != nil {
		t.Fatal(err)
	}

	slowID := added1[0].ID
	selectedID := added1[1].ID
	timedOutID := added1[2].ID
	distinctID := added1[3].ID

	if _, err := st.UpdateSettings(func(s *model.AppSettings) {
		s.SelectedProfileId = selectedID
		s.SelectedGroupId = g1.ID
		s.LastProfileByGroup = map[int64]int64{g1.ID: slowID}
	}); err != nil {
		t.Fatal(err)
	}
	pg, err := st.SavePolicyGroup(model.PolicyGroup{
		Tag:        "Select",
		Type:       "selector",
		Selected:   "node:" + itoa(slowID),
		MemberRefs: []string{"node:" + itoa(slowID), "node:" + itoa(selectedID), "node:" + itoa(timedOutID)},
	})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := st.SaveRule(model.RoutingRule{
		Name:      "Pinned Rule",
		Enabled:   true,
		Domains:   "pinned.example",
		Outbound:  "node:" + itoa(timedOutID),
		ProfileID: model.DefaultRoutingProfileID,
	})
	if err != nil {
		t.Fatal(err)
	}

	removed, remapped, changedRuntime, err := st.DeduplicateProfiles(g1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 2 {
		t.Fatalf("expected 2 duplicates removed, got %d", removed)
	}
	if !changedRuntime {
		t.Fatalf("expected changedRuntime=true because policy group and rule were remapped")
	}
	if remapped[slowID] != selectedID || remapped[timedOutID] != selectedID {
		t.Fatalf("expected duplicates remapped to active selectedID=%d, got %+v", selectedID, remapped)
	}

	// Surviving profile in g1 should include selectedID and distinctID; g2 untouched.
	var g1IDs, g2Count []int64
	var survivor model.ProxyProfile
	for _, p := range st.Profiles() {
		if p.GroupID == g1.ID {
			g1IDs = append(g1IDs, p.ID)
			if p.ID == selectedID {
				survivor = p
			}
		} else if p.GroupID == g2.ID {
			g2Count = append(g2Count, p.ID)
		}
	}
	if len(g1IDs) != 2 || len(g2Count) != 1 {
		t.Fatalf("unexpected remaining counts: g1=%v g2=%v", g1IDs, g2Count)
	}
	if survivor.TxBytes != 160 || survivor.RxBytes != 280 {
		t.Fatalf("expected merged traffic tx=160 rx=280, got tx=%d rx=%d", survivor.TxBytes, survivor.RxBytes)
	}
	if st.Settings().LastProfileByGroup[g1.ID] != selectedID {
		t.Fatalf("expected LastProfileByGroup remapped to %d, got %d", selectedID, st.Settings().LastProfileByGroup[g1.ID])
	}

	// Verify policy group selection & deduplicated memberRefs
	var updatedPG model.PolicyGroup
	for _, item := range st.PolicyGroups() {
		if item.ID == pg.ID {
			updatedPG = item
		}
	}
	wantRef := "node:" + itoa(selectedID)
	if updatedPG.Selected != wantRef {
		t.Fatalf("expected policy group selected=%s, got %s", wantRef, updatedPG.Selected)
	}
	if len(updatedPG.MemberRefs) != 1 || updatedPG.MemberRefs[0] != wantRef {
		t.Fatalf("expected deduplicated memberRefs=[%s], got %v", wantRef, updatedPG.MemberRefs)
	}

	// Verify routing rule remapped cleanly
	var updatedRule model.RoutingRule
	for _, item := range st.Rules() {
		if item.ID == rule.ID {
			updatedRule = item
		}
	}
	if updatedRule.Outbound != wantRef {
		t.Fatalf("expected rule outbound=%s, got %s", wantRef, updatedRule.Outbound)
	}
	_ = distinctID
}

func TestExportGroupShareLinksSkipsNonPortableConfigs(t *testing.T) {
	baseVless := model.ProxyConfig{
		Protocol:   model.ProtocolVLESS,
		Server:     "1.2.3.4",
		ServerPort: 443,
		UUID:       "11111111-1111-1111-1111-111111111111",
		TlsEnabled: true,
		Sni:        "example.com",
	}
	detourVless := baseVless
	detourVless.DetourRef = "node:1"
	profiles := []model.ProxyProfile{
		{
			ID:     1,
			Name:   "HK VLESS",
			Config: baseVless,
		},
		{
			ID:   2,
			Name: "Chain 1",
			Config: model.ProxyConfig{
				Protocol:  model.ProtocolChain,
				ChainHops: []string{"node:1"},
			},
		},
		{
			ID:     3,
			Name:   "Detour VLESS",
			Config: detourVless,
		},
		{
			ID:   4,
			Name: "Raw Custom",
			Config: model.ProxyConfig{
				Protocol:       model.ProtocolCustom,
				RawSingBoxJson: "{\n  \"outbounds\": []\n}",
			},
		},
		{
			ID:   5,
			Name: "OC With Cookie",
			Config: model.ProxyConfig{
				Protocol:   model.ProtocolOpenConnect,
				Server:     "vpn.example.com",
				ServerPort: 443,
				OcCookie:   "secret-cookie",
			},
		},
	}

	links, exported, skipped := parser.ExportGroupShareLinks(profiles)
	if exported != 1 || skipped != 4 {
		t.Fatalf("expected exported=1 skipped=4, got exported=%d skipped=%d links=%q", exported, skipped, links)
	}
	parsed, ok := parser.ParseShareLink(links)
	if !ok || parsed.Config.Server != "1.2.3.4" || parsed.Config.DetourRef != "" {
		t.Fatalf("exported link failed round-trip parse: ok=%v parsed=%+v", ok, parsed)
	}
}

func TestDeduplicatePreservesDistinctDynamicPolicyGroupCandidates(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	g := st.Groups()[0]
	cfg := model.ProxyConfig{
		Protocol:   model.ProtocolVLESS,
		Server:     "edge.example.com",
		ServerPort: 443,
		UUID:       "11111111-1111-1111-1111-111111111111",
		TlsEnabled: true,
		Sni:        "edge.example.com",
	}
	added, err := st.AddProfiles(g.ID, []model.ProxyProfile{
		{GroupID: g.ID, Name: "Default-1", Protocol: model.ProtocolVLESS, Config: cfg},
		{GroupID: g.ID, Name: "Default-2", Protocol: model.ProtocolVLESS, Config: cfg},
		{GroupID: g.ID, Name: "Region-X", Protocol: model.ProtocolVLESS, Config: cfg},
	})
	if err != nil {
		t.Fatalf("AddProfiles: %v", err)
	}
	if _, err := st.SavePolicyGroup(model.PolicyGroup{
		Tag:             "Special",
		Type:            "selector",
		IncludeAllNodes: true,
		IncludeRegex:    "^Region-X$",
	}); err != nil {
		t.Fatalf("SavePolicyGroup: %v", err)
	}
	if _, err := st.UpdateSettings(func(s *model.AppSettings) {
		s.SelectedProfileId = added[0].ID
		s.SelectedGroupId = g.ID
	}); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}

	removed, _, _, err := st.DeduplicateProfiles(g.ID)
	if err != nil {
		t.Fatalf("DeduplicateProfiles: %v", err)
	}
	if removed != 1 {
		t.Fatalf("expected only Default-2 removed (removed=1) while keeping Region-X, got removed=%d", removed)
	}
	names := map[string]bool{}
	for _, p := range st.Profiles() {
		names[p.Name] = true
	}
	if !names["Default-1"] || !names["Region-X"] {
		t.Fatalf("expected Default-1 and Region-X preserved, got %v", names)
	}
}

func TestBackupExcludesAndPreservesDeviceLocalTailscale(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if _, err := st.UpdateSettings(func(s *model.AppSettings) {
		s.Tailscale = model.TailscaleConfig{
			Enabled:  true,
			AuthKey:  "device-a-local-secret",
			ExitNode: "100.64.0.10",
		}
	}); err != nil {
		t.Fatalf("UpdateSettings A: %v", err)
	}
	raw, err := st.ExportBackupJSON()
	if err != nil {
		t.Fatalf("ExportBackupJSON: %v", err)
	}
	if strings.Contains(raw, "device-a-local-secret") || strings.Contains(raw, "100.64.0.10") {
		t.Fatalf("backup JSON must not export device-local Tailscale settings: %s", raw)
	}
	if _, err := st.UpdateSettings(func(s *model.AppSettings) {
		s.Tailscale = model.TailscaleConfig{
			Enabled: false,
			AuthKey: "device-b-local-secret",
		}
	}); err != nil {
		t.Fatalf("UpdateSettings B: %v", err)
	}
	if err := st.ImportBackupJSON(raw); err != nil {
		t.Fatalf("ImportBackupJSON: %v", err)
	}
	got := st.Settings().Tailscale
	if got.Enabled || got.AuthKey != "device-b-local-secret" {
		t.Fatalf("ImportBackupJSON overwrote device-local Tailscale settings: %+v", got)
	}
}

func TestDeduplicateRemapsOverrideAppendNodeGroupsAndProtectsUnparseable(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	g := st.Groups()[0]
	cfg := model.ProxyConfig{
		Protocol:   model.ProtocolVLESS,
		Server:     "override.example.com",
		ServerPort: 443,
		UUID:       "33333333-3333-3333-3333-333333333333",
		TlsEnabled: true,
		Sni:        "override.example.com",
	}
	added, err := st.AddProfiles(g.ID, []model.ProxyProfile{
		{GroupID: g.ID, Name: "Keep", Protocol: model.ProtocolVLESS, Config: cfg},
		{GroupID: g.ID, Name: "Dup", Protocol: model.ProtocolVLESS, Config: cfg},
	})
	if err != nil {
		t.Fatalf("AddProfiles: %v", err)
	}
	keepID, dupID := added[0].ID, added[1].ID
	if _, err := st.UpdateSettings(func(s *model.AppSettings) {
		s.SelectedProfileId = keepID
		s.SelectedGroupId = g.ID
		s.OverrideJson = `{"enabled":false,"futureField":"keep-me","appendNodeGroups":[{"targetGroupTag":"Pinned","memberRefs":["node:` + itoa(keepID) + `","node:` + itoa(dupID) + `","direct"]}]}`
	}); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}

	removed, _, changedRuntime, err := st.DeduplicateProfiles(g.ID)
	if err != nil {
		t.Fatalf("DeduplicateProfiles: %v", err)
	}
	if removed != 1 || !changedRuntime {
		t.Fatalf("expected removed=1 changedRuntime=true, got removed=%d changedRuntime=%v", removed, changedRuntime)
	}
	ov := st.Settings().OverrideJson
	if !strings.Contains(ov, `"futureField":"keep-me"`) {
		t.Fatalf("override unknown field was lost: %s", ov)
	}
	if strings.Contains(ov, "node:"+itoa(dupID)) {
		t.Fatalf("stale duplicate node ref remained in overrideJson: %s", ov)
	}
	if strings.Count(ov, `"node:`+itoa(keepID)+`"`) != 1 {
		t.Fatalf("expected deduplicated single keepID ref in appendNodeGroups, got: %s", ov)
	}

	// Unparseable overrideJson referencing a node ID must protect that node from deletion.
	more, err := st.AddProfiles(g.ID, []model.ProxyProfile{
		{GroupID: g.ID, Name: "ProtectedDup", Protocol: model.ProtocolVLESS, Config: cfg},
	})
	if err != nil {
		t.Fatalf("AddProfiles 2: %v", err)
	}
	protID := more[0].ID
	if _, err := st.UpdateSettings(func(s *model.AppSettings) {
		s.OverrideJson = `{ broken json referencing "node:` + itoa(protID) + `"`
	}); err != nil {
		t.Fatalf("UpdateSettings malformed: %v", err)
	}
	removed2, _, _, err := st.DeduplicateProfiles(g.ID)
	if err != nil {
		t.Fatalf("DeduplicateProfiles malformed override: %v", err)
	}
	if removed2 != 0 {
		t.Fatalf("expected node referenced by unparseable overrideJson to be protected, removed=%d", removed2)
	}
}

func TestExportGroupShareLinksSkipsLossyParameters(t *testing.T) {
	base := model.ProxyConfig{
		Protocol:   model.ProtocolVLESS,
		Server:     "lossy.example.com",
		ServerPort: 443,
		UUID:       "44444444-4444-4444-4444-444444444444",
		TlsEnabled: true,
		Sni:        "lossy.example.com",
	}
	wsCustom := base
	wsCustom.Transport = "ws"
	wsCustom.TransportPath = "/demo"
	wsCustom.TransportHeaders = map[string][]string{"X-Route": {"blue"}}

	ssUot := model.ProxyConfig{
		Protocol:     model.ProtocolShadowsocks,
		Server:       "lossy.example.com",
		ServerPort:   443,
		Method:       "aes-256-gcm",
		Password:     "fixture",
		SsUotVersion: 2,
	}
	tcpOnly := base
	tcpOnly.TCPOnly = true
	muxOn := base
	muxOn.MuxEnabled = true

	links, exported, skipped := parser.ExportGroupShareLinks([]model.ProxyProfile{
		{ID: 1, Name: "Plain", Config: base},
		{ID: 2, Name: "WSCustom", Config: wsCustom},
		{ID: 3, Name: "SSUot", Config: ssUot},
		{ID: 4, Name: "TCPOnly", Config: tcpOnly},
		{ID: 5, Name: "MuxOn", Config: muxOn},
	})
	if exported != 1 || skipped != 4 {
		t.Fatalf("expected exported=1 skipped=4, got exported=%d skipped=%d links=%q", exported, skipped, links)
	}
}

func itoa(v int64) string {
	return strings.TrimSpace(string([]byte{byte('0' + v)}))
}
