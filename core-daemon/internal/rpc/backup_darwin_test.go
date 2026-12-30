package rpc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

const fixturePassword = "  临时口令 for tests only  "

func testBackupCall(s *Server, method string, p map[string]any) (any, error) {
	params, _ := json.Marshal(p)
	return s.dispatch(method, params)
}

func backupTestServer(t *testing.T) *Server {
	t.Helper()
	s, _ := continuityServer(t)
	s.state = model.StateStopped
	_, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.SyncEncryptionPassword = "private-sync"
		st.WebdavPassword = "private-webdav"
		st.WebdavUrl = "https://offline.invalid/dav"
		st.WebdavUsername = "local-only"
		st.ThemeMode = "DARK"
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func testBackupExport(t *testing.T, s *Server) string {
	t.Helper()
	got, err := testBackupCall(s, "backup/export", map[string]any{"password": fixturePassword})
	if err != nil {
		t.Fatal(err)
	}
	return got.(map[string]string)["json"]
}

func testBackupPreview(t *testing.T, s *Server, raw string) map[string]any {
	t.Helper()
	p := map[string]any{"json": raw, "password": fixturePassword}
	reply, err := testBackupCall(s, "backup/preview", p)
	if err != nil {
		t.Fatal(err)
	}
	meta := reply.(map[string]any)
	if meta["groups"].(int) == 0 || meta["token"] == "" {
		t.Fatal("invalid preview")
	}
	p["token"] = meta["token"]
	p["confirm"] = true
	return p
}

func TestMacEncryptedBackupAndSessionRedaction(t *testing.T) {
	s := backupTestServer(t)
	for _, bad := range []string{"", "short", "                ", strings.Repeat("中", 342)} {
		if _, err := testBackupCall(s, "backup/export", map[string]any{"password": bad}); !errors.Is(err, errBackupPassword) {
			t.Fatal("password policy")
		}
	}
	snap := s.stateSnapshot()
	if !snap.SyncEncryptionPasswordSet || !snap.WebdavPasswordSet {
		t.Fatal("no session indicators")
	}
	serialized, _ := json.Marshal(snap)
	if strings.Contains(string(serialized), "private-") {
		t.Fatal("snapshot contains cloud password")
	}
	if _, err := testBackupCall(s, "settings/update", map[string]any{"settings": snap.Settings}); err != nil {
		t.Fatal(err)
	}
	if got := s.store.Settings(); got.WebdavPassword != "private-webdav" || got.SyncEncryptionPassword != "private-sync" {
		t.Fatal("snapshot erased credential")
	}
	if _, err := testBackupCall(s, "settings/update", map[string]any{"settings": map[string]any{"webdavUrl": "https://another.invalid"}, "fields": []string{"webdavUrl"}}); err == nil {
		t.Fatal("credential could be forwarded")
	}
	_, err := s.store.SaveProfile(model.ProxyProfile{Name: "private-entry", GroupID: 1, Protocol: model.ProtocolHTTP, Config: model.ProxyConfig{
		Protocol: model.ProtocolHTTP, Server: "server.invalid", ServerPort: 12345, Password: "private-node"}})
	if err != nil {
		t.Fatal(err)
	}
	raw := testBackupExport(t, s)
	if raw == testBackupExport(t, s) || strings.Contains(raw, "private-") || strings.Contains(raw, "server.invalid") {
		t.Fatal("export not opaque or randomized")
	}
	plain, encrypted, err := openBackup(raw, fixturePassword)
	if err != nil || !encrypted || !strings.Contains(plain, "private-node") || strings.Contains(plain, "private-webdav") || strings.Contains(plain, "private-sync") {
		t.Fatal("credential scope")
	}
	if _, _, err = openBackup(raw, strings.TrimSpace(fixturePassword)); !errors.Is(err, errBackupPassword) {
		t.Fatal("wrong passphrase accepted")
	}
	var file backupFile
	if json.Unmarshal([]byte(raw), &file) != nil {
		t.Fatal("missing envelope")
	}
	file.Data[len(file.Data)-1] ^= 1
	corrupt, _ := json.Marshal(file)
	if _, _, err = openBackup(string(corrupt), fixturePassword); !errors.Is(err, errBackupPassword) {
		t.Fatal("corrupt file accepted")
	}
	if _, err = testBackupCall(s, "settings/update", map[string]any{"settings": map[string]any{"webdavPassword": "", "syncEncryptionPassword": ""}, "fields": []string{"webdavPassword", "syncEncryptionPassword"}}); err != nil {
		t.Fatal(err)
	}
	if st := s.store.Settings(); st.WebdavPassword != "" || st.SyncEncryptionPassword != "" {
		t.Fatal("clear failed")
	}
	if _, err = s.dispatch("sync/push", nil); !errors.Is(err, errBackupPassword) {
		t.Fatal("unencrypted push was not rejected before I/O")
	}
}

func TestMacBackupConfirmationAndCommit(t *testing.T) {
	s := backupTestServer(t)
	exported := testBackupExport(t, s)
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) { st.ThemeMode = "LIGHT" }); err != nil {
		t.Fatal(err)
	}
	p := testBackupPreview(t, s, exported)
	if s.store.Settings().ThemeMode != "LIGHT" {
		t.Fatal("preview changed data")
	}
	p["confirm"] = false
	if _, err := testBackupCall(s, "backup/import", p); !errors.Is(err, errBackupStale) {
		t.Fatal("confirmation required")
	}
	p["confirm"] = true
	if _, err := testBackupCall(s, "backup/import", p); err != nil {
		t.Fatal(err)
	}
	if s.store.Settings().ThemeMode != "DARK" || s.store.Settings().WebdavPassword != "private-webdav" {
		t.Fatal("wrong commit")
	}
	if _, err := testBackupCall(s, "backup/import", p); !errors.Is(err, errBackupStale) {
		t.Fatal("ticket reusable")
	}
	disk, err := store.Open(s.dataDir)
	if err != nil || disk.Settings().ThemeMode != "DARK" || disk.Settings().WebdavPassword != "private-webdav" || disk.Settings().SyncEncryptionPassword != "private-sync" {
		t.Fatal("bad stored settings")
	}
}

func TestMacBackupLegacyChangesAndRecovery(t *testing.T) {
	s := backupTestServer(t)
	raw, err := s.store.ExportBackupJSON()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if json.Unmarshal([]byte(raw), &doc) != nil {
		t.Fatal("legacy fixture")
	}
	settings := doc["settings"].(map[string]any)
	settings["mixedPort"] = 1234
	settings["systemProxyEnabled"] = true
	settings["tunEnabled"] = true
	settings["webdavPassword"] = "other-secret"
	settings["themeMode"] = "LIGHT"
	data, _ := json.Marshal(doc)
	raw = string(data)
	for _, mode := range []string{"file", "expiry", "revision", "proxy", "resume", "heal"} {
		p := testBackupPreview(t, s, raw)
		switch mode {
		case "file":
			p["json"] = raw + " "
		case "expiry":
			s.localPreview.expires = time.Now().Add(-time.Second)
		case "revision":
			_, err = s.store.UpdateSettings(func(st *model.AppSettings) { st.Language = "EN" })
		case "proxy":
			s.proxyRecoveryPending.Store(true)
		case "resume":
			s.pendingResume.active = true
		case "heal":
			s.pendingHeal.active = true
		}
		if err != nil {
			t.Fatal(err)
		}
		before := s.store.Snapshot()
		if _, err := testBackupCall(s, "backup/import", p); err == nil || !reflect.DeepEqual(before, s.store.Snapshot()) {
			t.Fatalf("unsafe %s restore", mode)
		}
		s.proxyRecoveryPending.Store(false)
		s.pendingResume.active = false
		s.pendingHeal.active = false
	}
	old := s.store.Settings()
	if _, err := testBackupCall(s, "backup/import", testBackupPreview(t, s, raw)); err != nil {
		t.Fatal(err)
	}
	got := s.store.Settings()
	if got.ThemeMode != "LIGHT" || got.TunEnabled || got.SystemProxyEnabled || got.MixedPort != old.MixedPort || got.WebdavPassword != old.WebdavPassword {
		t.Fatal("legacy restore took device settings")
	}
	before, err := os.ReadFile(filepath.Join(s.dataDir, "hacbox-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"{}", "null", `{"settings":{"webdavPassword":"private-data"}}`, `{"format":"boreal-backup","version":99}`} {
		if _, err := testBackupCall(s, "backup/preview", map[string]any{"json": bad}); err == nil || strings.Contains(err.Error(), "private-data") {
			t.Fatal("unsafe invalid document handling")
		}
	}
	after, err := os.ReadFile(filepath.Join(s.dataDir, "hacbox-state.json"))
	if err != nil || string(before) != string(after) {
		t.Fatal("bad preview modified disk")
	}
}

func TestMacBackupRunningConnectionSurvives(t *testing.T) {
	s := backupTestServer(t)
	runContinuity(t, s, "DIRECT")
	check := persistentTunnel(t, s)
	raw := testBackupExport(t, s)
	check()
	p := testBackupPreview(t, s, raw)
	before := s.store.Snapshot()
	if _, err := testBackupCall(s, "backup/import", p); !errors.Is(err, errBackupRunning) {
		t.Fatal("accepted restore while running", err)
	}
	check()
	if !reflect.DeepEqual(before, s.store.Snapshot()) || !s.engine.IsRunning() {
		t.Fatal("running data changed")
	}
}

func TestMacBackupRemoteConfirmation(t *testing.T) {
	s := backupTestServer(t)
	ss := s.store.Snapshot()
	payload := cloudsync.BuildPayload(ss.Settings, ss.Groups, ss.Profiles, ss.Rules, nil, ss.PolicyGroups)
	payload.RoutingProfiles = ss.RoutingProfiles
	for _, broken := range []cloudsync.SharedSettings{{ActiveRoutingProfileID: "missing"}, {OverrideJson: "{"}, {OutboundMode: "invalid"}} {
		candidate := payload
		candidate.SharedSettings = broken
		if validateMacCloudPayload(&candidate) == nil {
			t.Fatal("bad remote settings accepted")
		}
	}
	payload.SharedSettings.ThemeMode = "LIGHT"
	payload.SharedSettings.TunMtu = 8888
	payload.PlatformSnapshots["darwin"] = json.RawMessage(`{"perAppEnabled":true}`)
	raw, err := cloudsync.EncodeEnvelope(payload, ss.Settings.SyncEncryptionPassword)
	if err != nil {
		t.Fatal(err)
	}
	process := func(raw []byte, confirm bool, token string) (any, error) {
		v, commit := s.store.PrepareSubscription()
		return s.processMacRemoteBackup(raw, v, commit, confirm, token)
	}
	for _, diff := range []bool{true, false} {
		resp, err := process(raw, false, "")
		if err != nil {
			t.Fatal(err)
		}
		meta := resp.(*cloudsync.RemoteMeta)
		if meta.Token == "" || !meta.Encrypted || s.store.Settings().ThemeMode != "DARK" {
			t.Fatal("bad inspection")
		}
		if diff {
			if _, err := process(append(raw, ' '), true, meta.Token); !errors.Is(err, errBackupStale) {
				t.Fatal("accepted replaced remote")
			}
			continue
		}
		if _, err := process(raw, true, meta.Token); err != nil {
			t.Fatal(err)
		}
	}
	got := s.store.Settings()
	if got.ThemeMode != "LIGHT" || got.TunMtu != ss.Settings.TunMtu || got.PerAppEnabled != ss.Settings.PerAppEnabled || got.WebdavPassword != ss.Settings.WebdavPassword {
		t.Fatal("bad cloud merge")
	}
}

func TestMacPreparedCloudRestoreNeedsNoSecondDownload(t *testing.T) {
	s := backupTestServer(t)
	ss := s.store.Snapshot()
	payload := cloudsync.BuildPayload(ss.Settings, ss.Groups, ss.Profiles, ss.Rules, nil, ss.PolicyGroups)
	payload.RoutingProfiles = ss.RoutingProfiles
	payload.SharedSettings.ThemeMode = "LIGHT"
	raw, err := cloudsync.EncodeEnvelope(payload, ss.Settings.SyncEncryptionPassword)
	if err != nil {
		t.Fatal(err)
	}
	view, commit := s.store.PrepareSubscription()
	resp, err := s.processMacRemoteBackup(raw, view, commit, false, "")
	if err != nil {
		t.Fatal(err)
	}
	meta := resp.(*cloudsync.RemoteMeta)
	s.keepCloudPreview(meta, raw)
	if !meta.Prepared || s.store.Settings().ThemeMode == "LIGHT" {
		t.Fatal("preview must not apply")
	}
	params := map[string]any{"token": meta.Token, "confirm": true}
	if _, err = testBackupCall(s, "sync/pull", params); err != nil {
		t.Fatal(err)
	}
	if s.store.Settings().ThemeMode != "LIGHT" || len(s.cloudPreview.prepared) != 0 {
		t.Fatal("failed to apply once")
	}
	if _, err = testBackupCall(s, "sync/pull", params); !errors.Is(err, errBackupStale) {
		t.Fatal("accepted replay", err)
	}
}

func TestReviewMacBackupOfflineDependency(t *testing.T) {
	source := backupTestServer(t)
	target := backupTestServer(t)
	entry, err := source.store.SaveCustomRuleSet(model.RuleSetEntry{Tag: "from-backup", SourceType: "REMOTE_URL", Format: "source", URL: "https://rules.invalid/file.json?private=yes"})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(`{"version":2,"rules":[{"domain_suffix":["example.test"]}]}`)
	if err := source.rules.RestoreLocalFiles(engine.RuleSetFileBackup{Tag: entry.Tag, HasJson: true, JsonData: data}); err != nil {
		t.Fatal(err)
	}
	if _, err := source.store.SaveRule(model.RoutingRule{Name: "offline example", Enabled: true, ProfileID: "default", Outbound: "direct", RuleSets: entry.Tag}); err != nil {
		t.Fatal(err)
	}
	raw := testBackupExport(t, source)
	params := map[string]any{"json": raw, "password": fixturePassword}
	result, err := testBackupCall(target, "backup/preview", params)
	if err != nil {
		t.Fatal(err)
	}
	preview := result.(map[string]any)
	deps := preview["ruleDependencies"].([]cloudsync.RuleDependency)
	if len(deps) != 1 || deps[0].Source != "rules.invalid" || !deps[0].Included || len(deps[0].Rules) != 1 {
		t.Fatal(deps)
	}
	if !target.rules.BackupLocalFiles(entry.Tag).JsonAbsent {
		t.Fatal("preview modified disk")
	}
	params["confirm"] = true
	params["token"] = preview["token"]
	if _, err = testBackupCall(target, "backup/import", params); err != nil {
		t.Fatal(err)
	}
	if _, ok := target.rules.LocalFileInfo(entry.Tag, "source"); !ok || len(target.store.CustomRuleSets()) != 1 {
		t.Fatal("offline import failed")
	}
	payload := cloudsync.BuildPayload(source.store.Settings(), source.store.Groups(), source.store.Profiles(), source.store.Rules(), nil, source.store.PolicyGroups())
	payload.RoutingProfiles = source.store.RoutingProfiles()
	payload.CustomRuleSets = []model.RuleSetEntry{entry}
	payload.RuleFiles = source.collectRuleFiles(payload.CustomRuleSets)
	encrypted, err := cloudsync.EncodeEnvelope(payload, source.store.Settings().SyncEncryptionPassword)
	if err != nil {
		t.Fatal(err)
	}
	other := backupTestServer(t)
	process := func(token string) (any, error) {
		v, commit := other.store.PrepareSubscription()
		return other.processMacRemoteBackup(encrypted, v, commit, token != "", token)
	}
	meta, err := process("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = process(meta.(*cloudsync.RemoteMeta).Token); err != nil {
		t.Fatal(err)
	}
	if _, ok := other.rules.LocalFileInfo(entry.Tag, "source"); !ok || len(other.store.CustomRuleSets()) != 1 {
		t.Fatal("cloud restore failed")
	}
}

func TestMacSyncErrorsDoNotLeakTransportDetails(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{
		{cloudsync.ErrDAVAuth, "sync_auth_failed"},
		{cloudsync.ErrRemoteConflict, "sync_remote_conflict"},
		{cloudsync.ErrNoValidator, "sync_no_etag"},
		{cloudsync.ErrDecryptFailed, "backup_password"},
		{cloudsync.ErrPasswordNeeded, "backup_password"},
		{cloudsync.ErrDocumentTooLarge, "backup_too_large"},
		{errors.New("backend-specific error"), "webdav_failed"},
	} {
		if got := macSyncError(fmt.Errorf("sensitive remote URL: %w", tc.err)); got == nil || got.Error() != tc.code {
			t.Errorf("expected only %q", tc.code)
		}
	}
	if macSyncError(nil) != nil {
		t.Fatal("success treated as an error")
	}
}
