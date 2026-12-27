package rpc

import (
	"errors"
	"slices"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestReviewCloudCatalogConfirmationAndLegacyMerge(t *testing.T) {
	s := backupTestServer(t)
	entry := model.RuleSetEntry{Tag: "home", Name: "Home", Format: "source", SourceType: "REMOTE_URL", URL: "https://offline.invalid/v1"}
	if _, err := s.store.SaveCustomRuleSet(entry); err != nil {
		t.Fatal(err)
	}
	data := []byte(sampleRuleDocument)
	setFile := func(body []byte) {
		if err := s.rules.RestoreLocalFiles(engine.RuleSetFileBackup{Tag: entry.Tag, HasJson: true, JsonData: body}); err != nil {
			t.Fatal(err)
		}
	}
	setFile(data)
	state := s.store.Snapshot()
	payload := cloudsync.BuildPayload(state.Settings, state.Groups, state.Profiles, state.Rules, nil, state.PolicyGroups)
	payload.RoutingProfiles = state.RoutingProfiles
	var raw []byte
	process := func(token string) (any, error) {
		view, commit := s.store.PrepareSubscription()
		return s.processMacRemoteBackup(raw, view, commit, token != "", token)
	}
	preview := func() *cloudsync.RemoteMeta {
		var err error
		raw, err = cloudsync.EncodeEnvelope(payload, state.Settings.SyncEncryptionPassword)
		if err != nil {
			t.Fatal(err)
		}
		result, err := process("")
		if err != nil {
			t.Fatal(err)
		}
		return result.(*cloudsync.RemoteMeta)
	}
	meta := preview()
	if !slices.Equal(meta.RuleSetChanges.Retained, []string{"home"}) {
		t.Fatal("legacy forgot local item")
	}
	if _, err := process(meta.Token); err != nil {
		t.Fatal(err)
	}
	if len(s.store.CustomRuleSets()) != 1 {
		t.Fatal("removed by legacy payload")
	}
	payload.RuleSetScope = cloudsync.RuleSetScopeReplace
	if validateMacCloudPayload(&payload) == nil {
		t.Fatal("a missing catalog cannot request removal")
	}
	payload.CustomRuleSets = []model.RuleSetEntry{}
	meta = preview()
	if !slices.Equal(meta.RuleSetChanges.Removed, []string{"home"}) || !s.rules.BackupLocalFiles("home").HasJson {
		t.Fatal("destructive or wrong preview")
	}
	if _, err := process("not-the-ticket"); !errors.Is(err, errBackupStale) {
		t.Fatal(err)
	}
	setFile(append(data, ' '))
	if _, err := process(meta.Token); !errors.Is(err, errBackupStale) {
		t.Fatal("changed local file accepted", err)
	}
	if len(s.store.CustomRuleSets()) != 1 {
		t.Fatal("edited catalog changed")
	}
	meta = preview()
	if _, err := process(meta.Token); err != nil {
		t.Fatal(err)
	}
	if len(s.store.CustomRuleSets()) != 0 || s.rules.BackupLocalFiles("home").HasJson {
		t.Fatal("confirmed empty catalog not installed")
	}
	payload.CustomRuleSets = []model.RuleSetEntry{entry}
	payload.RuleFiles = map[string]cloudsync.RuleFile{"home": {Data: data, Digest: remoteVersion(data)}}
	meta = preview()
	if !slices.Equal(meta.RuleSetChanges.Added, []string{"home"}) {
		t.Fatal("missing diff")
	}
	if _, err := process(meta.Token); err != nil {
		t.Fatal(err)
	}
	if len(s.store.CustomRuleSets()) != 1 || !slices.Equal(s.rules.BackupLocalFiles("home").JsonData, data) {
		t.Fatal("round trip lost file")
	}
	payload.CustomRuleSets[0].URL = "https://offline.invalid/v2"
	meta = preview()
	if !slices.Equal(meta.RuleSetChanges.Replaced, []string{"home"}) {
		t.Fatal("changed source missing from preview")
	}
	payload.RuleFiles = nil
	if _, _, _, err := s.cloudRulePlan(s.store.CustomRuleSets(), &payload); !errors.Is(err, errBackupInvalid) {
		t.Fatal("bound stale bytes to a different source")
	}
	payload.CustomRuleSets = []model.RuleSetEntry{}
	payload.Rules = []model.RoutingRule{{RuleSets: "home", Name: "retained"}}
	entries, diff, _, err := s.cloudRulePlan(s.store.CustomRuleSets(), &payload)
	if err != nil || len(entries) != 1 || len(diff.Removed) != 0 || !slices.Equal(diff.Retained, []string{"home"}) {
		t.Fatal("removed active dependency", err)
	}
}
