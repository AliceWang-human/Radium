package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestSyncSelectedContent(t *testing.T) {
	for _, scope := range []cloudsync.Content{cloudsync.Subscriptions, cloudsync.Routing} {
		t.Run(string(scope), func(t *testing.T) {
			a, b := backupTestServer(t), backupTestServer(t)
			var blob []byte
			local, _ := migrationGroup(t, b, "https://example.invalid/local-feed")
			const shared = "https://example.invalid/shared"
			source, node := migrationGroup(t, a, shared)
			if _, err := a.store.SaveProfile(model.ProxyProfile{GroupID: 1, Name: "manual", Protocol: model.ProtocolSOCKS5, Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "127.0.0.1", ServerPort: 20458}}); err != nil {
				t.Fatal(err)
			}
			beforeRules, beforePolicies, prior := b.store.Rules(), b.store.PolicyGroups(), b.store.Settings()
			if _, err := a.store.UpdateSettings(func(st *model.AppSettings) { st.ThemeMode = "LIGHT"; st.Language = "EN"; st.PolicyGroupsEnabled = true }); err != nil {
				t.Fatal(err)
			}
			remote := remoteIO{content: scope, get: func(_ context.Context, st *model.AppSettings, etag *string) ([]byte, error) {
				if !strings.HasSuffix(st.SyncFileName, "."+string(scope)+".json") {
					t.Fatal("wrong file")
				}
				if len(blob) == 0 {
					return nil, cloudsync.ErrRemoteNotFound
				}
				*etag = "\"test\""
				return blob, nil
			}, put: func(_ context.Context, st *model.AppSettings, data []byte, etag string) error {
				if !strings.HasSuffix(st.SyncFileName, "."+string(scope)+".json") {
					t.Fatal("wrong file")
				}
				blob = data
				return nil
			}}
			if _, err := a.pushTo(context.Background(), "", remote); err != nil {
				t.Fatal(err)
			}
			doc, err := cloudsync.DecodeEnvelope(blob, prior.SyncEncryptionPassword)
			if err != nil || doc.Content != scope || doc.SharedSettings.ThemeMode != "" || doc.SharedSettings.Language != "" || len(doc.PlatformSnapshots) != 0 {
				t.Fatal("unexpected settings")
			}
			if len(doc.Groups) != 1 || doc.Groups[0].ID != source.ID || len(doc.Profiles) != 1 || doc.Profiles[0].ID != node.ID {
				t.Fatalf("scope has %d groups / %d profiles", len(doc.Groups), len(doc.Profiles))
			}
			if scope == cloudsync.Subscriptions && (len(doc.PolicyGroups) != 0 || len(doc.Rules) != 0 || len(doc.CustomRuleSets) != 0 || len(doc.RuleFiles) != 0) {
				t.Fatal("subscription scope included routing")
			}
			if a.store.RemoteBase(syncTarget(a.store.Settings())) != "" {
				t.Fatal("full receipt changed")
			}
			pull := func(scope cloudsync.Content, token string) (any, error) {
				view, commit := b.store.PrepareSubscription()
				return b.restoreContent(context.Background(), blob, view, commit, token != "", token, scope)
			}
			if _, err := pull("", ""); !errors.Is(err, errBackupInvalid) {
				t.Fatal("partial as full")
			}
			for i := 0; i < 2; i++ {
				v, err := pull(scope, "")
				if err != nil {
					t.Fatal(err)
				}
				token := v.(*cloudsync.RemoteMeta).Token
				if _, err = pull(scope, token); err != nil {
					t.Fatal(err)
				}
				if _, err = pull(scope, token); !errors.Is(err, errBackupStale) {
					t.Fatal("reused token")
				}
				current := b.store.Settings()
				if current.ThemeMode != prior.ThemeMode || current.Language != prior.Language || current.WebdavPassword != prior.WebdavPassword || current.SyncFileName != prior.SyncFileName || current.SystemProxyEnabled != prior.SystemProxyEnabled {
					t.Fatal("changed device settings")
				}
				original, ok := b.store.GetGroup(local.ID)
				if !ok || !reflect.DeepEqual(local, original) || len(b.store.Groups()) != 3 || len(b.store.Profiles()) != 2 {
					t.Fatal("unrelated group lost or import duplicated")
				}
				if scope == cloudsync.Subscriptions {
					if !reflect.DeepEqual(beforeRules, b.store.Rules()) || !reflect.DeepEqual(beforePolicies, b.store.PolicyGroups()) {
						t.Fatal("unselected route changed")
					}
				} else {
					pg, ok := b.store.EffectivePolicyGroupsForSub(b.store.Groups()[2].ID)
					if !ok || len(pg) != 1 || pg[0].Selected == "node:1" || pg[0].SourceGroupIds[0] == local.ID {
						t.Fatal("selector points to local ID")
					}
				}
			}
		})
	}
}

func TestSyncContentKeepsReferencesAndInputs(t *testing.T) {
	a, b := backupTestServer(t), backupTestServer(t)
	migrationGroup(t, b, "https://example.invalid/other")
	const url = "https://example.invalid/shared"
	local, node := migrationGroup(t, b, url)
	source, remote := migrationGroup(t, a, url)
	payload := cloudsync.SyncPayload{Content: cloudsync.Subscriptions, Groups: []model.ProxyGroup{source}, Profiles: []model.ProxyProfile{remote}}
	view, _ := b.store.PrepareSubscription()
	if err := view.MergeContent(&payload); err != nil {
		t.Fatal(err)
	}
	if n, ok := view.GetProfile(node.ID); !ok || n.GroupID != local.ID {
		t.Fatal("matching subscription lost its local ID")
	}
	payload.Profiles[0].Config.Server = "other.invalid"
	view, _ = b.store.PrepareSubscription()
	before := view.Snapshot()
	if err := view.MergeContent(&payload); err == nil || !reflect.DeepEqual(view.Snapshot(), before) {
		t.Fatal("rule target changed on a name-only match")
	}
	payload.Content = cloudsync.Routing
	payload.PolicyGroups = a.store.PolicyGroups()
	payload.Profiles[0].Config.Server = remote.Config.Server
	original, _ := json.Marshal(payload)
	for range 2 {
		view, _ = b.store.PrepareSubscription()
		if err := view.MergeContent(&payload); err != nil {
			t.Fatal(err)
		}
		after, _ := json.Marshal(payload)
		if !bytes.Equal(original, after) {
			t.Fatal("rebasing mutated the input snapshot")
		}
	}
}
func TestSyncEncryptedPolicy(t *testing.T) {
	s := backupTestServer(t)
	initial := s.store.Snapshot()
	doc := cloudsync.BuildPayload(initial.Settings, initial.Groups, initial.Profiles, initial.Rules, nil, initial.PolicyGroups)
	for _, tc := range []struct {
		pass string
		want error
	}{{"", cloudsync.ErrEncryptionRequired}, {"old-fixture-pass", errBackupPassword}} {
		raw, err := cloudsync.EncodeEnvelope(doc, tc.pass)
		if err != nil {
			t.Fatal(err)
		}
		view, commit := s.store.PrepareSubscription()
		if _, err = s.processMacRemoteBackup(raw, view, commit, false, ""); !errors.Is(err, tc.want) {
			t.Fatalf("unexpected format decision: %v", err)
		}
		if !reflect.DeepEqual(initial, s.store.Snapshot()) || s.cloudPreview.token != "" {
			t.Fatal("invalid remote changed local state")
		}
	}
}
