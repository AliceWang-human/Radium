package rpc

import (
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func migrationGroup(t *testing.T, s *Server, source string) (model.ProxyGroup, model.ProxyProfile) {
	t.Helper()
	g, err := s.store.CreateGroup(model.ProxyGroup{Name: "Example", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: source, ProxyOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	node, err := s.store.SaveProfile(model.ProxyProfile{GroupID: g.ID, Name: "Local", Protocol: model.ProtocolSOCKS5, Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "127.0.0.1", ServerPort: 19876}})
	if err != nil {
		t.Fatal(err)
	}
	ref := "node:" + strconv.FormatInt(node.ID, 10)
	_, err = s.store.SavePolicyGroup(model.PolicyGroup{Tag: "first", OriginGroupId: g.ID, Selected: ref, MemberRefs: []string{ref, "direct"}, SourceGroupIds: []int64{g.ID}})
	if err != nil {
		t.Fatal(err)
	}
	return g, node
}

func TestGroupBundle(t *testing.T) {
	s := backupTestServer(t)
	g, node := migrationGroup(t, s, "https://example.invalid/private-feed")
	_, err := s.store.SavePolicyGroup(model.PolicyGroup{Tag: "other", OriginGroupId: g.ID, SourceGroupIds: []int64{1}})
	if err != nil {
		t.Fatal(err)
	}
	p := map[string]any{"groupId": g.ID, "password": fixturePassword}
	plan, err := testBackupCall(s, "backup/preview", p)
	if err != nil {
		t.Fatal(err)
	}
	counts := plan.(store.GroupPlan)
	if counts.Profiles != 1 || counts.PolicyGroups != 1 || !reflect.DeepEqual(counts.SkippedPolicies, []string{"other"}) {
		t.Fatal("migration plan")
	}
	p["token"] = counts.Token
	res, err := testBackupCall(s, "backup/export", p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = testBackupCall(s, "backup/export", p); !errors.Is(err, errBackupStale) {
		t.Fatal("replay")
	}
	raw := res.(map[string]string)["json"]
	plain, encrypted, err := openBackup(raw, fixturePassword)
	if err != nil || !encrypted || strings.Contains(plain, "private-") || strings.Contains(plain, "settings") {
		t.Fatal("unexpected transfer content")
	}
	dst := backupTestServer(t)
	old, _ := migrationGroup(t, dst, "https://example.invalid/existing")
	original := dst.store.Profiles()
	before := dst.store.Settings()
	if _, err = testBackupCall(dst, "backup/preview", map[string]any{"json": plain}); err == nil {
		t.Fatal("accepted plaintext group")
	}
	args := testBackupPreview(t, dst, raw)
	if _, err = testBackupCall(dst, "backup/import", args); err != nil {
		t.Fatal(err)
	}
	nodes := dst.store.Profiles()
	groups := dst.store.Groups()
	got := groups[len(groups)-1]
	if len(nodes) != len(original)+1 || !reflect.DeepEqual(nodes[:len(original)], original) || got.ID == old.ID || got.Name == old.Name || got.Type != model.GroupManual || got.SubscriptionUrl != "" || dst.store.Settings().WebdavPassword != before.WebdavPassword {
		t.Fatal("overwrote local data")
	}
	pg, ok := dst.store.EffectivePolicyGroupsForSub(got.ID)
	id := nodes[len(nodes)-1].ID
	if !ok || len(pg) != 1 || pg[0].SourceGroupIds[0] != got.ID || id == node.ID || pg[0].Selected != "node:"+strconv.FormatInt(id, 10) || pg[0].MemberRefs[0] != pg[0].Selected {
		t.Fatal("wrong selector after import")
	}
	if _, err = testBackupCall(dst, "backup/import", args); !errors.Is(err, errBackupStale) {
		t.Fatal("duplicate import")
	}
}

func TestRestoreReceiptCannotReapplyOrExposeInput(t *testing.T) {
	s := backupTestServer(t)
	s.instanceID = "one"
	migrationGroup(t, s, "https://example.invalid/hidden")
	args := testBackupPreview(t, s, testBackupExport(t, s))
	id := strings.Repeat("ba", 16)
	args["operationInstance"], args["operationId"] = s.instanceID, id
	body, _ := json.Marshal(args)
	req := Request{Method: "backup/import", Params: body}
	if _, err := s.scheduleRequest(nil, req)(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.scheduleRequest(nil, req)(); err == nil || err.Error() != "operation_registered" {
		t.Fatal("restore replayed")
	}
	item, err := s.operations.Get(id, false, false)
	if err != nil || !item.Finished || string(item.Result) != `{"ok":true}` {
		t.Fatal("retained more than a receipt")
	}
	if raw, _ := json.Marshal(s.operations.List()); strings.Contains(string(raw), "hidden") || strings.Contains(string(raw), fixturePassword) {
		t.Fatal("private restore data in operation list")
	}
	args["operationInstance"] = "two"
	req.Params, _ = json.Marshal(args)
	if _, err := s.scheduleRequest(nil, req)(); err == nil || err.Error() != "operation_outcome_unknown" {
		t.Fatal("accepted old core receipt")
	}
}
