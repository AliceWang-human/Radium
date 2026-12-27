package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func TestReviewBatchDeadline(t *testing.T) {
	req := urlTestRequest{run: "batch", ProfileIDs: []int64{1, 2, 3, 4, 1}}
	result := req.summary(map[int64]bool{1: true, 2: true, 3: true}, map[int64]int{1: 20, 2: 0}, true)
	if result["total"] != 4 || result["tested"] != 2 || result["deadlineExceeded"] != true {
		t.Fatal(result)
	}
	for key, id := range map[string]int64{"succeeded": 1, "failed": 2, "incomplete": 3, "skipped": 4} {
		if !reflect.DeepEqual(result[key], []int64{id}) {
			t.Fatal(key, result)
		}
	}
}

func TestReviewBindingsAreAtomic(t *testing.T) {
	s := newTestRPCServer(t)
	a, err := s.store.SaveRule(model.RoutingRule{Name: "one", ProfileID: "default", Domains: "one.test", Outbound: "direct", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.store.SaveRule(model.RoutingRule{Name: "two", ProfileID: "default", Domains: "two.test", Outbound: "direct", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	initial := s.store.Snapshot()
	apply := func(last int64) error {
		raw, err := json.Marshal(map[string]any{
			"group":    model.PolicyGroup{Tag: "Study", MemberRefs: []string{"direct"}, Selected: "direct"},
			"enable":   true,
			"bindings": []store.RuleBinding{{ID: a.ID, Previous: "direct", Target: "pg:Study"}, {ID: last, Previous: "direct", Target: "pg:Study"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.dispatch("policy/save", raw)
		return err
	}
	if err := apply(-1); !errors.Is(err, store.ErrStagedRevisionConflict) {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(s.store.Snapshot(), initial) {
		t.Fatal("partial operation committed")
	}
	if err := apply(b.ID); err != nil {
		t.Fatal(err)
	}
	if !s.store.Settings().PolicyGroupsEnabled {
		t.Fatal("group not enabled")
	}
	for _, r := range s.store.Rules() {
		if (r.ID == a.ID || r.ID == b.ID) && r.Outbound != "pg:Study" {
			t.Fatal("missing binding")
		}
	}
}

func TestReviewExitCompensation(t *testing.T) {
	status := model.TailscaleStatusSnapshot{EndpointActive: true, ExitNode: &model.TailscalePeerStatus{StableID: "previous"}}
	disk := errors.New("disk")
	for _, restoreFails := range []bool{false, true} {
		var got []string
		err := switchExitNode(status, "target", func(ctx context.Context, id string) error {
			if ctx.Err() != nil {
				t.Fatal("cancelled compensation")
			}
			got = append(got, id)
			if restoreFails && id == "previous" {
				return errors.New("restore")
			}
			return nil
		}, func() error { return disk })
		if !reflect.DeepEqual(got, []string{"target", "previous"}) || err == nil {
			t.Fatal(got, err)
		}
		if restoreFails && err.Error() != "tailscale_exit_restore_failed" || !restoreFails && !errors.Is(err, disk) {
			t.Fatal(err)
		}
	}
	if err := switchExitNode(model.TailscaleStatusSnapshot{}, "target", nil, func() error { return disk }); err != disk {
		t.Fatal(err)
	}
}

func TestReviewOfflineRules(t *testing.T) {
	a, b := newTestRPCServer(t), newTestRPCServer(t)
	entries := []model.RuleSetEntry{{Tag: "work-rule", SourceType: "REMOTE_URL", Format: "source", URL: "https://example.test/rule.json?q=hidden"}}
	rules := []model.RoutingRule{{Name: "Test route", RuleSets: "work-rule"}}
	data := []byte(`{"version":2,"rules":[{"domain_suffix":["example.test"]}]}`)
	files := engine.RuleSetFileBackup{Tag: "work-rule", HasJson: true, JsonData: data}
	if err := a.rules.RestoreLocalFiles(files); err != nil {
		t.Fatal(err)
	}
	archive := a.collectRuleFiles(entries)
	payload := cloudsync.SyncPayload{CustomRuleSets: entries, RuleFiles: archive, Rules: rules}
	raw, err := cloudsync.EncodeEnvelope(payload, "fixture password")
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := cloudsync.DecodeEnvelope(raw, "fixture password")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := b.planRuleRestore(decoded.CustomRuleSets, decoded.Rules, decoded.RuleFiles)
	if err != nil || len(plan.dependencies) != 1 || plan.dependencies[0].Source != "example.test" || !plan.dependencies[0].Included || len(plan.dependencies[0].Rules) != 1 {
		t.Fatal(plan.dependencies, err)
	}
	old := b.rules.BackupLocalFiles(files.Tag)
	if !old.JsonAbsent {
		t.Fatal("preview wrote files")
	}
	undo, err := plan.install(b.rules)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := b.rules.LocalFileInfo(files.Tag, "source"); !ok {
		t.Fatal("missing after install")
	}
	b.activeConfigJSON = `{"route":{"rules":[{"action":"route"}]}}`
	if b.ruleSetsAffectRuntime([]engine.RuleSetFileBackup{old}, b.activeConfigJSON) {
		t.Fatal("unrelated reload")
	}
	b.activeConfigJSON = `{"dns":{"rules":[{"rule_set":["work-rule"]}]}}`
	if !b.ruleSetsAffectRuntime([]engine.RuleSetFileBackup{old}, b.activeConfigJSON) {
		t.Fatal("missed DNS reference")
	}
	if b.ruleSetsAffectRuntime([]engine.RuleSetFileBackup{files}, b.activeConfigJSON) {
		t.Fatal("unchanged reload")
	}
	if err := undo(); err != nil || !b.rules.BackupLocalFiles(files.Tag).JsonAbsent {
		t.Fatal("rollback", err)
	}
	missing, err := b.planRuleRestore(entries, rules, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := missing.install(b.rules); err == nil {
		t.Fatal("missing file silently accepted")
	}
	archive[files.Tag] = cloudsync.RuleFile{Data: data, Digest: "incorrect"}
	if _, err := b.planRuleRestore(entries, rules, archive); err == nil {
		t.Fatal("wrong digest")
	}
}

func TestReviewRulesSerialized(t *testing.T) {
	s := newTestRPCServer(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		w.Write([]byte(`{"version":2,"rules":[{"domain_suffix":["example.test"]}]}`))
	}))
	defer srv.Close()
	raw, _ := json.Marshal(model.RuleSetEntry{Tag: "work-rule", SourceType: "REMOTE_URL", Format: "source", URL: srv.URL + "/custom.json"})
	done := make(chan error, 2)
	go func() { _, err := s.dispatch("ruleset/save", raw); done <- err }()
	select {
	case <-entered:
	case err := <-done:
		close(release)
		t.Fatal(err)
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("download did not start")
	}
	// A slow staged save must not freeze deletion. The deletion wins even
	// if the tag did not yet have a committed file or catalog entry.
	deleted := make(chan error, 1)
	go func() { _, err := s.dispatch("ruleset/delete", json.RawMessage(`{"tag":"work-rule"}`)); deleted <- err }()
	select {
	case err := <-deleted:
		close(release)
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("rule deletion blocked on a download")
	}
	if err := <-done; !errors.Is(err, store.ErrStagedRevisionConflict) {
		t.Fatal("a superseded save must be reported as stale", err)
	}
	if len(s.store.CustomRuleSets()) > 0 || s.rules.BackupLocalFiles("work-rule").HasJson {
		t.Fatal("resurrected deletion")
	}
}

func TestReviewSubscriptionErrors(t *testing.T) {
	for msg, code := range map[string]string{"timeout": "subscription_timeout", "subscription_policy_conflict": "subscription_policy_conflict", "no valid proxy nodes": "subscription_empty", "existing nodes preserved": "subscription_preserved", "failed to reload running core": "subscription_reload_failed", "unknown": "subscription_invalid"} {
		_, err := subscriptionReply(nil, errors.New(msg+" https://example.test/?private"))
		if err == nil || err.Error() != code {
			t.Fatal(code, err)
		}
	}
	if _, err := subscriptionReply(nil, errAlreadyRefreshing); err == nil || err.Error() != "subscription_busy" {
		t.Fatal(err)
	}
}

func TestReviewProfileActionsUseExplicitScope(t *testing.T) {
	s := newTestRPCServer(t)
	group := s.store.Groups()[0].ID
	other, err := s.store.CreateGroup(model.ProxyGroup{Name: "B", Type: model.GroupManual})
	if err != nil {
		t.Fatal(err)
	}
	var nodes []model.ProxyProfile
	for i, id := range []int64{group, other.ID, other.ID} {
		cfg := model.DefaultProxyConfig()
		cfg.Protocol, cfg.Server, cfg.ServerPort = model.ProtocolSOCKS5, "192.0.2.1", 1080+i
		p, err := s.store.SaveProfile(model.ProxyProfile{Name: "test", GroupID: id, Protocol: cfg.Protocol, Config: cfg})
		if err != nil {
			t.Fatal(err)
		}
		nodes = append(nodes, p)
	}
	ids := []int64{nodes[0].ID, nodes[1].ID, nodes[2].ID}
	s.store.BeginProbe(ids, "checked")
	for _, node := range nodes {
		if _, ok := s.store.RecordProbe(node, 0, "checked", "timeout"); !ok {
			t.Fatal("missing probe")
		}
	}
	for _, raw := range []string{`{}`, `{"groupId":0}`, `{"groupId":-1}`, `{"groupId":1,"allGroups":true}`, `{"groupId":"wrong"}`} {
		if _, err := s.dispatch("profiles/clearLatencies", json.RawMessage(raw)); err == nil {
			t.Errorf("invalid clear accepted: %s", raw)
		}
	}
	for _, id := range ids {
		if p, ok := s.store.GetProfile(id); !ok || p.LatencyMs != 0 {
			t.Error("invalid scope changed measurements")
		}
	}
	view, _ := s.store.PrepareSubscription()
	params := map[string]any{"allGroups": true, "profileIds": ids[:2], "run": "checked"}
	del := func() error {
		raw, _ := json.Marshal(params)
		_, err := s.dispatch("profiles/deleteTimedOut", raw)
		return err
	}
	if err := del(); err == nil {
		t.Error("an all-group deletion requires a revision")
	}
	params["revision"] = view.StageRevision()
	params["groupId"] = group
	if err := del(); err == nil {
		t.Error("contradictory scope was accepted")
	}
	delete(params, "groupId")
	params["run"] = "stale"
	if err := del(); err == nil {
		t.Error("stale run was accepted")
	}
	params["run"] = "checked"
	if err := del(); err != nil {
		t.Fatal(err)
	}
	if left := s.store.Profiles(); len(left) != 1 || left[0].ID != ids[2] {
		t.Fatal("cleanup crossed preview boundary")
	}
	if _, err := s.dispatch("profiles/clearLatencies", json.RawMessage(`{"allGroups":true}`)); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.store.GetProfile(ids[2]); p.LatencyMs != -1 {
		t.Error("explicit clear failed")
	}
}

func TestReviewTrafficResetRequiresValidScope(t *testing.T) {
	s := newIsolatedRPCServer(t)
	p, err := s.store.SaveProfile(model.ProxyProfile{Name: "Sample"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.traffic.Record(now, []model.AppTrafficDelta{{ProfileID: p.ID, ProxyDown: 20}})
	s.accumulateProfileTraffic(p.ID, 12, 13)
	for _, raw := range []string{"null", "[]", "{", `{"includeProfiles":"yes"}`, `{"includeProfiles":null}`, `{"includeProfile":true}`} {
		if _, err := s.dispatch("traffic/reset", json.RawMessage(raw)); err == nil {
			t.Errorf("invalid scope accepted: %s", raw)
		}
	}
	if got := s.traffic.Query("day", now).Nodes[p.ID].RxBytes; got != 20 {
		t.Errorf("invalid request erased history: %d", got)
	}
	if _, err := s.dispatch("profiles/resetTraffic", json.RawMessage(`{"groupId":1}`)); err == nil || len(s.pendingProfileTraffic) == 0 {
		t.Fatal("unexpected scope erased totals")
	}
	if _, err := s.dispatch("profiles/resetTraffic", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if s.traffic.Query("day", now).Nodes[p.ID].RxBytes != 20 || len(s.pendingProfileTraffic) != 0 {
		t.Fatal("counter-only reset affected history or left samples")
	}
}
