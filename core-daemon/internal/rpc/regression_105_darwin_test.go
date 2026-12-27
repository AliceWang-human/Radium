package rpc

import (
	"encoding/json"
	"fmt"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

func auditRPC(t *testing.T, s *Server, name string, v any) (any, error) {
	t.Helper()
	b, e := json.Marshal(v)
	if e != nil {
		t.Fatal(e)
	}
	return s.dispatch(name, b)
}
func auditNode(t *testing.T, s *Server, gid int64, name string) model.ProxyProfile {
	t.Helper()
	p, e := s.store.SaveProfile(model.ProxyProfile{Name: name, GroupID: gid, Protocol: model.ProtocolSOCKS5, Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "localhost", ServerPort: 4422}})
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func auditFull(t *testing.T, s *Server) (model.ProxyGroup, model.ProxyProfile) {
	t.Helper()
	g, e := s.store.CreateGroup(model.ProxyGroup{Name: "Fruit", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG", SubscriptionUrl: "https://feed-a.invalid/example", AutoUpdate: true, AutoUpdateIntervalHr: 24, LastUpdatedMs: model.NowMs() - 3000, QuotaReported: true, UsageReported: true, ExpiryReported: true, UploadBytes: 110, DownloadBytes: 210, TotalBytes: 1000, ExpireMs: model.NowMs() + 9000000})
	if e != nil {
		t.Fatal(e)
	}
	p := auditNode(t, s, g.ID, "first")
	if _, e := s.store.UpdateSettings(func(st *model.AppSettings) { st.PolicyGroupsEnabled = true }); e != nil {
		t.Fatal(e)
	}
	return g, p
}
func auditUserItems(t *testing.T, s *Server, g model.ProxyGroup, p model.ProxyProfile) {
	t.Helper()
	r, e := s.store.SaveRule(model.RoutingRule{Name: "local-rule", OriginGroupId: g.ID, Domains: "example.invalid", Enabled: true, Outbound: "direct"})
	if e != nil || !r.UserManaged {
		t.Fatalf("rule setup %v", e)
	}
	pg, e := s.store.SavePolicyGroup(model.PolicyGroup{Tag: "local-policy", OriginGroupId: g.ID, Type: "selector", MemberRefs: []string{fmt.Sprintf("node:%d", p.ID)}})
	if e != nil || !pg.UserManaged {
		t.Fatalf("policy setup %v", e)
	}
}
func auditCounts(s *Server, id int64) [3]int {
	c := [3]int{}
	for _, v := range s.store.Profiles() {
		if v.GroupID == id {
			c[0]++
		}
	}
	for _, v := range s.store.Rules() {
		if v.OriginGroupId == id && v.UserManaged {
			c[1]++
		}
	}
	for _, v := range s.store.PolicyGroups() {
		if v.OriginGroupId == id && v.UserManaged {
			c[2]++
		}
	}
	return c
}
func TestReviewV105A01FullToNodes(t *testing.T) {
	s := newIsolatedRPCServer(t)
	g, p := auditFull(t, s)
	auditUserItems(t, s, g, p)
	if e := s.store.ReplaceSubscriptionFullConfig(g.ID, nil, nil, ""); e != nil {
		t.Fatal(e)
	}
	before := auditCounts(s, g.ID)
	if before != [3]int{1, 1, 1} {
		t.Fatalf("ordinary refresh=%v", before)
	}
	edit := func(mode string) error {
		return submitGroupEdit(s, g.ID, editRevisionFor(t, s, g.ID), map[string]any{"importMode": mode})
	}
	if e := edit("NODES_ONLY"); e != nil {
		t.Fatal(e)
	}
	down := auditCounts(s, g.ID)
	undo := s.stateSnapshot().UndoToken != ""
	if e := edit("FULL_CONFIG"); e != nil {
		t.Fatal(e)
	}
	after := auditCounts(s, g.ID)
	t.Logf("AUDIT A01 preserved_after_refresh=%v nodes_only=%v returned_full=%v undo=%t", before, down, after, undo)
	if down != before || before != after {
		t.Error("manual objects lost without confirmation or undo")
	}
}
func TestReviewV105A01GuardedRemoval(t *testing.T) {
	s := newIsolatedRPCServer(t)
	g, p := auditFull(t, s)
	auditUserItems(t, s, g, p)
	before := auditCounts(s, g.ID)
	req := map[string]any{"id": g.ID, "changes": map[string]any{"importMode": "NODES_ONLY"}, "baseRevision": editRevisionFor(t, s, g.ID), "discardCustom": true}
	for _, revision := range []any{nil, s.stateSnapshot().ConfigRevision + 1} {
		req["revision"] = revision
		if _, e := auditRPC(t, s, "group/edit", req); e == nil || auditCounts(s, g.ID) != before {
			t.Fatal("unguarded discard")
		}
	}
	req["revision"] = s.stateSnapshot().ConfigRevision
	if _, e := auditRPC(t, s, "group/edit", req); e != nil || auditCounts(s, g.ID) != [3]int{1, 0, 0} {
		t.Fatal("discard", e)
	}
	snap := s.stateSnapshot()
	if snap.UndoKind != "subscription" || snap.UndoToken == "" {
		t.Fatal("missing undo")
	}
	if _, e := auditRPC(t, s, "config/undo", map[string]any{"token": snap.UndoToken}); e != nil || auditCounts(s, g.ID) != before {
		t.Fatal("recovery", e)
	}
	restored, _ := s.store.GetGroup(g.ID)
	if restored.ImportMode != "FULL_CONFIG" {
		t.Fatal("mode not restored")
	}
}
func TestReviewV105A02SourceChange(t *testing.T) {
	s := newIsolatedRPCServer(t)
	g, _ := auditFull(t, s)
	edit := func(k string, v any) error {
		return submitGroupEdit(s, g.ID, editRevisionFor(t, s, g.ID), map[string]any{k: v})
	}
	if e := edit("name", "Changed"); e != nil {
		t.Fatal(e)
	}
	renamed, _ := s.store.GetGroup(g.ID)
	if renamed.LastUpdatedMs != g.LastUpdatedMs || renamed.TotalBytes != g.TotalBytes {
		t.Fatal("rename damaged metadata")
	}
	if e := edit("subscriptionUrl", "https://feed-b.invalid/other"); e != nil {
		t.Fatal(e)
	}
	after, _ := s.store.GetGroup(g.ID)
	if after.SubscriptionUrl == g.SubscriptionUrl {
		t.Fatal("source did not change")
	}
	due := isGroupDueForAutoUpdate(after, model.NowMs(), 0)
	t.Logf("AUDIT A02 same_time=%t old_usage=%d old_quota=%d old_expiry=%t due=%t", after.LastUpdatedMs == g.LastUpdatedMs, after.UploadBytes+after.DownloadBytes, after.TotalBytes, after.ExpireMs == g.ExpireMs, due)
	if after.QuotaReported || after.UsageReported || after.ExpiryReported || after.LastUpdatedMs != 0 || !due || !after.SourcePending || after.TotalBytes != 0 || after.UploadBytes != 0 || after.DownloadBytes != 0 || after.ExpireMs != 0 {
		t.Error("new source inherits fresh account metadata and next fetch")
	}
}
func TestReviewV105A03DeleteGroup(t *testing.T) {
	s := newIsolatedRPCServer(t)
	g, p := auditFull(t, s)
	auditUserItems(t, s, g, p)
	before := auditCounts(s, g.ID)
	req := map[string]any{"groupId": g.ID}
	if _, e := auditRPC(t, s, "group/delete", req); e == nil || auditCounts(s, g.ID) != before {
		t.Fatal("unconfirmed removal")
	}
	req["confirmed"] = true
	req["baseRevision"] = editRevisionFor(t, s, g.ID)
	req["revision"] = s.stateSnapshot().ConfigRevision + 1
	if _, e := auditRPC(t, s, "group/delete", req); e == nil || auditCounts(s, g.ID) != before {
		t.Fatal("stale removal")
	}
	req["revision"] = s.stateSnapshot().ConfigRevision
	_, err := auditRPC(t, s, "group/delete", req)
	if err != nil {
		t.Fatal(err)
	}
	after := auditCounts(s, g.ID)
	snap := s.stateSnapshot()
	t.Logf("AUDIT A03 before=%v removed_to=%v undo=%t", before, after, snap.UndoToken != "")
	if len(snap.Groups) == 0 || before != [3]int{1, 1, 1} || after != [3]int{} {
		t.Fatal("unexpected deletion outcome")
	}
	if snap.UndoKind != "group" || snap.UndoToken == "" {
		t.Fatal("missing undo")
	}
	tok := map[string]any{"token": snap.UndoToken}
	if _, e := auditRPC(t, s, "config/undo", tok); e != nil || auditCounts(s, g.ID) != before {
		t.Fatal("undo", e)
	}
	if _, e := auditRPC(t, s, "config/undo", tok); e == nil {
		t.Fatal("replayed undo")
	}
}
func TestReviewV105A05EmptyDedup(t *testing.T) {
	for _, action := range []string{"baseline", "no_change", "new_config"} {
		t.Run(action, func(t *testing.T) {
			s := newIsolatedRPCServer(t)
			g := s.store.Groups()[0]
			auditNode(t, s, g.ID, "one")
			_, e := s.store.SaveRule(model.RoutingRule{Name: "before", Enabled: true, Domains: "example.invalid", Outbound: "direct"})
			if e != nil {
				t.Fatal(e)
			}
			rules := s.store.Rules()
			_, e = auditRPC(t, s, "rule/resetDefaults", map[string]any{"profileId": model.DefaultRoutingProfileID})
			if e != nil {
				t.Fatal(e)
			}
			before := s.stateSnapshot()
			if before.UndoToken == "" {
				t.Fatal("reset has no undo")
			}
			switch action {
			case "no_change":
				res, e := auditRPC(t, s, "profiles/deduplicate", map[string]any{"groupId": g.ID})
				if e != nil || res.(map[string]any)["removed"] != 0 {
					t.Fatal("dedup was not empty", e)
				}
			case "new_config":
				auditNode(t, s, g.ID, "two")
			}
			next := s.stateSnapshot()
			_, e = auditRPC(t, s, "config/undo", map[string]any{"token": before.UndoToken})
			restored := reflect.DeepEqual(s.store.Rules(), rules)
			t.Logf("AUDIT A05 action=%s rev_delta=%d token=%t restored=%t", action, next.ConfigRevision-before.ConfigRevision, next.UndoToken != "", restored)
			if (action != "new_config") != (e == nil && restored) {
				t.Error("undo validity did not follow real changes")
			}
		})
	}
}
func TestReviewV105A13ConcurrentRule(t *testing.T) {
	s := newIsolatedRPCServer(t)
	r, e := s.store.SaveRule(model.RoutingRule{Name: "initial", Enabled: true, Domains: "example.invalid", Outbound: "direct"})
	if e != nil {
		t.Fatal(e)
	}
	s.instanceID = "fixture"
	edit := func(instance string, changes map[string]any) error {
		_, err := auditRPC(t, s, "rule/save", map[string]any{"id": r.ID, "instance": instance, "base": r, "changes": changes})
		return err
	}
	if e = edit(s.instanceID, map[string]any{"enabled": false}); e != nil {
		t.Fatal(e)
	}
	if e = edit(s.instanceID, map[string]any{"name": "renamed"}); e != nil {
		t.Fatal(e)
	}
	if _, e := auditRPC(t, s, "rule/save", r); e == nil {
		t.Fatal("accepted legacy stale rule")
	}
	if e = edit("retired", map[string]any{"domains": "new.invalid"}); e == nil {
		t.Fatal("accepted stale instance")
	}
	for _, changes := range []map[string]any{{"name": "conflicting"}, {"name": "concurrent", "ports": "443"}, {"profileId": "default"}, {"ports": nil}, {"enabled": "false"}} {
		if e = edit(s.instanceID, changes); e == nil {
			t.Fatal("accepted conflicting or malformed update", changes)
		}
	}
	for _, item := range s.store.Rules() {
		if item.ID != r.ID {
			continue
		}
		if item.Name != "renamed" || item.Enabled || item.Ports != "" {
			t.Fatal("stale update clobbered current rule")
		}
		if e = s.store.DeleteRule(r.ID); e != nil {
			t.Fatal(e)
		}
		if e = edit(s.instanceID, map[string]any{"domains": "new.invalid"}); e == nil {
			t.Fatal("re-created deleted rule")
		}
		return
	}
	t.Fatal("missing rule")
}

func TestReviewV105A14NewFeed(t *testing.T) {
	for _, tc := range []struct{ label, line string }{
		{"normal", "socks5://localhost:4460#one"},
		{"incomplete", "vless://not-a-valid-id@localhost:443#two"},
		{"missing_port", "proxies:\n  - {name: test, type: socks5, server: local.example, port: 0}"},
		{"transport", "vless://11111111-1111-1111-1111-111111111111@local.example:443?type=unsupported#three"},
		{"flow", "vless://11111111-1111-1111-1111-111111111111@local.example:443?flow=not-a-flow#four"},
		{"routing", "proxies:\n  - {name: test, type: socks5, server: local.example, port: 8080, dialer-proxy: absent}"},
		{"tcp", "proxies:\n  - {name: test, type: socks5, server: local.example, port: 8080}"},
		{"ipv6", "socks5://[2001:db8::3]:1080#IPv6"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, tc.line) }))
			defer srv.Close()
			s := newTestRPCServer(t)
			before := len(s.store.Groups())
			_, e := auditRPC(t, s, "subscription/add", map[string]any{"url": srv.URL, "name": "audit", "importMode": "NODES_ONLY"})
			if e != nil {
				t.Logf("AUDIT A14 %s add=false group_delta=%d", tc.label, len(s.store.Groups())-before)
				if len(s.store.Groups()) != before || tc.label == "normal" || tc.label == "tcp" || tc.label == "ipv6" {
					t.Fatalf("control setup %v", e)
				}
				return
			}
			var g model.ProxyGroup
			for _, v := range s.store.Groups() {
				if v.SubscriptionUrl == srv.URL {
					g = v
				}
			}
			if g.ID == 0 {
				t.Fatal("missing created group")
			}
			view, _ := s.store.PrepareSubscription()
			err := s.validateSubscriptionCandidate(view, g.ID, s.groupProfiles(g.ID))
			t.Logf("AUDIT A14 %s add=true validation=%t", tc.label, err == nil)
			if err != nil {
				t.Errorf("import accepted a profile rejected by candidate check: %v", err)
			}
		})
	}
}

func TestReviewV105A14Lifecycle(t *testing.T) {
	var bad atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if bad.Load() {
			fmt.Fprintln(w, "vless://11111111-1111-1111-1111-111111111111@local.example:443?flow=not-a-flow#four")
		} else {
			fmt.Fprintln(w, "socks5://localhost:4460#one")
		}
	}))
	defer srv.Close()
	param := map[string]any{"url": srv.URL, "name": "Synthetic", "importMode": "NODES_ONLY", "autoUpdate": false}
	one := newTestRPCServer(t)
	if _, e := auditRPC(t, one, "subscription/add", param); e != nil {
		t.Fatal("valid control", e)
	}
	orig := one.store.Profiles()[0]
	check := func(s *Server) bool {
		if _, e := s.store.UpdateSettings(func(st *model.AppSettings) { st.OutboundMode = "GLOBAL" }); e != nil {
			t.Fatal(e)
		}
		v, e := auditRPC(t, s, "core/previewConfig", map[string]any{})
		if e != nil {
			t.Fatal(e)
		}
		return v.(map[string]any)["valid"] == true
	}
	if !check(one) {
		t.Fatal("control invalid")
	}
	bad.Store(true)
	_, e := auditRPC(t, one, "subscription/refresh", map[string]any{"groupId": orig.GroupID})
	_, kept := one.store.GetProfile(orig.ID)
	ok := check(one)
	two := newTestRPCServer(t)
	_, e2 := auditRPC(t, two, "subscription/add", param)
	valid := e2 == nil && check(two)
	t.Logf("AUDIT A14 refreshRejected=%t kept=%t valid=%t freshAccepted=%t freshValid=%t", e != nil, kept, ok, e2 == nil, valid)
	if e == nil || !kept || !ok {
		t.Error("replacement control did not preserve data")
	}
	if e2 == nil || len(two.store.Profiles()) != 0 {
		t.Error("accepted on initial add, cannot be used as a global profile")
	}
}

func TestReviewV105A04Writer(t *testing.T) {
	for _, order := range []string{"before", "flushed_between", "pending_between", "after_commit_before_map", "after"} {
		t.Run(order, func(t *testing.T) {
			s := newIsolatedRPCServer(t)
			gid := s.store.Groups()[0].ID
			a, b := auditNode(t, s, gid, "one"), auditNode(t, s, gid, "two")
			now := time.Now()
			write := func(first, second int64, flush bool) {
				s.trafficMu.Lock()
				s.recordTrafficLocked(now, []model.AppTrafficDelta{{App: "fixture1", ProfileID: a.ID, ProxyUp: first, ProxyDown: 2 * first}, {App: "fixture2", ProfileID: b.ID, ProxyUp: second, ProxyDown: 2 * second}}, nil)
				s.trafficMu.Unlock()
				if flush {
					<-s.queueTrafficSave()
					if s.writer.failed.Load() {
						t.Fatal("writer failed")
					}
				}
			}
			write(10, 100, true)
			if order == "before" {
				write(7, 31, true)
			}
			s.opMu.Lock()
			err := s.applyStagedRuntimeMutationLocked("deduplicate profiles", func(staged *store.Store) (bool, error) {
				count, m, _, err := staged.DeduplicateProfiles(gid)
				if err != nil || count != 1 || m[b.ID] != a.ID {
					t.Fatal("expected duplicate", err)
				}
				if order == "flushed_between" || order == "pending_between" {
					write(7, 31, order == "flushed_between")
				}
				return false, s.repairPolicySelections(staged, 0, nil)
			})
			if err != nil {
				t.Fatal(err)
			}
			if order == "after_commit_before_map" {
				write(7, 31, true)
			}
			if s.traffic.CurrentNode(b.ID) != a.ID {
				t.Fatal("remap not published atomically")
			}
			s.opMu.Unlock()
			if order == "after" {
				write(7, 31, true)
			}
			<-s.queueTrafficSave()
			if s.writer.failed.Load() {
				t.Fatal("final save")
			}
			day := s.traffic.Query("day", now)
			n := day.Nodes[a.ID]
			p, found := s.store.GetProfile(a.ID)
			t.Logf("AUDIT A04 writer=%s kept=%d/%d dailyNode=%d/%d dailyApps=%d/%d", order, p.TxBytes, p.RxBytes, n.TxBytes, n.RxBytes, day.ProxyUp, day.ProxyDown)
			if !found || day.ProxyUp != 148 || day.ProxyDown != 296 || n.TxBytes != 148 || n.RxBytes != 296 || len(day.Nodes) != 1 {
				t.Fatal("reference counter diverged")
			}
			if p.TxBytes != n.TxBytes || p.RxBytes != n.RxBytes {
				t.Error("profile projection diverged")
			}
		})
	}
}

func TestReviewV105A14Modes(t *testing.T) {
	var bad atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if bad.Load() {
			fmt.Fprintln(w, "vless://11111111-1111-1111-1111-111111111111@local.example:443?flow=not-a-flow#four")
		} else {
			fmt.Fprintln(w, "socks5://localhost:4460#one")
		}
	}))
	defer srv.Close()
	payload := map[string]any{"url": srv.URL, "name": "Test", "importMode": "NODES_ONLY", "autoUpdate": false}
	for _, way := range []string{"direct", "default", "other-selected"} {
		t.Run(way, func(t *testing.T) {
			bad.Store(true)
			s := newTestRPCServer(t)
			call := func(m string, p map[string]any) bool { _, e := auditRPC(t, s, m, p); return e == nil }
			set := func(k string, x any) bool {
				return call("settings/update", map[string]any{"fields": []string{k}, "settings": map[string]any{k: x}})
			}
			valid := func() bool {
				v, e := auditRPC(t, s, "core/previewConfig", map[string]any{})
				return e == nil && v.(map[string]any)["valid"] == true
			}
			if way == "direct" && !set("outboundMode", "DIRECT") {
				t.Fatal("direct control")
			}
			if way == "other-selected" {
				ref := auditNode(t, s, s.store.Groups()[0].ID, "unrelated")
				if !call("profile/select", map[string]any{"profileId": ref.ID}) || !set("outboundMode", "GLOBAL") || !valid() {
					t.Fatal("existing config")
				}
			}
			initial := s.store.Settings().OutboundMode
			before := s.store.Snapshot()
			if call("subscription/add", payload) {
				t.Fatal("invalid feed accepted")
			}
			afterReject := s.store.Snapshot()
			if !reflect.DeepEqual(before, afterReject) {
				t.Fatal("failed add changed saved state")
			}
			bad.Store(false)
			if !call("subscription/add", payload) {
				t.Fatal("valid retry rejected")
			}
			var g model.ProxyGroup
			for _, r := range s.store.Groups() {
				if r.SubscriptionUrl == srv.URL {
					g = r
				}
			}
			if g.ID == 0 {
				t.Fatal("expected test group")
			}
			isValid := valid()
			global := set("outboundMode", "GLOBAL")
			globalOK := global && valid()
			rule := set("outboundMode", "RULE")
			lang := set("language", "ZH_CN")
			bad.Store(false)
			restored := call("subscription/refresh", map[string]any{"groupId": g.ID})
			after := set("outboundMode", "GLOBAL") && valid()
			t.Logf("AUDIT A14 selection=%s start=%s preview=%t globalRPC=%t globalOK=%t ruleRPC=%t lang=%t validRefresh=%t recovered=%t", way, initial, isValid, global, globalOK, rule, lang, restored, after)
			if !restored || !after {
				t.Fatalf("unable to return to valid feed")
			}
			if !isValid || !globalOK {
				t.Error("accepted feed blocks a valid mode")
			}
		})
	}
}
