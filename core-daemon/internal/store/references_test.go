package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func refStore() *Store { return &Store{staged: true, data: defaultPersistedData()} }

func refNode(port int) model.ProxyProfile {
	return model.ProxyProfile{Name: fmt.Sprintf("Local-%d", port), Protocol: model.ProtocolSOCKS5,
		Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "192.0.2.1", ServerPort: port}}
}

func refSub(t *testing.T, s *Store, name string) int64 {
	t.Helper()
	g, err := s.CreateGroup(model.ProxyGroup{Name: name, Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"})
	if err != nil {
		t.Fatal(err)
	}
	return g.ID
}

func checkRefBackup(t *testing.T, s *Store) string {
	t.Helper()
	ss := s.Snapshot()
	if err := ValidateMacCollections(ss.Settings, ss.Groups, ss.Profiles, ss.Rules, ss.RoutingProfiles, ss.PolicyGroups); err != nil {
		t.Fatal("cloud validation:", err)
	}
	raw, err := s.ExportBackupJSON()
	if err != nil {
		t.Fatal(err)
	}
	restored := refStore()
	if err := restored.ImportBackupJSON(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := restored.ExportBackupJSON(); err != nil {
		t.Fatal("restored backup:", err)
	}
	return raw
}

func TestMacPolicyRenameResolvesOwnerBeforeChangingReferences(t *testing.T) {
	s := refStore()
	a, b := refSub(t, s, "A"), refSub(t, s, "B")
	global, err := s.SavePolicyGroup(model.PolicyGroup{Tag: "Media", IncludeAllNodes: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{a, b} {
		nodes := []model.ProxyProfile{refNode(1080), refNode(1081)}
		nodes[1].Config.DetourRef = "pg:Media"
		if _, err := s.AddProfiles(id, nodes); err != nil {
			t.Fatal(err)
		}
		groups := []model.PolicyGroup{
			{Tag: "Media", Type: "selector", IncludeAllNodes: true, SourceGroupIds: []int64{id}},
			{Tag: "Nested", Type: "selector", MemberRefs: []string{"pg:Media"}, Selected: "Media"},
		}
		rules := []model.RoutingRule{{Name: "Video", Enabled: true, Domains: "example.invalid", Outbound: "pg:Media"}}
		if err := s.ReplaceSubscriptionFullConfigWithFinal(id, groups, rules, "", "pg:Media"); err != nil {
			t.Fatal(err)
		}
	}
	readScope := func(id int64) string {
		pgs, _ := s.EffectivePolicyGroupsForSub(id)
		rules, final := s.EffectiveRoutingForGroup(id, true, model.DefaultRoutingProfileID)
		raw, err := json.Marshal([]any{pgs, rules, final})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	bBefore := readScope(b)
	groups, _ := s.EffectivePolicyGroupsForSub(a)
	groups[0].Tag = "Video"
	if _, err := s.SavePolicyGroup(groups[0]); err != nil {
		t.Fatal(err)
	}
	updated, _ := s.EffectivePolicyGroupsForSub(a)
	rules, final := s.EffectiveRoutingForGroup(a, true, model.DefaultRoutingProfileID)
	if updated[1].Selected != "pg:Video" || updated[1].MemberRefs[0] != "pg:Video" ||
		rules[0].Outbound != "pg:Video" || final != "pg:Video" {
		t.Fatal("own references were not renamed")
	}
	if readScope(b) != bBefore {
		t.Fatal("unrelated subscription changed")
	}
	for _, p := range s.Profiles() {
		if p.Config.ServerPort == 1081 && ((p.GroupID == a && p.Config.DetourRef != "pg:Video") ||
			(p.GroupID == b && p.Config.DetourRef != "pg:Media")) {
			t.Fatal("detour changed in wrong scope")
		}
	}
	if _, err := s.SaveRule(model.RoutingRule{Name: "Fallback", OriginGroupId: a, Outbound: "pg:Media"}); err != nil {
		t.Fatal(err)
	}
	global.Tag = "Shared"
	if _, err := s.SavePolicyGroup(global); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readScope(a), "pg:Shared") || readScope(b) != bBefore {
		t.Fatal("global rename missed fallback or followed a private shadow")
	}
	before := checkRefBackup(t, s)
	global.Tag = "Video"
	if _, err := s.SavePolicyGroup(global); err == nil || checkRefBackup(t, s) != before {
		t.Fatal("ambiguous rename must roll back")
	}
}

func TestMacPolicyRenameRejectsAmbiguousGlobalReference(t *testing.T) {
	s := refStore()
	a, b := refSub(t, s, "A"), refSub(t, s, "B")
	for _, id := range []int64{a, b} {
		if _, err := s.SavePolicyGroup(model.PolicyGroup{Tag: "Media", OriginGroupId: id, IncludeAllNodes: true}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.SaveRule(model.RoutingRule{Name: "Shared", Outbound: "pg:Media"}); err != nil {
		t.Fatal(err)
	}
	before := checkRefBackup(t, s)
	pg, _ := s.EffectivePolicyGroupsForSub(a)
	pg[0].Tag = "Video"
	if _, err := s.SavePolicyGroup(pg[0]); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("global rule cannot be rewritten for just one subscription: %v", err)
	}
	if checkRefBackup(t, s) != before {
		t.Fatal("ambiguous rename changed stored data")
	}
}

func TestMacPinnedRemovalBlockedBeforeCommit(t *testing.T) {
	s := refStore()
	id := refSub(t, s, "Import")
	nodes, err := s.AddProfiles(id, []model.ProxyProfile{refNode(1080), refNode(1081)})
	if err != nil {
		t.Fatal(err)
	}
	pin := nodes[1].ID
	ref := fmt.Sprintf("node:%d", pin)
	pg, err := s.SavePolicyGroup(model.PolicyGroup{Tag: "Manual", MemberRefs: []string{ref}})
	if err != nil {
		t.Fatal(err)
	}
	s.BeginProbe([]int64{pin}, "test")
	if _, ok := s.RecordProbe(nodes[1], 0, "test", "timeout"); !ok {
		t.Fatal("record probe")
	}
	before, rev := checkRefBackup(t, s), s.configRevision
	for name, remove := range map[string]func() error{
		"single":  func() error { return s.DeleteProfile(pin) },
		"batch":   func() error { _, err := s.DeleteTimedOutProfiles(id, []int64{pin}, "test"); return err },
		"group":   func() error { return s.DeleteGroup(id) },
		"refresh": func() error { _, err := s.ReplaceGroupProfiles(id, []model.ProxyProfile{refNode(1080)}); return err },
		"staged": func() error {
			view, commit := s.PrepareSubscription()
			if _, err := view.ReplaceGroupProfiles(id, []model.ProxyProfile{refNode(1080)}); err != nil {
				return err
			}
			if !errors.Is(view.ValidateRemovals(), ErrReferenced) {
				t.Fatal("preflight accepted broken reference")
			}
			return commit()
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := remove(); !errors.Is(err, ErrReferenced) || !strings.Contains(err.Error(), ref) ||
				!strings.Contains(err.Error(), "policy member") {
				t.Fatalf("expected dependency details, got %v", err)
			}
			if checkRefBackup(t, s) != before || rev != s.configRevision {
				t.Fatal("rejected removal changed stored data or revision")
			}
		})
	}
	pg.MemberRefs = []string{fmt.Sprintf("node:%d", nodes[0].ID)}
	if _, err := s.SavePolicyGroup(pg); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProfile(pin); err != nil {
		t.Fatalf("explicit rebind should allow removal: %v", err)
	}
	checkRefBackup(t, s)
}

func TestMacRemovalChecksEveryPersistedNodeTarget(t *testing.T) {
	s := refStore()
	id := refSub(t, s, "Owned")
	nodes, err := s.AddProfiles(id, []model.ProxyProfile{refNode(1080), refNode(1081)})
	if err != nil {
		t.Fatal(err)
	}
	ref := fmt.Sprintf("node:%d", nodes[1].ID)
	d := &s.data
	d.Groups[1].DefaultOutbound = ref
	d.Profiles[0].Config.DetourRef = ref
	d.Rules[0].Outbound = ref
	d.Settings.OverrideJson = fmt.Sprintf(`{"appendNodeGroups":[{"memberRefs":["%s"]}]}`, ref)
	d.PolicyGroups = []model.PolicyGroup{{ID: 1, Tag: "Pin", Selected: fmt.Sprintf("node_%d", nodes[1].ID), SourceGroupIds: []int64{id}}}
	if _, err := s.AddProfiles(1, []model.ProxyProfile{{Name: "Chain", Protocol: model.ProtocolChain,
		Config: model.ProxyConfig{Protocol: model.ProtocolChain, ChainHops: []string{ref}}}}); err != nil {
		t.Fatal(err)
	}
	checkRefBackup(t, s)
	err = s.DeleteProfile(nodes[1].ID)
	if !errors.Is(err, ErrReferenced) {
		t.Fatalf("unexpected result: %v", err)
	}
	for _, name := range []string{"subscription default", "detour", "chain", "rule", "policy selection", "override group"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("missing %s dependency from %v", name, err)
		}
	}
	if err := s.DeleteGroup(id); !errors.Is(err, ErrReferenced) || !strings.Contains(err.Error(), "policy source") {
		t.Fatalf("missing source dependency: %v", err)
	}
	checkRefBackup(t, s)
}

func TestMacRefreshChecksFinalReplacedSubscription(t *testing.T) {
	s := refStore()
	id := refSub(t, s, "Owned")
	for _, port := range []int{1080, 2081} {
		view, commit := s.PrepareSubscription()
		nodes, err := view.ReplaceGroupProfiles(id, []model.ProxyProfile{refNode(port)})
		if err != nil {
			t.Fatal(err)
		}
		ref := fmt.Sprintf("node:%d", nodes[0].ID)
		if err := view.ReplaceSubscriptionFullConfigWithFinal(id,
			[]model.PolicyGroup{{Tag: "Main", MemberRefs: []string{ref}, Selected: ref}},
			[]model.RoutingRule{{Name: "Entry", Outbound: ref}}, "", ref); err != nil {
			t.Fatal(err)
		}
		if err := commit(); err != nil {
			t.Fatal(err)
		}
		checkRefBackup(t, s)
	}
	duplicates, err := s.AddProfiles(id, []model.ProxyProfile{refNode(2081)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceSubscriptionFullConfigWithFinal(id, nil, nil, "", fmt.Sprintf("node:%d", duplicates[0].ID)); err != nil {
		t.Fatal(err)
	}
	if n, _, changed, err := s.DeduplicateProfiles(id); err != nil || n != 1 || !changed {
		t.Fatalf("dedup count %d, changed %v: %v", n, changed, err)
	}
	if g, _ := s.GetGroup(id); g.DefaultOutbound != fmt.Sprintf("node:%d", s.Profiles()[0].ID) {
		t.Fatal("dedup did not rebind the default")
	}
	checkRefBackup(t, s)
}

func TestMacEmptyRoutingRulesStayEmpty(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Rules()) != len(DefaultRoutingRules()) {
		t.Fatal("new store did not seed rules")
	}
	view, commit := s.PrepareSubscription()
	for _, rule := range view.Rules() {
		if err := view.DeleteRule(rule.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateSettings(func(st *model.AppSettings) { st.ThemeMode = "DARK" }); err != nil {
		t.Fatal(err)
	}
	empty := func(st *Store) {
		t.Helper()
		if got := st.Snapshot().Rules; got == nil || len(got) != 0 {
			t.Fatalf("expected an empty rules array, got %d, nil=%v", len(got), got == nil)
		}
	}
	empty(s)
	reopened, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	empty(reopened)
	raw := checkRefBackup(t, reopened)
	restored := refStore()
	if err := restored.ImportBackupJSON(raw); err != nil {
		t.Fatal(err)
	}
	empty(restored)
	ss := restored.Snapshot()
	payload := cloudsync.BuildPayload(ss.Settings, ss.Groups, ss.Profiles, ss.Rules, nil, ss.PolicyGroups)
	payload.RoutingProfiles = ss.RoutingProfiles
	if payload.Rules == nil {
		t.Fatal("cloud payload did not emit []")
	}
	for _, legacy := range []bool{false, true} {
		if legacy {
			payload.Rules = nil
		}
		wire, err := cloudsync.EncodeEnvelope(payload, "")
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := cloudsync.DecodeEnvelope(wire, "")
		if err != nil {
			t.Fatal(err)
		}
		synced := refStore()
		if err := synced.ReplaceSyncedDataWithRoutingProfiles(ss.Settings, decoded.Groups, decoded.Profiles,
			decoded.Rules, decoded.PolicyGroups, decoded.RoutingProfiles); err != nil {
			t.Fatal(err)
		}
		empty(synced)
	}
	if got, err := restored.ResetDefaultRules(); err != nil || len(got) != len(DefaultRoutingRules()) {
		t.Fatalf("explicit reset returned %d rules: %v", len(got), err)
	}
}

func TestMacLegacyRuleFieldMigration(t *testing.T) {
	for raw, want := range map[string]int{
		`{"version":1}`:              len(DefaultRoutingRules()),
		`{"version":1,"rules":null}`: 0,
		`{"version":1,"rules":[]}`:   0,
	} {
		var d persistedData
		if err := decodePersistedData([]byte(raw), &d); err != nil {
			t.Fatal(err)
		}
		s := &Store{data: d}
		s.normalizeLocked()
		if len(s.Rules()) != want || !reflect.DeepEqual(s.Rules(), s.Snapshot().Rules) {
			t.Fatalf("unexpected rules for %s: %d", raw, len(s.Rules()))
		}
	}
}
