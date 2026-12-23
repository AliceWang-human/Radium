package rpc

import (
	"encoding/json"
	"net"
	"reflect"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestPolicyTemplateLateBindPreservesGroupsAndRules(t *testing.T) {
	s := newTestRPCServer(t)
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		enable:   func(string, int, []string, string) error { return nil },
		disable:  func(string) error { return nil },
	}
	if _, err := s.store.SavePolicyGroup(model.PolicyGroup{
		Tag: "custom", Type: "selector", MemberRefs: []string{"direct"}, Selected: "direct",
	}); err != nil {
		t.Fatal(err)
	}

	// The dormant override passes static validation but cannot bind at runtime.
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	patch, err := json.Marshal(map[string]any{
		"inbounds": []map[string]any{{
			"type": "socks", "tag": "busy-in", "listen": "127.0.0.1",
			"listen_port": busy.Addr().(*net.TCPAddr).Port,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	override, err := json.Marshal(map[string]any{"enabled": true, "jsonMergePatch": string(patch)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.OutboundMode = "DIRECT"
		st.PolicyGroupsEnabled = false
		st.SystemProxyEnabled = false
		st.WinBridgeEnabled = false
		st.TunEnabled = false
		st.OverrideJson = string(override)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.startCore(); err != nil {
		t.Fatal(err)
	}
	defer s.stopCore()

	before := s.store.Snapshot()
	generation := s.runtimeGen
	if _, err := s.dispatch("policy/applyTemplate", []byte(`{"language":"EN"}`)); err == nil {
		t.Fatal("expected the override to fail at startup")
	}
	after := s.store.Snapshot()
	if !s.engine.IsRunning() || s.runtimeGen != generation+2 {
		t.Fatal("expected a failed start followed by recovery")
	}
	if after.Settings.PolicyGroupsEnabled ||
		!reflect.DeepEqual(before.PolicyGroups, after.PolicyGroups) ||
		!reflect.DeepEqual(before.Rules, after.Rules) {
		t.Fatal("failed template replaced the previous groups or rule targets")
	}

	if err := busy.Close(); err != nil {
		t.Fatal(err)
	}
	generation = s.runtimeGen
	if _, err := s.dispatch("policy/applyTemplate", []byte(`{"language":"EN"}`)); err != nil {
		t.Fatal(err)
	}
	if !s.store.Settings().PolicyGroupsEnabled || !s.engine.IsRunning() || s.runtimeGen != generation+1 {
		t.Fatal("expected one reload and a committed template")
	}
}

func TestPolicyTemplateCommitPreservesIndependentWrites(t *testing.T) {
	s := newTestRPCServer(t)
	_, commit := s.store.PrepareDefaultPolicyGroups("EN")
	if _, err := s.store.SavePolicyGroup(model.PolicyGroup{Tag: "created-during-reload"}); err != nil {
		t.Fatal(err)
	}
	if err := commit(); err == nil {
		t.Fatal("expected a concurrent group edit to invalidate the template")
	}
	if groups := s.store.PolicyGroups(); len(groups) != 1 || groups[0].Tag != "created-during-reload" {
		t.Fatal("concurrent group lost")
	}

	_, commit = s.store.PrepareDefaultPolicyGroups("EN")
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.SyncLastDevice = "other-device"
	}); err != nil {
		t.Fatal(err)
	}
	if err := commit(); err != nil {
		t.Fatal(err)
	}
	if s.store.Settings().SyncLastDevice != "other-device" {
		t.Fatal("unrelated metadata lost")
	}
}
