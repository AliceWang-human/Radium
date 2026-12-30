package rpc

import (
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacObservedProxyNeverStealsSettings(t *testing.T) {
	if !model.IsMacRelease() {
		t.Skip("release driver")
	}
	s, d := continuityServer(t)
	s.instanceID = "test"
	continuitySubscription(t, s, "NODES_ONLY")
	runContinuity(t, s, "RULE")
	before := *d
	state := "external"
	s.sysProxy.observe = func(int) string { return state }
	s.observeProxy()
	now := s.currentStatus()
	if now.SystemProxyActive || now.SystemProxyChange != "external" || now.ProxyRecoveryPending || *d != before {
		t.Fatal("did not report the handoff read-only")
	}
	request := map[string]any{"instance": s.instanceID, "revision": now.StatusRevision}
	got, err := auditRPC(t, s, "core/reclaimSystemProxy", request)
	if err != nil || got.(map[string]any)["ok"] != false || *d != before {
		t.Fatal("occupied endpoint touched", err)
	}
	state = "disabled"
	s.observeProxy()
	if *d != before {
		t.Fatal("automatically reclaimed")
	}
	if _, err = auditRPC(t, s, "core/reclaimSystemProxy", request); err == nil {
		t.Fatal("accepted stale action")
	}
	request["revision"] = s.currentStatus().StatusRevision
	got, err = auditRPC(t, s, "core/reclaimSystemProxy", request)
	if err != nil || got.(map[string]any)["ok"] != true || !s.currentStatus().SystemProxyActive || d.starts != before.starts+1 {
		t.Fatal("explicit reclaim", err)
	}
}

func TestMacResetOnlyRunningCore(t *testing.T) {
	s, d := continuityServer(t)
	reset := func() bool {
		v, e := auditRPC(t, s, "core/resetNetwork", map[string]any{})
		if e != nil {
			t.Fatal(e)
		}
		return v.(map[string]any)["ok"].(bool)
	}
	if reset() {
		t.Fatal("inactive reset succeeded")
	}
	continuitySubscription(t, s, "NODES_ONLY")
	runContinuity(t, s, "RULE")
	before, gen := *d, s.runtimeGen
	if !reset() || s.runtimeGen != gen || *d != before || !checkLocalHandshake(s.store.Settings().MixedPort) {
		t.Fatal("core refresh changed takeover or lost the listener")
	}
}
