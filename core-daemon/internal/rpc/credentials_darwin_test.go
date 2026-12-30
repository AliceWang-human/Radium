package rpc

import (
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"testing"
)

func TestMacTailscaleKeyOnlyOnExplicitEdit(t *testing.T) {
	s := newTestRPCServer(t)
	_, err := s.store.UpdateSettings(func(st *model.AppSettings) { st.Tailscale.AuthKey = "example-local-key" })
	if err != nil {
		t.Fatal(err)
	}
	snap := s.stateSnapshot()
	if !snap.TailscaleAuthKeySet || snap.Settings.Tailscale.AuthKey != "" {
		t.Fatal("key visible in settings")
	}
	prev := s.store.Settings()
	edit := settingsUpdate{Settings: snap.Settings, Fields: []string{"tailscale"}, TailscaleFields: []string{"hostname"}}
	edit.Settings.Tailscale.Hostname = "probe"
	plan, err := edit.plan(prev, nil)
	if err != nil || plan == nil || plan.candidate.Tailscale.AuthKey != prev.Tailscale.AuthKey {
		t.Fatalf("lost stored key: %v", err)
	}
	edit.Settings.Tailscale.ControlUrl = "https://other.example"
	edit.TailscaleFields = []string{"controlUrl"}
	if _, err := edit.plan(prev, nil); err == nil {
		t.Fatal("key would follow control URL")
	}
	edit.TailscaleFields = append(edit.TailscaleFields, "authKey")
	plan, err = edit.plan(prev, nil)
	if err != nil || plan == nil || plan.candidate.Tailscale.AuthKey != "" {
		t.Fatalf("cannot clear saved key: %v", err)
	}
}
