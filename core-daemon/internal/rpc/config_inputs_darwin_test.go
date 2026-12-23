package rpc

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacDNSRejectedBeforePersistence(t *testing.T) {
	s := backupTestServer(t)
	prev := s.store.Settings()
	for _, tc := range []struct{ key, value string }{
		{"directDns", "tcp://"}, {"remoteDns", "https://resolver.example:abc/dns-query?key=private"},
		{"remoteDns", ""}, {"directDns", " "}, {"remoteDns", "tls://dns.example:65536"},
		{"overrideJson", `{"enabled":true,"directDns":"https://resolver.example:0"}`},
	} {
		_, err := testBackupCall(s, "settings/update", map[string]any{"fields": []string{tc.key, "themeMode"},
			"settings": map[string]any{tc.key: tc.value, "themeMode": "LIGHT"}})
		if err == nil || strings.Contains(err.Error(), "private") || !reflect.DeepEqual(prev, s.store.Settings()) {
			t.Fatalf("failed atomic edit for %s: %v", tc.key, err)
		}
	}
	for _, fields := range []map[string]any{{"remoteDns": ""}, {"directDns": nil}} {
		if _, err := testBackupCall(s, "settings/update", map[string]any{"settings": fields}); err == nil || !reflect.DeepEqual(prev, s.store.Settings()) {
			t.Fatal("explicit empty resolver was accepted")
		}
	}
	candidate := model.AppSettings{}
	if err := validateDNSEdit(prev, &candidate, nil, []byte(`{"settings":{"themeMode":"LIGHT"}}`)); err != nil || candidate.RemoteDns != prev.RemoteDns || candidate.DirectDns != prev.DirectDns {
		t.Fatal("older client omitted resolver settings")
	}
	valid := "https://dns.example:8443/query?id=qa"
	if _, err := testBackupCall(s, "settings/update", map[string]any{"fields": []string{"directDns"}, "settings": map[string]any{"directDns": valid}}); err != nil || s.store.Settings().DirectDns != valid {
		t.Fatalf("valid DNS rejected: %v", err)
	}
	if s.engine.IsRunning() {
		t.Fatal("DNS form validation started core")
	}
}

func TestMacCustomSaveWhileStopped(t *testing.T) {
	s := backupTestServer(t)
	before := s.store.Profiles()
	n := model.ProxyProfile{Name: "Custom", Protocol: model.ProtocolCustom, Config: model.ProxyConfig{Protocol: model.ProtocolCustom}}
	save := func(raw string) error {
		n.Config.RawSingBoxJson = raw
		b, err := json.Marshal(n)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.dispatch("profile/save", b)
		return err
	}
	for _, raw := range []string{"", " \t", "{", "null", "[]", `{"outbounds":[],"outbounds":[]}`, `{"outbounds":[{"type":"private"}]}`,
		`{"inbounds":[{"type":"tun","tag":"tun-in","address":["172.19.0.1/30"],"auto_route":true}]}`,
	} {
		if err := save(raw); err == nil || !strings.Contains(err.Error(), "CUSTOM") || strings.Contains(err.Error(), "private") {
			t.Fatalf("invalid custom config accepted or exposed: %v", err)
		}
		if !reflect.DeepEqual(before, s.store.Profiles()) {
			t.Fatal("invalid profile was committed")
		}
	}
	valid := `{"outbounds":[{"type":"direct","tag":"direct"}]}`
	if err := save(valid); err != nil {
		t.Fatal(err)
	}
	profiles := s.store.Profiles()
	if len(profiles) != len(before)+1 {
		t.Fatal("valid custom profile not saved")
	}
	n = profiles[len(profiles)-1]
	if err := save(" "); err == nil || !reflect.DeepEqual(profiles, s.store.Profiles()) {
		t.Fatal("invalid edit destroyed saved profile")
	}
	if _, err := s.store.ExportBackupJSON(); err != nil {
		t.Fatalf("saved custom profile cannot be backed up: %v", err)
	}
	if s.engine.IsRunning() {
		t.Fatal("custom validation started core")
	}
}
