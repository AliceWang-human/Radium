package store

import (
	"reflect"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacDNSLegacyBackupAndSyncValidation(t *testing.T) {
	s := openMacStore(t)
	if err := s.ImportBackupJSON(macV1Fixture); err != nil {
		t.Fatal(err)
	}
	prev := s.Settings()
	if prev.DirectDns == "" || prev.RemoteDns == "" {
		t.Fatal("legacy missing resolvers not migrated")
	}
	for _, pair := range []string{
		`"remoteDns":"https://dns.example:bad",`,
		`"directDns":"tcp://",`,
		`"overrideJson":"{\"enabled\":true,\"directDns\":\"udp://resolver.example:0\"}",`,
	} {
		bad := strings.Replace(macV1Fixture, `"settings":{`, `"settings":{`+pair, 1)
		if err := s.ImportBackupJSON(bad); err == nil || !reflect.DeepEqual(s.Settings(), prev) {
			t.Fatal("invalid DNS backup replaced working settings")
		}
	}
	st := model.DefaultAppSettings()
	st.RemoteDns = "https://dns.example:bad"
	if err := ValidateMacCollections(st, nil, nil, nil, nil, nil); err == nil {
		t.Fatal("invalid DNS accepted for cloud sync")
	}
}

func TestMacCustomLegacyRepair(t *testing.T) {
	s := openMacStore(t)
	n := model.ProxyProfile{Name: "Imported", Protocol: model.ProtocolCustom, Config: model.ProxyConfig{Protocol: model.ProtocolCustom}}
	if _, err := s.SaveProfile(n); err == nil {
		t.Fatal("accepted empty CUSTOM")
	}
	n.Config.RawSingBoxJson = `{"outbounds":[{"type":"direct"}]}`
	n, err := s.SaveProfile(n)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an old persisted empty record. It must remain editable in place.
	s.mu.Lock()
	for i := range s.data.Profiles {
		if s.data.Profiles[i].ID == n.ID {
			s.data.Profiles[i].Config.RawSingBoxJson = " "
		}
	}
	s.mu.Unlock()
	if _, err := s.ExportBackupJSON(); err == nil {
		t.Fatal("exported an invalid legacy profile")
	}
	if _, err := s.SaveProfile(n); err != nil {
		t.Fatal(err)
	}
	raw, err := s.ExportBackupJSON()
	if err != nil {
		t.Fatal(err)
	}
	recovered := openMacStore(t)
	if err := recovered.ImportBackupJSON(raw); err != nil {
		t.Fatal(err)
	}
	if p, ok := recovered.GetProfile(n.ID); !ok || p.Config.RawSingBoxJson != n.Config.RawSingBoxJson {
		t.Fatal("repaired node changed during restore")
	}
}
