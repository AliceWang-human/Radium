//go:build !mac_release

package store

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacLabColdStartDisablesOldListeners(t *testing.T) {
	dir := t.TempDir()
	old := `{"version":1,"groups":[{"id":1,"name":"Default","type":"MANUAL"}],"profiles":[],"rules":[],"settings":{"themeMode":"SYSTEM","mixedPort":17892,"systemProxyEnabled":true,"allowLan":true,"tunEnabled":true,"externalController":{"enabled":true,"host":"0.0.0.0","port":9090,"secret":"offline-lab","native":{"enabled":true,"port":9091,"secret":"native-offline"}}}}`
	if err := os.WriteFile(filepath.Join(dir, "hacbox-state.json"), []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertLocal := func() {
		t.Helper()
		st := s.Settings()
		if st.SystemProxyEnabled || st.AllowLan || st.TunEnabled || st.ExternalController.Enabled ||
			st.MixedPort != 17892 || !st.ExternalController.Native.Enabled || st.ExternalController.Secret != "offline-lab" {
			t.Fatal("old network settings were not isolated or local settings were lost")
		}
	}
	assertLocal()
	if _, err := s.UpdateSettings(func(st *model.AppSettings) {
		st.SystemProxyEnabled, st.TunEnabled, st.AllowLan = true, true, true
		st.ExternalController.Enabled = true
	}); err != nil {
		t.Fatal(err)
	}
	assertLocal()
	if err := s.ImportBackupJSON(old); err != nil {
		t.Fatal(err)
	}
	assertLocal()
}

func TestLabDefaultAndImportedDeviceSettings(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	st := s.Settings()
	if st.MixedPort != 17890 || st.SystemProxyEnabled || st.TunEnabled || st.LaunchAtLogin || st.AutoCheckUpdate || st.AutoConnect || st.SyncFileName != "boreal-lab-sync-v1.json" {
		t.Fatal("test profile is not isolated")
	}
	if _, err := s.UpdateSettings(func(st *model.AppSettings) { st.MixedPort = 17891; st.SyncFileName = "local-test.json" }); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportBackupJSON(`{"version":1,"groups":[{"id":1,"name":"Default","type":"MANUAL"}],"profiles":[],"rules":[],"settings":{"themeMode":"DARK","mixedPort":2080,"allowLan":true,"autoConnect":true,"autoCheckUpdate":true,"tunEnabled":true,"systemProxyEnabled":true,"launchAtLogin":true,"startMinimized":true,"syncFileName":"hacbox-sync-v1.json","webdavUrl":"https://production.invalid","syncProvider":"WEBDAV"}}`); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := s.Settings()
	if got.ThemeMode != "DARK" || got.MixedPort != 17891 || got.SystemProxyEnabled || got.AllowLan || got.TunEnabled || got.LaunchAtLogin || got.AutoCheckUpdate || got.AutoConnect || got.StartMinimized || got.SyncFileName != "local-test.json" || got.WebdavUrl != "" || got.SyncProvider != "NONE" {
		t.Fatal("backup replaced device-local settings or lost portable content")
	}
}
