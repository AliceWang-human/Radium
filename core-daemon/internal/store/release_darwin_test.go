//go:build mac_release

package store

import (
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"testing"
)

func TestMacReleaseDefaultsAndPersistence(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := db.Settings()
	if !s.SystemProxyEnabled || s.TunEnabled || s.AllowLan || s.AutoConnect || s.MixedPort != 17891 || s.SyncFileName != "boreal-sync-v1.json" {
		t.Fatal("new release profiles must preselect only System Proxy with auto-connect off")
	}
	for _, flags := range [][2]bool{{true, false}, {false, true}, {true, true}, {false, false}} {
		_, err = db.UpdateSettings(func(s *model.AppSettings) { s.SystemProxyEnabled = flags[0]; s.TunEnabled = flags[1] })
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		got := loaded.Settings()
		if got.SystemProxyEnabled != flags[0] || got.TunEnabled != flags[1] {
			t.Fatalf("mode %v not normalized", flags)
		}
	}
}

func TestMacReleaseUpgradeKeepsExistingLocalMode(t *testing.T) {
	for _, settings := range []string{`{}`, `{"systemProxyEnabled":false,"tunEnabled":false}`} {
		dir := t.TempDir()
		writeFixture(t, dir, []byte(`{"version":1,"groups":[],"profiles":[],"rules":[],"settings":`+settings+`}`))
		for range 2 {
			db, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			if s := db.Settings(); s.SystemProxyEnabled || s.TunEnabled || s.AutoConnect {
				t.Fatal("existing local mode changed during migration or reopen")
			}
		}
	}
}
