package store

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacSessionPasswordsPersistOnlyEncrypted(t *testing.T) {
	const dav = "fake-dav-session-only"
	const backup = "fake-backup-session-only"
	for _, test := range []string{"settings update", "legacy state"} {
		t.Run(test, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "hacbox-state.json")
			setPasswords := func(st *model.AppSettings) {
				st.WebdavUsername = "fake-user"
				st.WebdavPassword = dav
				st.SyncEncryptionPassword = backup
				st.SyncFileName = "offline-example.json"
			}
			if test == "legacy state" {
				old := defaultPersistedData()
				setPasswords(&old.Settings)
				raw, err := json.Marshal(old)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			db, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			if test == "settings update" {
				if _, err := db.UpdateSettings(setPasswords); err != nil {
					t.Fatal(err)
				}
			} else if err := db.Flush(); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte(dav)) || bytes.Contains(raw, []byte(backup)) {
				t.Fatal("a session password appeared in persisted settings")
			}
			if st := db.Settings(); st.WebdavPassword != dav || st.SyncEncryptionPassword != backup {
				t.Fatal("successful save cleared in-memory session credentials")
			}
			next, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			st := next.Settings()
			if st.WebdavPassword != dav || st.SyncEncryptionPassword != backup || st.WebdavUsername != "fake-user" || st.SyncFileName != "offline-example.json" {
				t.Fatal("unexpected settings after reopening saved state")
			}
		})
	}
}

func TestMacStateWritesUsePrivateTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hacbox-state.json")
	target := filepath.Join(dir, "fake-target")
	if err := os.WriteFile(target, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(target)
	if err != nil || string(raw) != "untouched" {
		t.Fatal("state writer followed a preexisting symlink")
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		t.Fatal("state file is not private")
	}
}
