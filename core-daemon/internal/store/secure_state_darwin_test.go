package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/keychain"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

type fakeStateKey struct {
	key                    []byte
	failRead               error
	loadCalls, createCalls int
	onLoad                 func()
}

func (v *fakeStateKey) Load() ([]byte, error) {
	v.loadCalls++
	if v.onLoad != nil {
		v.onLoad()
	}
	if v.failRead != nil {
		return nil, v.failRead
	}
	if v.key == nil {
		return nil, keychain.ErrNotFound
	}
	return bytes.Clone(v.key), nil
}

func (v *fakeStateKey) Create([]byte) error {
	v.createCalls++
	return keychain.ErrUnavailable
}

func v1Fixture(t *testing.T, dir string, v *fakeStateKey, edition string) []byte {
	t.Helper()
	v.key = bytes.Repeat([]byte{5}, 32)
	// Reproduce the phase 11 format independently of the migration code.
	block, err := aes.NewCipher(v.key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := c.Seal(nil, nil, legacySecrets(t), []byte("boreal-local-state-v1\x00"+edition))
	sealed, err := json.Marshal(map[string]any{"format": "boreal-local-state-v1", "edition": edition, "ciphertext": ciphertext})
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, dir, sealed)
	return sealed
}

func localFile(t *testing.T, dir, name string) []byte {
	t.Helper()
	path := filepath.Join(dir, deviceDirectory, name)
	info, err := os.Lstat(path)
	if err != nil || !ownedStateFile(info) || info.Mode().Perm() != 0600 {
		t.Fatal("wrong file type or permissions", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func readFixture(t *testing.T, dir string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "hacbox-state.json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeFixture(t *testing.T, dir string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "hacbox-state.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func legacySecrets(t *testing.T) []byte {
	t.Helper()
	state := defaultPersistedData()
	state.Settings.SyncEncryptionPassword = "sentinel-sync"
	state.Settings.WebdavPassword = "sentinel-dav"
	state.Settings.ExternalController.Secret = "sentinel-controller"
	state.Settings.ExternalController.Native.Secret = "sentinel-native"
	state.Settings.Tailscale.AuthKey = "sentinel-auth"
	state.Groups[0].SubscriptionUrl = "https://offline.invalid/sentinel-sub"
	state.Profiles = []model.ProxyProfile{{ID: 1, GroupID: 1, Name: "sentinel-name", Protocol: model.ProtocolHTTP, Config: model.ProxyConfig{
		Protocol: model.ProtocolHTTP, Server: "sentinel.invalid", ServerPort: 8443, Password: "sentinel-node", ObfsPassword: "sentinel-obfs",
		RawSingBoxJson: `{"password":"sentinel-custom"}`}}}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMacVaultStateAndRestart(t *testing.T) {
	dir, v := t.TempDir(), new(fakeStateKey)
	raw := legacySecrets(t)
	writeFixture(t, dir, raw)
	s, err := openWithItem(dir, v, "Boreal")
	if err != nil {
		t.Fatal(err)
	}
	first := readFixture(t, dir)
	var old persistedData
	if json.Unmarshal(first, &old) != nil || old.Version > 0 {
		t.Fatal("older core could mistake envelope for usable state")
	}
	key := localFile(t, dir, deviceKeyFile)
	if bytes.Contains(first, []byte("sentinel")) || bytes.Contains(first, key) || v.loadCalls != 0 || v.createCalls != 0 || len(key) != 32 {
		t.Fatal("state or key leaked")
	}
	plain, err := s.seal.decode(first)
	if err != nil || !bytes.Equal(plain, raw) {
		t.Fatal("migration lost data")
	}
	for n := 0; n < 3; n++ {
		if err := s.Flush(); err != nil {
			t.Fatal(err)
		}
		previous := first
		first = readFixture(t, dir)
		if bytes.Equal(first, previous) || bytes.Contains(first, []byte("sentinel")) {
			t.Fatal("state leaked or nonce reused")
		}
		s, err = openWithItem(dir, v, "Boreal")
		if err != nil {
			t.Fatal(err)
		}
		st := s.Settings()
		if st.WebdavPassword != "sentinel-dav" || st.SyncEncryptionPassword != "sentinel-sync" || s.Profiles()[0].Config.Password != "sentinel-node" || v.loadCalls != 0 || v.createCalls != 0 {
			t.Fatal("credentials not retained")
		}
	}
	_, err = s.UpdateSettings(func(st *model.AppSettings) { st.SyncEncryptionPassword = ""; st.WebdavPassword = "" })
	if err != nil {
		t.Fatal(err)
	}
	s, err = openWithItem(dir, v, "Boreal")
	if err != nil || s.Settings().SyncEncryptionPassword != "" || s.Settings().WebdavPassword != "" {
		t.Fatal("password clearing failed")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Fatal("stray file")
	}
	if entries, err := os.ReadDir(filepath.Join(dir, deviceDirectory)); err != nil || len(entries) != 1 || entries[0].Name() != deviceKeyFile {
		t.Fatal("plaintext rollback or temporary file left behind")
	}
}

func TestMacVaultRejectsWrongKeyOrEdition(t *testing.T) {
	dir, v := t.TempDir(), new(fakeStateKey)
	original := v1Fixture(t, dir, v, "Boreal")
	for _, tc := range []struct {
		name          string
		item          *fakeStateKey
		edition, code string
	}{
		{"lost", new(fakeStateKey), "Boreal", "mac_keychain_missing"},
		{"locked", &fakeStateKey{failRead: errors.New("sentinel")}, "Boreal", "mac_keychain_unavailable"},
		{"wrong length", &fakeStateKey{key: []byte("bad")}, "Boreal", "mac_keychain_unavailable"},
		{"other key", &fakeStateKey{key: make([]byte, 32)}, "Boreal", "mac_state_invalid"},
		{"other edition", &fakeStateKey{key: v.key}, "Boreal Lab", "mac_state_invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := openWithItem(dir, tc.item, tc.edition)
			if err == nil || StartupCode(err) != tc.code || tc.item.createCalls != 0 || !bytes.Equal(original, readFixture(t, dir)) {
				t.Fatal("incorrect key failure handling", err)
			}
		})
	}
	var doc stateEnvelope
	json.Unmarshal(original, &doc)
	doc.Ciphertext[len(doc.Ciphertext)-1] ^= 1
	modified, _ := json.Marshal(doc)
	for _, input := range [][]byte{modified, original[:len(original)-5], bytes.Replace(original, []byte("Boreal"), []byte("Boreal Lab"), 1), bytes.Replace(original, []byte("-v1"), []byte("-v3"), 1), append([]byte(`{"version":1,`), original[1:]...)} {
		writeFixture(t, dir, input)
		if _, err := openWithItem(dir, v, "Boreal"); !errors.Is(err, errStateInvalid) || !bytes.Equal(input, readFixture(t, dir)) {
			t.Fatal("bad envelope was accepted or replaced")
		}
	}
}

func TestMacVaultV1MigrationAndRestart(t *testing.T) {
	for _, edition := range []string{"Boreal", "Boreal Lab"} {
		t.Run(edition, func(t *testing.T) {
			dir, v := t.TempDir(), new(fakeStateKey)
			original := v1Fixture(t, dir, v, edition)
			s, err := openWithItem(dir, v, edition)
			if err != nil || v.loadCalls != 1 || v.createCalls != 0 {
				t.Fatal("incorrect legacy access", err)
			}
			key := localFile(t, dir, deviceKeyFile)
			state := readFixture(t, dir)
			if bytes.Equal(key, v.key) || !bytes.Equal(original, localFile(t, dir, rollbackFile)) ||
				!bytes.Contains(state, []byte("boreal-local-state-v2")) || bytes.Contains(state, []byte("sentinel")) {
				t.Fatal("old key reused, lost rollback file or migration leaked")
			}
			if plain, err := s.seal.decode(state); err != nil || !bytes.Equal(plain, legacySecrets(t)) {
				t.Fatal("credential loss in migration")
			}
			v.failRead = keychain.ErrUnavailable
			for i := 0; i < 3; i++ {
				s, err = openWithItem(dir, v, edition)
				if err != nil || s.Settings().SyncEncryptionPassword != "sentinel-sync" || s.Settings().WebdavPassword != "sentinel-dav" ||
					s.Profiles()[0].Config.Password != "sentinel-node" || v.loadCalls != 1 || v.createCalls != 0 {
					t.Fatal("restart requested keychain or lost credentials", err)
				}
				if err := s.Flush(); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(original, localFile(t, dir, rollbackFile)) {
				t.Fatal("rollback snapshot changed")
			}
			if _, err := openWithItem(dir, v, "wrong edition"); !errors.Is(err, errStateInvalid) || v.loadCalls != 1 {
				t.Fatal("wrong product accepted or triggered keychain")
			}
		})
	}
}

func TestMacVaultNewInstallOffline(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	for _, dir := range []string{first, second} {
		v := &fakeStateKey{failRead: keychain.ErrUnavailable}
		s, err := openWithItem(dir, v, "Boreal")
		if err != nil || v.loadCalls != 0 || v.createCalls != 0 {
			t.Fatal("new installation depends on keychain", err)
		}
		key := localFile(t, dir, deviceKeyFile)
		if len(key) != 32 || bytes.Equal(key, make([]byte, 32)) {
			t.Fatal("invalid local key")
		}
		backup, err := s.ExportBackupJSON()
		if err != nil || bytes.Contains([]byte(backup), key) || bytes.Contains([]byte(backup), []byte(base64.StdEncoding.EncodeToString(key))) {
			t.Fatal("local key in export", err)
		}
	}
	if bytes.Equal(localFile(t, first, deviceKeyFile), localFile(t, second, deviceKeyFile)) {
		t.Fatal("installations share a key")
	}
	writeFixture(t, first, readFixture(t, second))
	if _, err := openWithItem(first, new(fakeStateKey), "Boreal"); !errors.Is(err, errStateInvalid) {
		t.Fatal("database accepted from another installation", err)
	}
}

func TestMacVaultMigrationFailures(t *testing.T) {
	for _, mode := range []string{"denied", "concurrent edit", "snapshot conflict", "unsafe directory", "interrupted"} {
		t.Run(mode, func(t *testing.T) {
			dir, v := t.TempDir(), new(fakeStateKey)
			original := v1Fixture(t, dir, v, "Boreal")
			dest := filepath.Join(dir, deviceDirectory)
			switch mode {
			case "denied":
				v.failRead = keychain.ErrUnavailable
			case "concurrent edit":
				v.onLoad = func() { original = append(original, ' '); writeFixture(t, dir, original) }
			case "snapshot conflict", "interrupted":
				if err := os.Mkdir(dest, 0700); err != nil {
					t.Fatal(err)
				}
				snapshot := bytes.Clone(original)
				if mode == "snapshot conflict" {
					snapshot[0] ^= 1
				}
				if err := os.WriteFile(filepath.Join(dest, rollbackFile), snapshot, 0600); err != nil {
					t.Fatal(err)
				}
			case "unsafe directory":
				if err := os.Symlink(t.TempDir(), dest); err != nil {
					t.Fatal(err)
				}
			}
			s, err := openWithItem(dir, v, "Boreal")
			if mode == "interrupted" {
				if err != nil || s.Settings().WebdavPassword != "sentinel-dav" || !bytes.Equal(original, localFile(t, dir, rollbackFile)) {
					t.Fatal("interrupted migration not resumable", err)
				}
				return
			}
			if err == nil || s != nil || !bytes.Equal(readFixture(t, dir), original) || v.createCalls != 0 {
				t.Fatal("lost previous file")
			}
			if mode == "denied" || mode == "concurrent edit" {
				if _, err := os.Lstat(dest); !os.IsNotExist(err) {
					t.Fatal("staged files before confirming legacy data")
				}
				v.failRead, v.onLoad = nil, nil
				if _, err := openWithItem(dir, v, "Boreal"); err != nil {
					t.Fatal("retry failed", err)
				}
			}
		})
	}
}

func TestMacVaultExclusivePublishAndTamper(t *testing.T) {
	dir, v := t.TempDir(), new(fakeStateKey)
	if _, err := openWithItem(dir, v, "Boreal"); err != nil {
		t.Fatal(err)
	}
	root, err := openDeviceDirectory(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	key := localFile(t, dir, deviceKeyFile)
	if err := publishPrivate(root, deviceKeyFile, bytes.Repeat([]byte{2}, 32)); !errors.Is(err, errStateBusy) ||
		!bytes.Equal(key, localFile(t, dir, deviceKeyFile)) {
		t.Fatal("competing writer replaced the key", err)
	}
	if entries, err := os.ReadDir(filepath.Join(dir, deviceDirectory)); err != nil || len(entries) != 1 {
		t.Fatal("staging files left behind")
	}
	var doc stateEnvelope
	if err := json.Unmarshal(readFixture(t, dir), &doc); err != nil {
		t.Fatal(err)
	}
	doc.Ciphertext[0] ^= 1
	bad, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, dir, bad)
	if _, err := openWithItem(dir, v, "Boreal"); !errors.Is(err, errStateInvalid) || v.loadCalls != 0 ||
		v.createCalls != 0 || !bytes.Equal(bad, readFixture(t, dir)) {
		t.Fatal("tampered state was replaced or retried via keychain", err)
	}
}

func TestMacVaultInvalidLocalKeyNeverResets(t *testing.T) {
	for _, mode := range []string{"missing", "replaced", "short", "symlink", "hardlink", "shared key", "shared directory", "missing directory"} {
		t.Run(mode, func(t *testing.T) {
			dir, v := t.TempDir(), new(fakeStateKey)
			s, err := openWithItem(dir, v, "Boreal")
			if err != nil {
				t.Fatal(err)
			}
			original := readFixture(t, dir)
			root := filepath.Join(dir, deviceDirectory)
			path := filepath.Join(root, deviceKeyFile)
			switch mode {
			case "missing":
				err = os.Remove(path)
			case "missing directory":
				err = os.Rename(root, root+"-held")
			case "short":
				err = os.Truncate(path, 1)
			case "replaced":
				err = os.WriteFile(path, bytes.Repeat([]byte{9}, 32), 0600)
			case "symlink":
				if err = os.Rename(path, path+"-old"); err != nil {
					t.Fatal(err)
				}
				err = os.Symlink(path+"-old", path)
			case "hardlink":
				err = os.Link(path, path+"-link")
			case "shared key":
				err = os.Chmod(path, 0644)
			case "shared directory":
				err = os.Chmod(root, 0755)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Flush(); !errors.Is(err, errStateInvalid) {
				t.Fatal("wrote with missing or unsafe key", err)
			}
			if _, err := openWithItem(dir, v, "Boreal"); !errors.Is(err, errStateInvalid) || v.loadCalls != 0 || v.createCalls != 0 ||
				!bytes.Equal(original, readFixture(t, dir)) {
				t.Fatal("accepted or replaced invalid local key", err)
			}
			if mode == "missing" || mode == "missing directory" {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("silently regenerated a missing key")
				}
			}
		})
	}
}

func TestMacVaultPreservesConcurrentWriterAndRefusesLinks(t *testing.T) {
	dir, v := t.TempDir(), new(fakeStateKey)
	s, err := openWithItem(dir, v, "Boreal")
	if err != nil {
		t.Fatal(err)
	}
	other, err := openWithItem(dir, v, "Boreal")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = other.UpdateSettings(func(st *model.AppSettings) { st.WebdavPassword = "sentinel-next" }); err != nil {
		t.Fatal(err)
	}
	next := readFixture(t, dir)
	if _, err = s.UpdateSettings(func(st *model.AppSettings) { st.WebdavPassword = "sentinel-stale" }); !errors.Is(err, errStateBusy) || s.Settings().WebdavPassword != "" || !bytes.Equal(next, readFixture(t, dir)) {
		t.Fatal("stale write committed")
	}
	file := filepath.Join(dir, "hacbox-state.json")
	for _, link := range []func(string, string) error{os.Symlink, os.Link} {
		redirected := t.TempDir()
		if err := link(file, filepath.Join(redirected, "hacbox-state.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := openWithItem(redirected, v, "Boreal"); err == nil {
			t.Fatal("followed linked state")
		}
	}
}
