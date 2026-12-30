package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/hacrubin/hacbox/core-daemon/internal/keychain"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// Do not use a top-level "version" here. A pre-encryption desktop would
// interpret it as a valid, empty database and could overwrite the file.
const keychainStateFormat = "boreal-local-state-v1"
const localStateFormat = "boreal-local-state-v2"
const maxLocalState = 128 << 20
const maxSealedState = 180 << 20

type stateEnvelope struct {
	Format     string `json:"format"`
	Edition    string `json:"edition"`
	Ciphertext []byte `json:"ciphertext"`
}

var (
	errStateInvalid = errors.New("mac_state_invalid: original file preserved")
	errKeyMissing   = errors.New("mac_keychain_missing: original file preserved")
	errStateWrite   = errors.New("mac_state_write_failed: original file preserved")
	errStateBusy    = errors.New("mac_state_busy: original file preserved")
)

type stateSeal struct {
	aead      cipher.AEAD
	format    string
	keyDigest [32]byte
	edition   string
	aad       []byte
	previous  os.FileInfo
	base      [sha256.Size]byte // binds the counter checkpoint to this exact protected image
}

func stateIdentity() (service, account string) {
	return model.MacDataName + " Local State", "local-state-v1"
}

// Keychain access is strictly read-only and only for an existing v1 envelope.
func legacyCipher(item keychain.Item, edition string) (*stateSeal, error) {
	if item == nil {
		item = keychain.OpenItem(stateIdentity())
	}
	key, err := item.Load()
	defer clear(key)
	if errors.Is(err, keychain.ErrNotFound) {
		return nil, errKeyMissing
	}
	if err != nil || len(key) != deviceKeySize {
		return nil, keychain.ErrUnavailable
	}
	return stateCipher(key, keychainStateFormat, edition)
}

func stateCipher(key []byte, format, edition string) (*stateSeal, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errStateInvalid
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, errStateInvalid
	}
	return &stateSeal{
		aead: aead, format: format, edition: edition, keyDigest: sha256.Sum256(key),
		aad: []byte(format + "\x00" + edition),
	}, nil
}

func (c *stateSeal) encode(raw []byte) ([]byte, error) {
	if c == nil || len(raw) == 0 || len(raw) > maxLocalState {
		return nil, errStateWrite
	}
	return json.Marshal(stateEnvelope{Format: c.format, Edition: c.edition, Ciphertext: c.aead.Seal(nil, nil, raw, c.aad)})
}

func (c *stateSeal) decode(raw []byte) ([]byte, error) {
	var doc stateEnvelope
	if len(raw) > maxSealedState || json.Unmarshal(raw, &doc) != nil || doc.Format != c.format || doc.Edition != c.edition ||
		len(doc.Ciphertext) < c.aead.Overhead() || len(doc.Ciphertext) > maxLocalState+c.aead.Overhead() {
		return nil, errStateInvalid
	}
	data, err := c.aead.Open(nil, nil, doc.Ciphertext, c.aad)
	if err != nil {
		return nil, errStateInvalid
	}
	return data, nil
}

func ownedStateFile(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Getuid()) && st.Nlink == 1 && info.Mode().IsRegular()
}

func loadStateFile(path string) ([]byte, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !ownedStateFile(info) || info.Size() <= 0 || info.Size() > maxSealedState {
		return nil, nil, errStateInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, info.Size()+1))
	if err != nil || int64(len(raw)) != info.Size() {
		return nil, nil, errStateInvalid
	}
	return raw, info, nil
}

func stateUnchanged(path string, previous os.FileInfo) bool {
	info, err := os.Lstat(path)
	if previous == nil {
		return os.IsNotExist(err)
	}
	return err == nil && ownedStateFile(info) && os.SameFile(info, previous) && info.Size() == previous.Size() && info.ModTime().Equal(previous.ModTime())
}

// Use the original validated bytes during migration. Unknown fields and older
// default selections survive the first write. A failed write leaves the old file in place.
func (s *Store) publishProtected(plain []byte, migration bool) error {
	c := s.seal
	raw, err := c.encode(plain)
	if err != nil {
		return errStateWrite
	}
	f, err := os.CreateTemp(filepath.Dir(s.filePath), ".boreal-state-*")
	if err != nil {
		return errStateWrite
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	next, statErr := f.Stat()
	closeErr := f.Close()
	if err != nil || statErr != nil || closeErr != nil || next.Size() != int64(len(raw)) ||
		!ownedStateFile(next) || next.Mode().Perm() != 0600 {
		return errStateWrite
	}
	if migration {
		// Re-read the exact staged file before replacing any legacy state.
		staged, written, err := loadStateFile(f.Name())
		if err != nil || written == nil || !os.SameFile(written, next) {
			return errStateWrite
		}
		test, err := c.decode(staged)
		defer clear(test)
		if err != nil || !bytes.Equal(test, plain) {
			return errStateWrite
		}
	}
	if err := c.verifyDeviceKey(filepath.Dir(s.filePath)); err != nil {
		return err
	}
	if !stateUnchanged(s.filePath, c.previous) {
		return errStateBusy
	}
	if err = os.Rename(f.Name(), s.filePath); err != nil {
		return errStateWrite
	}
	c.previous = next
	c.base = sha256.Sum256(raw)
	if s.profileCheckpointed {
		// A crash between the two operations leaves an obsolete checkpoint.
		// Its base no longer matches, so the order cannot double count.
		_ = os.Remove(s.checkpointPath())
	}
	if s.onMutate != nil {
		s.onMutate()
	}
	return nil
}

func openDesktopStore(dir string) (*Store, error) {
	return openWithItem(dir, nil, model.MacDataName)
}

func openWithItem(dir string, item keychain.Item, edition string) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || info.Mode().Perm()&0022 != 0 {
		return nil, errStateInvalid
	}
	s := &Store{filePath: filepath.Join(dir, "hacbox-state.json")}
	raw, prev, err := loadStateFile(s.filePath)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	var format string
	if prev != nil {
		var head map[string]json.RawMessage
		if model.ValidateMacJSON(raw) != nil || json.Unmarshal(raw, &head) != nil {
			return nil, errStateInvalid
		}
		if head["format"] != nil {
			var product string
			if len(head) != 3 || head["ciphertext"] == nil ||
				json.Unmarshal(head["edition"], &product) != nil || product != edition ||
				json.Unmarshal(head["format"], &format) != nil ||
				(format != keychainStateFormat && format != localStateFormat) {
				return nil, errStateInvalid
			}
		} else if head["version"] == nil || head["settings"] == nil || head["groups"] == nil || head["profiles"] == nil || head["rules"] == nil ||
			head["ciphertext"] != nil || head["edition"] != nil || len(raw) > maxLocalState || bytes.Equal(head["settings"], []byte("null")) {
			return nil, errStateInvalid
		}
	}
	plain := raw
	switch format {
	case keychainStateFormat:
		legacy, readErr := legacyCipher(item, edition)
		if readErr != nil {
			return nil, readErr
		}
		plain, err = legacy.decode(raw)
		defer clear(plain)
	case localStateFormat:
		s.seal, err = deviceCipher(dir, edition, false)
		if err == nil {
			plain, err = s.seal.decode(raw)
			defer clear(plain)
		}
	}
	if err != nil {
		return nil, err
	}
	if prev == nil {
		s.data = defaultPersistedData()
		// Only a brand new release profile preselects System Proxy. Opening the
		// store does not start the engine or acquire any network settings.
		s.data.Settings.SystemProxyEnabled = model.DesktopNetwork().SystemProxy
	} else if err = decodeState(&s.data, plain); err != nil {
		return nil, err
	}
	// Validate and decrypt old data before creating any new material.
	if s.seal == nil {
		// An interactive legacy read can be delayed. Do not stage a stale
		// snapshot that would prevent retrying with the newer state.
		if !stateUnchanged(s.filePath, prev) {
			return nil, errStateBusy
		}
		s.seal, err = deviceCipher(dir, edition, true)
		if err != nil {
			return nil, err
		}
	}
	s.seal.previous = prev
	if format == localStateFormat {
		s.seal.base = sha256.Sum256(raw)
	}
	if prev != nil && format != localStateFormat {
		if format == keychainStateFormat {
			if err := preserveV1(dir, raw); err != nil {
				return nil, err
			}
		}
		if err = s.publishProtected(plain, true); err != nil {
			return nil, err
		}
	}
	s.normalizeLocked()
	if format == localStateFormat {
		s.loadProfileCheckpoint()
	}
	if prev == nil {
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func decodeState(out *persistedData, raw []byte) error {
	out.Settings.AutoCheckUpdate = true
	if decodePersistedData(raw, out) != nil || out.Version != 1 {
		return errStateInvalid
	}
	return nil
}

// StartupCode exposes fixed diagnostic identifiers only.
func StartupCode(err error) string {
	switch {
	case errors.Is(err, keychain.ErrUnavailable):
		return "mac_keychain_unavailable"
	case errors.Is(err, errKeyMissing):
		return "mac_keychain_missing"
	case errors.Is(err, errStateInvalid):
		return "mac_state_invalid"
	case errors.Is(err, errStateBusy):
		return "mac_state_busy"
	default:
		return "mac_state_write_failed"
	}
}
