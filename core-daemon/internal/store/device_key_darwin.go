package store

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	deviceDirectory = ".boreal-local-v2"
	deviceKeyFile   = "device.key"
	rollbackFile    = "previous-state-v1.json"
	deviceKeySize   = 32
)

// The key is local to this installation. It never enters persistedData, RPC
// snapshots, exported backups or cloud sync. A process with this user's file
// access can read both the key and the database.
func openDeviceDirectory(dir string, create bool) (*os.Root, error) {
	path := filepath.Join(dir, deviceDirectory)
	if create {
		if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, errStateWrite
		}
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return nil, errStateInvalid
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, errStateInvalid
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		root.Close()
		return nil, errStateInvalid
	}
	return root, nil
}

func readPrivate(root *os.Root, name string, size int) ([]byte, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil || !ownedStateFile(info) || info.Mode().Perm() != 0600 || info.Size() != int64(size) {
		return nil, errStateInvalid
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errStateInvalid
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !ownedStateFile(opened) || opened.Mode().Perm() != 0600 {
		return nil, errStateInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(size)+1))
	if err != nil || len(raw) != size {
		clear(raw)
		return nil, errStateInvalid
	}
	return raw, nil
}

// The writer holds .boreal-state.lock. Publish without overwriting a competing
// key and without a crash window in which either file has two hard links.
func publishPrivate(root *os.Root, name string, raw []byte) error {
	parent, err := root.Open(".")
	if err != nil {
		return errStateWrite
	}
	defer parent.Close()
	tmp := ".staging-" + rand.Text()
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errStateWrite
	}
	defer root.Remove(tmp)
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return errStateWrite
	}
	fd := int(parent.Fd())
	if err = unix.RenameatxNp(fd, tmp, fd, name, unix.RENAME_EXCL); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errStateBusy
		}
		return errStateWrite
	}
	if err := parent.Sync(); err != nil {
		return errStateWrite
	}
	return nil
}

func deviceCipher(dir, edition string, create bool) (*stateSeal, error) {
	root, err := openDeviceDirectory(dir, create)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	key, err := readPrivate(root, deviceKeyFile, deviceKeySize)
	if create && errors.Is(err, os.ErrNotExist) {
		candidate := make([]byte, deviceKeySize)
		defer clear(candidate)
		if _, err := rand.Read(candidate); err != nil {
			return nil, errStateWrite
		}
		if err := publishPrivate(root, deviceKeyFile, candidate); err != nil {
			return nil, err
		}
		key, err = readPrivate(root, deviceKeyFile, deviceKeySize)
		if err != nil || !bytes.Equal(key, candidate) {
			clear(key)
			return nil, errStateWrite
		}
	}
	defer clear(key)
	if err != nil {
		return nil, errStateInvalid
	}
	return stateCipher(key, localStateFormat, edition)
}

// A vanished or replaced key must never leave new writes unreadable.
func (c *stateSeal) verifyDeviceKey(dir string) error {
	root, err := openDeviceDirectory(dir, false)
	if err != nil {
		return err
	}
	defer root.Close()
	key, err := readPrivate(root, deviceKeyFile, deviceKeySize)
	defer clear(key)
	if err != nil || sha256.Sum256(key) != c.keyDigest {
		return errStateInvalid
	}
	return nil
}

// Keep only ciphertext. A retry after an interrupted migration may reuse an
// identical snapshot, but never replace an earlier one with different data.
func preserveV1(dir string, sealed []byte) error {
	root, err := openDeviceDirectory(dir, false)
	if err != nil {
		return err
	}
	defer root.Close()
	snapshot, err := readPrivate(root, rollbackFile, len(sealed))
	if errors.Is(err, os.ErrNotExist) {
		if err := publishPrivate(root, rollbackFile, sealed); err != nil {
			return err
		}
		snapshot, err = readPrivate(root, rollbackFile, len(sealed))
	}
	if err != nil || !bytes.Equal(snapshot, sealed) {
		return errStateWrite
	}
	return nil
}
