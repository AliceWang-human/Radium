// Package userfile writes desktop data that must survive a change of privileges.
package userfile

import (
	"os"
	"path/filepath"
)

// Replace transfers only the newly created inode, never an existing path
// supplied by the desktop user. Publish it after the write and chown succeed.
func Replace(path string, data []byte) error {
	return replace(path, data, false)
}

// ReplaceSynced flushes a recovery record before publishing it. A subsequent
// change outside the application's data directory depends on this record.
func ReplaceSynced(path string, data []byte) error {
	return replace(path, data, true)
}

func replace(path string, data []byte, flush bool) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil && os.Geteuid() != os.Getuid() {
		err = f.Chown(os.Getuid(), -1)
	}
	if err == nil && flush {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}
