//go:build darwin && !mac_release

package sysproxy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacLabRecoveryIsReadOnly(t *testing.T) {
	labProfile.RLock()
	old := labProfile.dir
	labProfile.RUnlock()
	t.Cleanup(func() { SetDataDir(old) })
	dir := filepath.Join(t.TempDir(), "Boreal Lab")
	SetDataDir(dir)
	if pending, err := PendingRecovery(dir); err != nil || pending {
		t.Fatalf("new profile has a pending restore: %v", err)
	}
	if err := Clear(""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created a directory while checking for a record")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{"Version":1,"Port":17890,"Before":{"wifi":{}}}`,
		`{"Version":1,"Port":17890,"Before":{"wifi":{}},"RestorePending":true}`,
		`{"Version":`, "",
	} {
		path := filepath.Join(dir, macJournalName)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0); err != nil {
			t.Fatal(err)
		}
		if pending, err := PendingRecovery(dir); !pending || err != nil {
			t.Fatalf("metadata check should not need file contents: %v", err)
		}
		if err := Enable("127.0.0.1", 17890, nil, ""); !errors.Is(err, model.ErrLabSystemProxy) {
			t.Fatalf("unexpected enable result: %v", err)
		}
		for _, err := range []error{Clear(""), RecoverStaleProxy(t.Context(), "", true), RecoverStaleProxy(t.Context(), dir, false)} {
			if !errors.Is(err, ErrProxyRecoveryDeferred) {
				t.Fatalf("expected an explicit deferral, got %v", err)
			}
		}
		if IsActive() || Disable("") != nil || Disable("") != nil {
			t.Fatal("a legacy record must not own the current lab session or prevent stopping it")
		}
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
		requireRecord(t, path, []byte(body))
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 {
			t.Fatalf("unexpected lock or other file from inspection: %v", err)
		}
	}
}

func TestMacLabRecoveryRejectsUnexpectedPaths(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "Boreal Lab")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(dir, macJournalName)
	if err := os.Symlink(filepath.Join(root, "absent"), journal); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"", "relative", link, dir} {
		if pending, err := PendingRecovery(path); !pending || err == nil {
			t.Fatalf("cannot confirm absence for %q: %v", path, err)
		}
	}
	if err := RecoverStaleProxy(t.Context(), dir, false); !errors.Is(err, ErrProxyRecoveryDeferred) {
		t.Fatalf("unexpected recovery error: %v", err)
	}
	if _, err := os.Readlink(journal); err != nil {
		t.Fatal("removed an unexpected record", err)
	}
}
