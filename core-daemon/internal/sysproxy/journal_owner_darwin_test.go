//go:build darwin && mac_release

package sysproxy

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
)

// In production the helper's real UID is the login account. The metadata
// contract always follows the effective writer, including on the retry path.
// All settings in this test are synthetic. Only the lease and files are real.
func TestMacJournalOwnerAcrossRestart(t *testing.T) {
	s, p, before := newHandoff(t)
	if err := s.Enable(17891, nil); err != nil {
		t.Fatal(err)
	}
	m := &s.owner
	check := func(pending bool) os.FileInfo {
		t.Helper()
		info, err := os.Lstat(m.journalPath())
		if err != nil {
			t.Fatal(err)
		}
		st := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
			t.Fatal("journal must remain private and belong to the effective writer")
		}
		j, err := m.readJournal()
		if err != nil || j == nil || j.Port != 17891 || j.RestorePending != pending || len(j.Before) != 1 {
			t.Fatal("journal not readable by a new owner", err)
		}
		return info
	}
	active := check(false)
	m.release() // simulate abrupt loss without restoring
	retry := handoffService(t, m.dir, p)
	p.failApply = p.applies + 1
	if err := retry.Recover(); err == nil {
		t.Fatal("missed apply failure")
	}
	pending := check(true)
	if os.SameFile(active, pending) {
		t.Fatal("replaced journal in place")
	}
	next := handoffService(t, m.dir, p)
	if err := next.Recover(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, p.services) || !reflect.DeepEqual(before, p.setup) || !reflect.DeepEqual(before["wifi"].Proxy, p.global) {
		t.Fatal("did not restore the saved, applied and global configuration")
	}
	if ok, err := PendingRecovery(m.dir); ok || err != nil {
		t.Fatal("recovered journal still active", err)
	}
	if err := next.Enable(17891, nil); err != nil {
		t.Fatal("reconnect", err)
	}
	if err := next.Disable(); err != nil {
		t.Fatal("disconnect", err)
	}
	if !reflect.DeepEqual(before, p.services) {
		t.Fatal("cycle changed preferences")
	}
}

// A failed publication must not commit settings, remove an unexpected
// existing entry, or leak a second copy of the private data.
func TestMacJournalPublishFailure(t *testing.T) {
	s, p, before := newHandoff(t)
	m := &s.owner
	// Introduce the obstacle after staging, just before publication.
	m.ready = func(int) bool {
		if err := os.Mkdir(m.journalPath(), 0700); err != nil {
			t.Fatal(err)
		}
		return true
	}
	if err := s.Enable(17891, nil); err == nil {
		t.Fatal("published over a directory")
	}
	entries, err := os.ReadDir(m.dir)
	if err != nil || len(entries) != 2 {
		t.Fatal("unexpected entries after failure", err)
	}
	for _, e := range entries {
		if e.Name() != macLockName && (e.Name() != macJournalName || !e.IsDir()) {
			t.Fatal("unexpected file", e.Name())
		}
	}
	if p.stages == 0 || p.commits != 0 || p.applies != 0 || !reflect.DeepEqual(before, p.services) ||
		m.owned != nil || m.lease != nil || m.active {
		t.Fatal("publication failure changed preferences or kept a lease")
	}
}

func TestMacJournalRejectsUnsafeReplacement(t *testing.T) {
	m, p := macFixture(t)
	if err := m.enable(17891, nil); err != nil {
		t.Fatal(err)
	}
	m.release()
	mirror := filepath.Join(m.dir, "other-record")
	if err := os.Link(m.journalPath(), mirror); err != nil {
		t.Fatal(err)
	}
	restart := macOwner{dir: m.dir, open: p.open, busy: m.busy}
	if err := restart.recover(t.Context()); err == nil {
		t.Fatal("accepted multiply linked record")
	}
	if err := os.Remove(mirror); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(m.journalPath(), 0620); err != nil {
		t.Fatal(err)
	}
	if err := restart.recover(t.Context()); err == nil {
		t.Fatal("accepted group-writable record")
	}
	if p.opens != 1 {
		t.Fatal("opened preferences before validating recovery file")
	}
	if err := os.Chmod(m.journalPath(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := restart.recover(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(m.journalPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("record was not retired", err)
	}
}
