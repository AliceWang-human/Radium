//go:build darwin && mac_release

package main

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/macnet"
)

const stagedFixture = "verified fixture"

var (
	fixtureHash = strings.Repeat("a", 40)
	olderHash   = strings.Repeat("b", 40)
	brokenGrant = errors.New("fixture failure")
)

// All filesystem changes and launchctl calls are fake. An anonymous pipe
// lets the tests check that the lease spans validation and every rollback.
func exerciseGrant(t *testing.T, files map[string][]byte, revoke bool, fail, wantCalls string, want error) {
	t.Helper()
	lease, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	defer w.Close()
	before := maps.Clone(files)
	var calls []string
	checkLock := func() {
		t.Helper()
		if _, err := lease.Stat(); err != nil {
			t.Fatal("premature unlock")
		}
	}
	record := func(name string) error {
		checkLock()
		calls = append(calls, name)
		if fail == name {
			return brokenGrant
		}
		return nil
	}
	names := map[string]string{plist: "plist", macnet.GrantPath: "grant", macnet.Tool: "tool"}
	ops := grantOps{
		lock: func() (*os.File, error) {
			if fail == "busy" {
				return nil, macnet.ErrBusy
			}
			return lease, nil
		},
		pending: func(dir string) (bool, error) {
			checkLock()
			if dir != stateDir || fail == "busy" {
				t.Fatal("unsafe inspection")
			}
			if fail == "inspect" {
				return false, brokenGrant
			}
			return fail == "pending" || fail == "restore", nil
		},
		restore: func(dir string, owner uint32) error {
			if dir != stateDir || owner != 501 {
				t.Fatal("unexpected recovery scope")
			}
			return record("restore")
		},
		read: func(path string) ([]byte, error) {
			checkLock()
			if path != stagedFixture && names[path] == "" {
				t.Fatal("unexpected read", path)
			}
			if fail == "unreadable" && path == macnet.Tool {
				return nil, brokenGrant
			}
			return files[path], nil
		},
		stop: func() error { return record("stop") },
		write: func(path string, data []byte, mode os.FileMode) error {
			if path == macnet.Tool {
				if mode != os.ModeSetuid|0750 || adminGID != 80 || !bytes.Equal(data, files[stagedFixture]) {
					t.Fatal("unsafe tool replacement")
				}
			} else if names[path] == "" || mode != 0644 {
				t.Fatal("unexpected metadata write", path, mode)
			}
			if err := record("write-" + names[path]); err != nil {
				return err
			}
			files[path] = data
			return nil
		},
		remove: func(path string) error {
			if names[path] == "" || files[path] == nil {
				t.Fatal("unexpected removal", path)
			}
			if err := record("remove-" + names[path]); err != nil {
				return err
			}
			delete(files, path)
			return nil
		},
	}
	got := updateGrant(501, fixtureHash, stagedFixture, revoke, ops)
	if !errors.Is(got, want) || strings.Join(calls, " ") != wantCalls {
		t.Fatalf("unexpected result %v, calls %v", got, calls)
	}
	if _, err := lease.Stat(); fail != "busy" && !errors.Is(err, os.ErrClosed) {
		t.Fatal("lease leaked")
	}
	if want != nil {
		if !reflect.DeepEqual(files, before) {
			t.Fatal("failed operation did not restore original files")
		}
		return
	}
	if revoke {
		if len(files) != 1 || files[stagedFixture] == nil {
			t.Fatal("revocation left files behind")
		}
		return
	}
	next := macnet.EncodeGrant(501, fixtureHash, files[stagedFixture])
	if len(files) != 3 || !bytes.Equal(files[macnet.Tool], files[stagedFixture]) || !bytes.Equal(files[macnet.GrantPath], next) {
		t.Fatal("incorrect authorization or legacy registration left behind")
	}
}

func TestMacGrantInstall(t *testing.T) {
	for _, tc := range []struct {
		initial, fail, calls string
		want                 error
	}{
		{"fresh", "", "write-grant write-tool", nil},
		{"fresh", "write-tool", "write-grant write-tool remove-grant", brokenGrant},
		{"upgrade", "", "write-grant write-tool", nil},
		{"upgrade", "pending", "restore write-grant write-tool", nil},
		{"upgrade", "restore", "restore", macnet.ErrPending},
		{"fresh", "pending", "", macnet.ErrPending},
		{"upgrade", "write-tool", "write-grant write-tool write-grant", brokenGrant},
		{"legacy", "", "stop write-grant remove-plist write-tool", nil},
		{"legacy", "busy", "", macnet.ErrBusy},
		{"legacy", "pending", "", macnet.ErrPending},
		{"legacy", "inspect", "", macnet.ErrPending},
		{"legacy", "stop", "stop", brokenGrant},
		{"legacy", "write-grant", "stop write-grant", brokenGrant},
		{"legacy", "remove-plist", "stop write-grant remove-plist remove-grant", brokenGrant},
		{"legacy", "write-tool", "stop write-grant remove-plist write-tool write-plist remove-grant", brokenGrant},
	} {
		t.Run(tc.initial+"_"+tc.fail, func(t *testing.T) {
			files := map[string][]byte{stagedFixture: []byte("new helper")}
			if tc.initial != "fresh" {
				files[macnet.Tool] = []byte("old helper")
			}
			switch tc.initial {
			case "legacy":
				files[plist] = job(501, olderHash)
			case "upgrade":
				files[macnet.GrantPath] = macnet.EncodeGrant(501, olderHash, files[macnet.Tool])
			}
			exerciseGrant(t, files, false, tc.fail, tc.calls, tc.want)
		})
	}
}

func TestMacGrantRefusesForeignOrIncompleteInstall(t *testing.T) {
	for _, fail := range []string{"owner", "identity", "unknown-plist", "malformed", "mixed", "replaced", "foreign", "unreadable", "orphan", "missing", "no-tool"} {
		t.Run(fail, func(t *testing.T) {
			files := map[string][]byte{stagedFixture: []byte("helper"), macnet.Tool: []byte("helper")}
			switch fail {
			case "owner":
				files[plist] = job(502, olderHash)
			case "identity":
				files[plist] = job(501, strings.Repeat("x", 40))
			case "unknown-plist":
				files[plist] = append(job(501, olderHash), 'x')
			case "malformed":
				files[macnet.GrantPath] = []byte("bad grant")
			case "mixed":
				files[plist] = job(501, olderHash)
				files[macnet.GrantPath] = macnet.EncodeGrant(501, fixtureHash, files[macnet.Tool])
			case "replaced":
				files[macnet.GrantPath] = macnet.EncodeGrant(501, fixtureHash, []byte("unrelated"))
			case "foreign":
				files[macnet.GrantPath] = macnet.EncodeGrant(502, fixtureHash, files[macnet.Tool])
			case "missing":
				delete(files, stagedFixture)
				delete(files, macnet.Tool)
			case "no-tool":
				files[plist] = job(501, olderHash)
				delete(files, macnet.Tool)
			}
			exerciseGrant(t, files, false, fail, "", macnet.ErrUnavailable)
			exerciseGrant(t, files, true, fail, "", macnet.ErrUnavailable)
		})
	}
}

type fakeLaunchExit int

func (s fakeLaunchExit) Error() string { return "fake launchctl exit" }
func (s fakeLaunchExit) ExitCode() int { return int(s) }

func TestMacGrantStopsOnlyLoadedLegacyJob(t *testing.T) {
	for _, tc := range []struct {
		name                string
		print, unload, wait error
		calls               string
		want                error
	}{
		{"loaded", nil, nil, nil, "print bootout wait", nil},
		{"already-stopped", fakeLaunchExit(113), nil, nil, "print wait", nil},
		{"orphan-socket", fakeLaunchExit(113), nil, macnet.ErrBusy, "print wait", macnet.ErrBusy},
		{"timeout", brokenGrant, nil, nil, "print", brokenGrant},
		{"denied", fakeLaunchExit(1), nil, nil, "print", fakeLaunchExit(1)},
		{"bootout-failed", nil, brokenGrant, nil, "print bootout", brokenGrant},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			err := stopLegacyJob(func(action string) error {
				calls = append(calls, action)
				switch action {
				case "print":
					return tc.print
				case "bootout":
					return tc.unload
				}
				t.Fatalf("unexpected launchctl action %q", action)
				return brokenGrant
			}, func() error {
				calls = append(calls, "wait")
				return tc.wait
			})
			if !errors.Is(err, tc.want) || strings.Join(calls, " ") != tc.calls {
				t.Fatalf("unexpected result %v, calls %v", err, calls)
			}
		})
	}
}
