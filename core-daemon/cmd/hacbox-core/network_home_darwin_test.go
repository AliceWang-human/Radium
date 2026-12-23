//go:build darwin && mac_release && mac_rust_network

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/macidentity"
)

func TestMacRustNetworkProfileBoundary(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	makeProfile := func(home string) string {
		dir := filepath.Join(home, "Library", "Application Support", "Boreal")
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	official := makeProfile(base)
	t.Setenv("HOME", base)
	if validateNetworkHome(official) == nil {
		t.Fatal("accepted production home")
	}
	home := filepath.Join(base, macidentity.ApplicationID, "Private")
	dir := makeProfile(home)
	t.Setenv("HOME", home)
	if err := validateNetworkHome(dir); err != nil {
		t.Fatal(err)
	}
	if validateNetworkHome(official) == nil || validateNetworkHome(dir+"/.") == nil {
		t.Fatal("accepted redirected or non-canonical path")
	}
	if err := os.Chmod(home, 0755); err != nil {
		t.Fatal(err)
	}
	if validateNetworkHome(dir) == nil {
		t.Fatal("accepted shared experiment home")
	}
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	lib := filepath.Join(home, "Library")
	if err := os.Rename(lib, lib+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "Library"), lib); err != nil {
		t.Fatal(err)
	}
	if validateNetworkHome(dir) == nil {
		t.Fatal("followed redirected Library")
	}
}
