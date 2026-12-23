//go:build !mac_release

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/sysproxy"
)

func TestMacLabRejectProxyAndPrivilegeFlags(t *testing.T) {
	for _, tc := range []struct {
		set, sync          string
		install, uninstall bool
		want               error
	}{
		{"127.0.0.1:17890", "", false, false, model.ErrLabSystemProxy},
		{"", "127.0.0.1:17890", false, false, model.ErrLabSystemProxy},
		{"", "", true, false, model.ErrLabTUN},
		{"", "", false, true, model.ErrLabTUN},
		{"", "", false, false, nil},
	} {
		if err := validateLabActions(tc.set, tc.sync, tc.install, tc.uninstall); err != tc.want {
			t.Fatalf("unexpected CLI result: %v", err)
		}
	}
	if err := sysproxy.Enable("127.0.0.1", 17890, nil, ""); err != model.ErrLabSystemProxy {
		t.Fatalf("system proxy driver was reachable: %v", err)
	}
}

func TestMacLabProfileOnly(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	root := filepath.Join(home, "Library", "Application Support")
	lab, prod := filepath.Join(root, "Boreal Lab"), filepath.Join(root, "HacBox")
	if defaultDataDir() != lab || validateLabDir(lab) != nil || validateLabDir(prod) == nil {
		t.Fatal("profile separation failed")
	}
	if err := os.MkdirAll(prod, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(prod, lab); err != nil {
		t.Fatal(err)
	}
	if validateLabDir(lab) == nil {
		t.Fatal("accepted symlink to production data")
	}
}
