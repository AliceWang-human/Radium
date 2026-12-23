//go:build mac_release

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacReleaseIsolatedPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	parent := filepath.Join(home, "Library", "Application Support")
	own := filepath.Join(parent, "Boreal")
	if !model.IsMacRelease() || defaultDataDir() != own || validateLabDir(own) != nil {
		t.Fatal("incorrect profile")
	}
	for _, name := range []string{"Boreal Lab", "HacBox"} {
		if validateLabDir(filepath.Join(parent, name)) == nil {
			t.Fatal("cross-edition data directory accepted")
		}
	}
	if err := os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(parent, "HacBox"), own); err != nil {
		t.Fatal(err)
	}
	if validateLabDir(own) == nil || validateLabActions("127.0.0.1:17891", "", false, false) == nil || validateLabActions("", "", true, false) == nil {
		t.Fatal("insecure CLI action accepted")
	}
}
