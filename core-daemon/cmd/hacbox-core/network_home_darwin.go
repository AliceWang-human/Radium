//go:build darwin && mac_release && mac_rust_network

package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/hacrubin/hacbox/core-daemon/internal/macidentity"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// The network experiment reuses the release state format, but never the
// release profile. Rust creates the entire private tree before spawning us.
// Check before recovery, state migration, lock creation or network access.
func validateNetworkHome(dir string) error {
	unsafe := errors.New("mac_state_invalid")
	home := os.Getenv("HOME")
	if !filepath.IsAbs(home) || filepath.Clean(home) != home ||
		filepath.Base(home) != "Private" || filepath.Base(filepath.Dir(home)) != macidentity.ApplicationID ||
		dir != filepath.Join(home, "Library", "Application Support", model.MacDataName) {
		return unsafe
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir || os.Getuid() == 0 || os.Getuid() != os.Geteuid() {
		return unsafe
	}
	for path := dir; ; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 ||
			info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
			return unsafe
		}
		if path == home {
			return nil
		}
	}
}
