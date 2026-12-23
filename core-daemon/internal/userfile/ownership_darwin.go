package userfile

import (
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

// Recover files left by older setuid cores. The caller controls --data-dir,
// so restrict the migration to app data below a user-owned directory.
func RestoreOwnership(dataDir string) error {
	dirs := []string{"app-icons", "logs", "rulesets", "runtime", "tmp"}
	targets := make([]string, 0, len(dirs)+2)
	targets = append(targets, dirs...)
	targets = append(targets, "hacbox-traffic.json", "hacbox-state.json")
	return restorePaths(dataDir, dirs, targets)
}

// Reclaim runtime files created by sing-box (such as cache.db) or dashboard
// extraction while running setuid root so non-root runs can still open them RW.
func RestoreRuntimeOwnership(dataDir string) error {
	return restorePaths(dataDir, []string{"runtime"}, []string{"runtime"})
}

func restorePaths(dataDir string, createDirs, targets []string) error {
	uid := os.Getuid()
	if uid == os.Geteuid() {
		return nil
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return err
	}
	defer root.Close()
	base, err := root.Stat(".")
	if err != nil {
		return err
	}
	if base.Sys().(*syscall.Stat_t).Uid != uint32(uid) {
		return nil
	}

	for _, dir := range createDirs {
		if err := root.Mkdir(dir, 0o755); err != nil && !os.IsExist(err) {
			return err
		}
	}
	for _, path := range targets {
		err := fs.WalkDir(root.FS(), path, func(name string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			dashboard := name == "runtime/sb-dashboard" || strings.HasPrefix(name, "runtime/sb-dashboard/")
			if entry.IsDir() && name != path && !dashboard {
				return fs.SkipDir
			}
			// Leave unrelated files in the shared runtime directory untouched.
			if path == "runtime" && !entry.IsDir() && !dashboard && name != "runtime/cache.db" && name != "runtime/sb-dashboard.manifest" {
				return nil
			}
			if !entry.IsDir() && !entry.Type().IsRegular() {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			st := info.Sys().(*syscall.Stat_t)
			if st.Uid != 0 || !info.IsDir() && (st.Nlink != 1 || info.Mode().Perm()&0o111 != 0) {
				return nil
			}
			// A path may be replaced while walking. Change only the inode we checked.
			f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			defer f.Close()
			current, err := f.Stat()
			if err != nil || !os.SameFile(info, current) {
				return err
			}
			return f.Chown(uid, -1)
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
