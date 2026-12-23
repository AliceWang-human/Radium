package main

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// Hold the lease across key migration and for the lifetime
// of the writer, including a detached background server. Helpers exit earlier.
func lockMacState(dir string) (func(), error) {
	unsafe := errors.New("mac_state_write_failed")
	if os.Getuid() == 0 || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return nil, unsafe
	}
	if os.MkdirAll(dir, 0700) != nil {
		return nil, unsafe
	}
	parent, err := os.Lstat(dir)
	if err != nil || !parent.IsDir() || parent.Mode().Perm()&0022 != 0 || parent.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return nil, unsafe
	}
	f, err := os.OpenFile(filepath.Join(dir, ".boreal-state.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, unsafe
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		f.Close()
		return nil, unsafe
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, errors.New("mac_state_busy")
	}
	return func() { _ = f.Close() }, nil
}
