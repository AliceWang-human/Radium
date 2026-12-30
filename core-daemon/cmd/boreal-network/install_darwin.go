//go:build darwin && mac_release

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/macnet"
	"github.com/hacrubin/hacbox/core-daemon/internal/sysproxy"
	"golang.org/x/sys/unix"
)

const (
	plist    = "/Library/LaunchDaemons/" + macnet.Label + ".plist"
	stateDir = "/private/var/db/" + macnet.Label
	toolMode = os.ModeSetuid | 0750
	adminGID = macnet.AdminGID
)

func principal(uid, hash string) (uint32, error) {
	n, e := strconv.ParseUint(uid, 10, 32)
	b, err := hex.DecodeString(hash)
	if e != nil || err != nil || len(b) != 20 || n == 0 || n > 2147483647 || strconv.FormatUint(n, 10) != uid {
		return 0, macnet.ErrUnavailable
	}
	return uint32(n), nil
}

// A root-private lock serializes replacement with every live network lease.
// A newer client cannot boot out a service in use by an older build.
func lockService() (*os.File, error) {
	f, err := os.OpenFile(stateDir+"/network.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		return nil, macnet.ErrBusy
	}
	return f, nil
}

func secureDir(path string, private bool) error {
	mode := os.FileMode(0755)
	if private {
		mode = 0700
	}
	if err := os.Mkdir(path, mode); err == nil {
		// The installer uses umask 077. Only adjust a directory we created.
		return os.Chmod(path, mode)
	} else if !os.IsExist(err) {
		return err
	}
	return checkSecureDir(path, private)
}

func checkSecureDir(path string, private bool) error {
	st, err := os.Lstat(path)
	if err != nil || !st.IsDir() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 || private && st.Mode().Perm() != 0700 {
		return macnet.ErrUnavailable
	}
	return nil
}

// job is a fingerprint for legacy installations only. New grants never
// create, register or restart a launch daemon.
func job(uid uint32, hash string) []byte {
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>ProgramArguments</key><array>
<string>%s</string><string>serve</string><string>%d</string><string>%s</string>
</array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>ProcessType</key><string>Background</string>
<key>ThrottleInterval</key><integer>3</integer>
</dict></plist>
`, macnet.Label, macnet.Tool, uid, hash))
}

func legacyJob(data []byte, owner uint32) bool {
	prefix, suffix, ok := bytes.Cut(job(owner, "#"), []byte("#"))
	if !ok || len(data) != len(prefix)+40+len(suffix) || !bytes.HasPrefix(data, prefix) || !bytes.HasSuffix(data, suffix) {
		return false
	}
	_, err := hex.DecodeString(string(data[len(prefix) : len(prefix)+40]))
	return err == nil
}

func launchctl(action string) error {
	if action != "print" && action != "bootout" {
		return macnet.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/launchctl", action, "system/"+macnet.Label)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/root"}
	return cmd.Run()
}

func stopLegacy() error {
	return stopLegacyJob(launchctl, waitForShutdown)
}

func stopLegacyJob(ctl func(string) error, wait func() error) error {
	if err := ctl("print"); err != nil {
		// An administrator may have already booted the job out. Do not
		// mistake a launchctl timeout or permission error for a missing job.
		var exit interface{ ExitCode() int }
		if !errors.As(err, &exit) || exit.ExitCode() != 113 {
			return err
		}
	} else if err := ctl("bootout"); err != nil {
		return err
	}
	return wait()
}

func waitForShutdown() error {
	// The previous daemon unlinks its listener during SIGTERM handling.
	for range 100 {
		if _, err := os.Lstat(macnet.Socket); os.IsNotExist(err) {
			return nil
		} else if err != nil {
			return err
		}
		time.Sleep(25 * time.Millisecond)
	}
	return macnet.ErrBusy
}

func replace(path string, data []byte, mode os.FileMode) error {
	if (path != macnet.Tool || mode != toolMode) && ((path != macnet.GrantPath && path != plist) || mode != 0644) {
		return macnet.ErrUnavailable
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".boreal-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil && path == macnet.Tool {
		// chown can clear setuid. Apply the final mode only afterwards.
		err = f.Chown(0, adminGID)
	}
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil && path == macnet.Tool {
		info, statErr := f.Stat()
		if statErr != nil || info.Mode() != toolMode || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Sys().(*syscall.Stat_t).Gid != adminGID {
			err = macnet.ErrUnavailable
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func previous(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Size() > 64<<20 {
		return nil, macnet.ErrUnavailable
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(st, info) || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, macnet.ErrUnavailable
	}
	data, err := io.ReadAll(io.LimitReader(f, st.Size()+1))
	if err != nil || int64(len(data)) != st.Size() || len(data) == 0 {
		return nil, macnet.ErrUnavailable
	}
	return data, nil
}

// Use the same lock as every live network lease. The admin prompt can
// outlive a connection attempt, so check for pending recovery under lock.
type grantOps struct {
	lock    func() (*os.File, error)
	pending func(string) (bool, error)
	restore func(string, uint32) error
	read    func(string) ([]byte, error)
	stop    func() error
	write   func(string, []byte, os.FileMode) error
	remove  func(string) error
}

func systemOps() grantOps {
	return grantOps{
		lock: lockService, pending: sysproxy.PendingRecovery, read: previous,
		restore: sysproxy.RecoverForUpgrade,
		stop:    stopLegacy, write: replace, remove: os.Remove,
	}
}

func stagedHelper() (string, error) {
	exe, err := os.Executable()
	if err != nil || exe == macnet.Tool || checkSecureDir(filepath.Dir(exe), true) != nil {
		return "", macnet.ErrUnavailable
	}
	for _, dir := range []string{filepath.Dir(macnet.Tool), filepath.Dir(plist)} {
		if err := checkSecureDir(dir, false); err != nil {
			return "", err
		}
	}
	return exe, nil
}

func install(owner uint32, hash string) error {
	if err := secureDir(filepath.Dir(macnet.Tool), false); err != nil {
		return err
	}
	exe, err := stagedHelper()
	if err != nil {
		return err
	}
	return updateGrant(owner, hash, exe, false, systemOps())
}

func updateGrant(owner uint32, hash, exe string, revoke bool, ops grantOps) error {
	lease, err := ops.lock()
	if err != nil {
		return err
	}
	defer lease.Close()
	pending, err := ops.pending(stateDir)
	if err != nil || pending && revoke {
		return macnet.ErrPending
	}
	binary, err := ops.read(exe)
	if err != nil || len(binary) == 0 {
		return macnet.ErrUnavailable
	}
	old, err := ops.read(macnet.Tool)
	if err != nil {
		return macnet.ErrUnavailable
	}
	prior, err := ops.read(plist)
	if err != nil {
		return macnet.ErrUnavailable
	}
	grant, err := ops.read(macnet.GrantPath)
	if err != nil {
		return macnet.ErrUnavailable
	}

	if pending && grant == nil {
		return macnet.ErrPending
	}
	// Do not claim a foreign, mismatched or partial installation.
	switch {
	case grant != nil:
		g, err := macnet.ParseGrant(grant)
		if err != nil || prior != nil || len(old) == 0 || g.UID != owner || !bytes.Equal(grant, macnet.EncodeGrant(owner, g.CoreHash, old)) {
			return macnet.ErrUnavailable
		}
		// Only the same, verified installation may finish an interrupted
		// disconnect. The service lock excludes both old and new sessions.
		if pending && ops.restore(stateDir, g.UID) != nil {
			return macnet.ErrPending
		}
		if revoke {
			if g.CoreHash != hash || !bytes.Equal(old, binary) {
				return macnet.ErrUnavailable
			}
			return removeGrant(grant, ops)
		}
	case revoke:
		return macnet.ErrUnavailable
	case prior != nil:
		if len(old) == 0 || !legacyJob(prior, owner) {
			return macnet.ErrUnavailable
		}
		if err := ops.stop(); err != nil {
			return err
		}
	case old != nil:
		return macnet.ErrUnavailable
	}

	// Publish permissions last. The installed executable is never modified
	// in place or promoted to setuid during rollback. Its digest must match
	// the grant before a network lease is accepted.
	next := macnet.EncodeGrant(owner, hash, binary)
	if err := ops.write(macnet.GrantPath, next, 0644); err != nil {
		return err
	}
	undoGrant := func() error {
		if grant == nil {
			return ops.remove(macnet.GrantPath)
		}
		return ops.write(macnet.GrantPath, grant, 0644)
	}
	if prior != nil {
		if err := ops.remove(plist); err != nil {
			return errors.Join(err, undoGrant())
		}
	}
	if err := ops.write(macnet.Tool, binary, toolMode); err != nil {
		if prior != nil {
			err = errors.Join(err, ops.write(plist, prior, 0644))
		}
		return errors.Join(err, undoGrant())
	}
	return nil
}
