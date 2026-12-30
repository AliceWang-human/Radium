//go:build darwin && mac_release && !mac_network_helper

package sysproxy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/hacrubin/hacbox/core-daemon/internal/macnet"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// Keep the pre-service user lease for compatibility with older cores. Only
// the service owns a new write-ahead record and writable SCPreferences.
var releaseProxy = struct {
	sync.Mutex
	active       atomic.Bool
	configured   string
	profile      macOwner
	ready        func(int) bool
	set          func(int, []string) error
	clear        func() error
	alive        func() bool
	verifyRepair func(map[string]macProxy) error
}{
	alive: macnet.ProxyAlive, ready: CheckMixedListener, set: macnet.SetProxy, clear: macnet.ClearProxy,
	verifyRepair: verifyLegacyRepair,
}

func SetDataDir(dir string) {
	releaseProxy.Lock()
	defer releaseProxy.Unlock()
	releaseProxy.configured = dir
}

// Do not accept a profile argument or a symlink into another edition.
func checkReleaseProfile(dir string) error {
	policy := model.DesktopNetwork()
	if policy == nil || policy.Edition != model.MacRelease || !policy.SystemProxy {
		return model.ErrLabSystemProxy
	}
	if os.Getuid() == 0 || os.Geteuid() != os.Getuid() {
		return errors.New(model.MacProductName + " requires a regular macOS user")
	}
	root, err := os.UserConfigDir()
	if err != nil || !filepath.IsAbs(dir) || dir != filepath.Join(root, model.MacDataName) {
		return errors.New("system proxy requires " + model.MacProductName + "'s application support directory")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || info.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe " + model.MacProductName + " profile directory")
	}
	return nil
}

func Enable(host string, port int, bypass []string, userSID string) error {
	if host != "127.0.0.1" || userSID != "" {
		return errors.New("system proxy requires a local mixed listener")
	}
	if err := validateProxyRequest(port, bypass); err != nil {
		return err
	}
	releaseProxy.Lock()
	defer releaseProxy.Unlock()
	m, dir := &releaseProxy.profile, releaseProxy.configured
	if err := checkReleaseProfile(dir); err != nil {
		return err
	}
	if m.lease != nil && m.dir != dir {
		return ErrProxyRecoveryDeferred
	}
	if !releaseProxy.ready(port) {
		return errProxyUnavailable
	}
	if m.lease == nil {
		m.dir = dir
		if err := m.acquire(); err != nil {
			return err
		}
		if pending, err := PendingRecovery(dir); err != nil || pending {
			m.release()
			return errors.Join(ErrProxyRecoveryDeferred, err)
		}
	}
	if err := releaseProxy.set(port, bypass); err != nil {
		// The connection can fail after a write. Keep the lease until the
		// service confirms cleanup, including a failed activation rollback.
		if cleanup := clearOwnedProxy(); cleanup != nil {
			return errors.Join(err, cleanup)
		}
		return err
	}
	releaseProxy.active.Store(true)
	return nil
}

func clearOwnedProxy() error {
	if err := releaseProxy.clear(); err != nil {
		return err
	}
	releaseProxy.active.Store(false)
	releaseProxy.profile.release()
	return nil
}

func Disable(userSID string) error {
	releaseProxy.Lock()
	defer releaseProxy.Unlock()
	if releaseProxy.profile.lease == nil {
		return nil
	}
	if userSID != "" {
		return ErrProxyRecoveryDeferred
	}
	// Even a moved or removed user profile must not prevent the owner from
	// restoring the service's transaction on its existing connection.
	return clearOwnedProxy()
}

// An out-of-process request must never disable another live core's proxy.
func Clear(userSID string) error {
	if userSID != "" {
		return ErrProxyRecoveryDeferred
	}
	return RecoverStaleProxy(context.Background(), "", false)
}

// The user profile may contain a pre-service journal. Never ask the service
// to read or replay it. Preserve a copy after confirming a manual repair.
func RecoverStaleProxy(ctx context.Context, dataDir string, _ bool) error {
	releaseProxy.Lock()
	defer releaseProxy.Unlock()
	m, dir := &releaseProxy.profile, releaseProxy.configured
	if m.lease != nil || (dataDir != "" && dataDir != dir) {
		return ErrProxyRecoveryDeferred
	}
	if err := checkReleaseProfile(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if pending, err := PendingRecovery(dir); err != nil {
		return err
	} else if !pending {
		if err := ctx.Err(); err != nil {
			return err
		}
		return macnet.RecoverOnLaunch()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	m.dir = dir
	if err := m.acquire(); err != nil {
		return err
	}
	defer m.release()
	j, err := m.readJournal()
	if err != nil || j == nil {
		return err
	}
	if err := releaseProxy.verifyRepair(j.Before); err != nil {
		return errors.Join(ErrProxyRecoveryDeferred, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// An edit or replacement during the read-only check invalidates it.
	current, err := m.readJournal()
	if err != nil || !reflect.DeepEqual(current, j) {
		return errors.Join(ErrProxyRecoveryDeferred, err)
	}
	backup, err := os.CreateTemp(dir, macJournalName+".verified-*")
	if err != nil {
		return err
	}
	if err = backup.Close(); err == nil {
		err = os.Rename(m.journalPath(), backup.Name())
	}
	if err != nil {
		_ = os.Remove(backup.Name())
	}
	return err
}

// Check both saved and applied settings. Users may have manually switched
// off the proxies while leaving dormant host/port fields or exceptions.
func verifyLegacyRepair(before map[string]macProxy) error {
	a, err := loadPreferencesAPI()
	if err != nil {
		return err
	}
	tx, err := a.openSystemPreferences(false)
	if err != nil {
		return err
	}
	defer tx.Close()
	current, err := tx.Snapshot()
	if err != nil {
		return err
	}
	return confirmLegacyRepair(before, current, tx.proxiesDisabled)
}

func confirmLegacyRepair(before map[string]macProxy, current map[string]macService, disabled func(map[string]macProxy) bool) error {
	for id := range before {
		svc, ok := current[id]
		if !ok || !svc.Enabled || svc.Proxy.protected() {
			return fmt.Errorf("%w: previous proxy is not confirmed disabled", ErrProxyChanged)
		}
	}
	if !disabled(before) {
		return fmt.Errorf("%w: macOS proxy changes not confirmed", ErrProxyChanged)
	}
	return nil
}

// Status polling peeks only at the existing lease without writing.
func IsActive() bool {
	return releaseProxy.active.Load() && releaseProxy.alive()
}

// AppliedState only reads the current dynamic store. Missing or malformed
// settings are not evidence of a handoff and never authorize a write.
func AppliedState(port int) string {
	a, err := loadPreferencesAPI()
	if err != nil {
		return ""
	}
	reader := &livePreferences{&nativePreferences{preferencesAPI: a, readOnly: true}}
	matched, protected := true, false
	if !reader.checkDynamicProxies([]string{globalProxiesKey}, func(p macProxy) bool {
		if !matchesProxyTarget(p, port, true) {
			matched = false
			protected = protected || p.protected()
		}
		return true
	}) {
		return ""
	}
	if matched {
		return "ours"
	}
	if protected {
		return "external"
	}
	return "disabled"
}
