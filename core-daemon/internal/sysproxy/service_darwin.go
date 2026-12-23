//go:build darwin && mac_release

package sysproxy

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/hacrubin/hacbox/core-daemon/internal/macidentity"
)

const (
	macLockName    = "boreal-mac-proxy.lock"
	macJournalName = "boreal-mac-proxy-v1.json"
)

// ServiceProxy runs only in the installed network service. Its caller supplies
// a fixed, private directory, never a path or a recovery record from IPC.
type ServiceProxy struct {
	mu      sync.Mutex
	owner   macOwner
	retry   bool
	inspect func() (macPreferences, error)
}

func NewServiceProxy(dir string) (*ServiceProxy, error) {
	if os.Geteuid() != 0 || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, errors.New("system proxy requires the root network service and its private directory")
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 || info.Mode().Perm() != 0700 {
		return nil, errors.New("unsafe network service proxy directory")
	}
	// A restarted helper may find the core's listener still alive. Only the
	// service owns this journal. The exclusive lease and matching endpoints
	// establish ownership independently of who now has the loopback port.
	return &ServiceProxy{inspect: inspectMacPreferences, owner: macOwner{
		dir: dir, open: openMacPreferences, ready: CheckMixedListener,
	}}, nil
}

// CheckTunnel only reads settings. Check before allocating a device and again
// before publishing routes and DNS, since the client can pause between calls.
func (s *ServiceProxy) CheckTunnel() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retry || s.owner.owned != nil || s.owner.retired != nil || s.inspect == nil {
		return ErrProxyRecoveryDeferred
	}
	prefs, err := s.inspect()
	if err != nil {
		return err
	}
	defer prefs.Close()
	live, ok := prefs.(appliedPreferences)
	if !ok {
		return ErrProxyRecoveryDeferred
	}
	primary, err := live.primaryServices()
	if err != nil || len(primary) == 0 {
		return ErrProxyRecoveryDeferred
	}
	services, err := prefs.Snapshot()
	if err != nil {
		return err
	}
	for id := range primary {
		if svc, ok := services[id]; !ok || !svc.Enabled || svc.Proxy.protected() {
			return ErrProxyChanged
		}
	}
	if current, err := live.primaryServices(); err != nil || !maps.Equal(primary, current) ||
		!live.canActivate(slices.Collect(maps.Keys(primary))...) {
		return ErrProxyChanged
	}
	return nil
}

// Separate an already detached listener from unfinished disk housekeeping.
func (s *ServiceProxy) CleanupPending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.owner.retired != nil
}

func validateProxyRequest(port int, bypass []string) error {
	if port < 1024 || port > 65535 {
		return errors.New("system proxy requires a local mixed listener")
	}
	if len(bypass) > len(DefaultBypassDomains)+maxCustomBypassEntries {
		return errors.New("too many system proxy exceptions")
	}
	for _, entry := range bypass {
		if len(entry) > 1024 || !utf8.ValidString(entry) || strings.IndexFunc(entry, unicode.IsControl) >= 0 {
			return errors.New("invalid system proxy exception")
		}
	}
	return nil
}

func (s *ServiceProxy) Enable(port int, bypass []string) error {
	if err := validateProxyRequest(port, bypass); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.owner.enable(port, bypass)
	if err != nil && s.owner.owned != nil && s.owner.verifyAfterWrite {
		// Only a new read transaction can distinguish a refused first commit,
		// a persisted but unapplied commit and a later third-party edit.
		rollback := s.owner.disable()
		s.retry = rollback != nil
		return errors.Join(err, rollback)
	}
	s.retry = err != nil && s.owner.owned != nil
	return err
}

func (s *ServiceProxy) Disable() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.disableLocked()
	s.retry = err != nil
	return err
}

// A busy preferences writer is not proof that the system still uses our
// listener. Permit an already-complete handoff only after a separate read of
// the persistent, global, scoped and per-service settings, bracketed by the
// same OS generation. No Commit or Apply is issued from this fallback.
func (s *ServiceProxy) disableLocked() error {
	m := &s.owner
	err := m.disable()
	if err == nil || m.owned == nil || m.lease == nil || s.inspect == nil {
		return err
	}
	prefs, readErr := s.inspect()
	if readErr != nil {
		return err
	}
	defer prefs.Close()
	proof, ok := prefs.(interface {
		appliedPreferences
		generationReader
	})
	if !ok {
		return err
	}
	gen, readErr := proof.generation()
	if readErr != nil || gen == "" || !proof.verifyTarget(m.owned.Before, m.owned.Port, false) {
		return err
	}
	if after, readErr := proof.generation(); readErr != nil || gen != after {
		return err
	}
	if cleanup := m.retire(m.owned); cleanup != nil && !errors.Is(cleanup, ErrDetachedCleanup) {
		return cleanup
	}
	m.active = false
	m.release()
	return nil
}

// Recover also retries a failed restore after the previous client left.
// Never displace a live lease for which no restore was requested.
func (s *ServiceProxy) Recover() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retry {
		if err := s.disableLocked(); err != nil {
			return err
		}
		s.retry = false
	}
	return s.owner.recover(context.Background())
}

type livePreferences struct{ *nativePreferences }

var _ appliedPreferences = (*livePreferences)(nil)

// A socket can stay open after macOS or another application switches proxies.
// A health probe must never take the writer lock, apply, or recover anything.
func (s *ServiceProxy) Healthy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retry || s.owner.retired != nil {
		return false
	}
	j := s.owner.owned
	if j == nil {
		return true
	}
	if !s.owner.active {
		return false
	}
	a, err := loadPreferencesAPI()
	if err != nil {
		return false
	}
	reader := &livePreferences{&nativePreferences{preferencesAPI: a, readOnly: true}}
	return reader.verifyTarget(j.Before, j.Port, true)
}

// Check the currently applied proxy settings without modifying them.
// A single dynamic-store snapshot must include the global result and every
// original service. Missing values cannot distinguish an inactive service from
// an incomplete update, so keep the journal in that case.
func (tx *livePreferences) proxiesDisabled(before map[string]macProxy) bool {
	keys := tx.CFArrayCreateMutable(0, 0, tx.ArrayCallbacks)
	if keys == 0 {
		return false
	}
	defer tx.CFRelease(keys)
	add := func(s string) bool {
		k := tx.newString(s)
		if k == 0 {
			return false
		}
		tx.CFArrayAppendValue(keys, k)
		tx.CFRelease(k)
		return true
	}
	if !add("State:/Network/Global/Proxies") {
		return false
	}
	for id := range before {
		if !add("Setup:/Network/Service/" + id + "/Proxies") {
			return false
		}
	}
	values := tx.SCDynamicStoreCopyMultiple(0, keys, 0)
	if values == 0 {
		return false
	}
	defer tx.CFRelease(values)
	for i := range len(before) + 1 {
		value := tx.CFDictionaryGetValue(values, tx.CFArrayGetValueAtIndex(keys, i))
		if value == 0 || tx.CFGetTypeID(value) != tx.CFDictionaryGetTypeID() {
			return false
		}
		proxy, err := tx.readProxy(value)
		if err != nil || proxy.protected() {
			return false
		}
	}
	return true
}

func openMacPreferences() (macPreferences, error) {
	a, err := loadPreferencesAPI()
	if err != nil {
		return nil, err
	}
	return a.openSystemPreferences(true)
}

func inspectMacPreferences() (macPreferences, error) {
	a, err := loadPreferencesAPI()
	if err != nil {
		return nil, err
	}
	return a.openSystemPreferences(false)
}

func (a *preferencesAPI) openSystemPreferences(writer bool) (*livePreferences, error) {
	name := a.newString(macidentity.ProductName)
	if name == 0 {
		return nil, errors.New("allocate macOS preferences name")
	}
	defer a.CFRelease(name)
	ref := a.SCPreferencesCreate(0, name, 0)
	if ref == 0 {
		return nil, errors.New("cannot open macOS network preferences")
	}
	if writer && !a.SCPreferencesLock(ref, false) {
		a.CFRelease(ref)
		return nil, errors.New("cannot lock macOS network preferences (busy or permission denied)")
	}
	return &livePreferences{&nativePreferences{
		preferencesAPI: a, prefs: ref, readOnly: !writer, protocols: make(map[string]uintptr),
	}}, nil
}

// SCPreferencesApplyChanges applies global preferences, not just proxies.
// Guard a retry with the OS generation as well as our projected proxy state.
// A signature represents the instant of session creation. Read through a
// fresh, read-only session while the original writer still holds the lock.
func (tx *livePreferences) generation() (string, error) {
	name := tx.newString(macidentity.ProductName)
	if name == 0 {
		return "", errors.New("allocate macOS preferences name")
	}
	defer tx.CFRelease(name)
	ref := tx.SCPreferencesCreate(0, name, 0)
	if ref == 0 {
		return "", errors.New("cannot verify macOS preferences")
	}
	defer tx.CFRelease(ref)
	sig := tx.SCPreferencesGetSignature(ref)
	if sig == 0 {
		return "", errors.New("macOS preferences signature unavailable")
	}
	n := tx.CFDataGetLength(sig)
	if n < 1 || n > 4096 {
		return "", errors.New("invalid macOS preferences signature")
	}
	data := make([]byte, n)
	tx.CFDataGetBytes(sig, cfByteRange{0, n}, data)
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}
