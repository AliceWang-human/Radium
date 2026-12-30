//go:build darwin

package sysproxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Preserve absent keys separately from explicit zeroes. Usernames, passwords
// and PAC contents are never copied to the recovery file.
type macEndpoint struct {
	Enabled *int64
	Host    *string
	Port    *int64
	Auth    bool
}

type macProxy struct {
	Endpoints [3]macEndpoint // HTTP, HTTPS, SOCKS
	Bypass    []string
	Automatic bool
}

type macService struct {
	Enabled bool
	Proxy   macProxy
}

// A session holds the SystemConfiguration lock from before Snapshot until
// Close. Stage only edits that session. Commit persists all services together.
type macPreferences interface {
	Snapshot() (map[string]macService, error)
	Stage(id string, next macProxy) error
	Commit() error
	Apply() error
	Close()
}

type proxyJournal struct {
	Version        int
	Port           int
	Bypass         []string
	Before         map[string]macProxy // permanent network service ID, never display name
	RestorePending bool                // Commit may have succeeded without a subsequent Apply
	// Bind a retry to the observed proxy fields without recording other
	// applications' settings in plaintext. Older pending records lack this proof.
	RestoreFrom string `json:",omitempty"`
	RestoreTo   string `json:",omitempty"`
	// Only live SystemConfiguration transactions have a global generation.
	FromGeneration string `json:",omitempty"`
	ToGeneration   string `json:",omitempty"`
}

type generationReader interface{ generation() (string, error) }

func proxyDigest(services map[string]macService) (string, error) {
	raw, err := json.Marshal(services)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw)), nil
}

func (j *proxyJournal) target() macProxy {
	enabled, host, port := int64(1), "127.0.0.1", int64(j.Port)
	p := macProxy{Bypass: j.Bypass}
	for i := range p.Endpoints {
		p.Endpoints[i] = macEndpoint{Enabled: &enabled, Host: &host, Port: &port}
	}
	return p
}

func (p macProxy) protected() bool {
	for _, endpoint := range p.Endpoints {
		if endpoint.Auth || (endpoint.Enabled != nil && *endpoint.Enabled != 0) {
			return true
		}
	}
	return p.Automatic
}

type macOwner struct {
	dir              string
	open             func() (macPreferences, error)
	busy             func(context.Context, int) bool
	ready            func(int) bool
	lease            *os.File
	owned            *proxyJournal
	retired          *proxyJournal // verified detached, unlink only; never replay
	active           bool
	verifyAfterWrite bool
}

// PendingRecovery checks only the presence of the selected edition's own record. Never
// parse, create, lock, remove or follow a record, even if it is malformed.
// An inspection error means absence cannot be confirmed.
func PendingRecovery(dataDir string) (bool, error) {
	if !filepath.IsAbs(dataDir) {
		return true, errors.New("missing absolute Mac proxy data directory")
	}
	dir := filepath.Clean(dataDir)
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	if !info.IsDir() {
		return true, errors.New("Mac proxy data path is not a private directory")
	}
	info, err = os.Lstat(filepath.Join(dir, macJournalName))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return true, err
	}
	if !info.Mode().IsRegular() {
		return true, errors.New("unexpected Mac proxy recovery record type, record retained")
	}
	return true, nil
}

// CheckMixedListener negotiates only an unauthenticated SOCKS5 greeting.
// It sends no destination, DNS lookup or traffic outside this machine.
func CheckMixedListener(port int) bool {
	if port < 1024 || port > 65535 {
		return false
	}
	deadline := time.Now().Add(900 * time.Millisecond)
	d := net.Dialer{Deadline: deadline}
	c, err := d.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return false
	}
	defer c.Close()
	if c.SetDeadline(deadline) != nil {
		return false
	}
	if _, err = c.Write([]byte{5, 1, 0}); err != nil {
		return false
	}
	var answer [2]byte
	_, err = io.ReadFull(c, answer[:])
	return err == nil && answer == [2]byte{5, 0}
}

func listenerPresent(ctx context.Context, port int) bool {
	d := net.Dialer{Timeout: 300 * time.Millisecond}
	c, err := d.DialContext(ctx, "tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		// Only a definitive refusal is evidence that the listener is gone.
		return !errors.Is(err, syscall.ECONNREFUSED)
	}
	_ = c.Close()
	return true
}

func (m *macOwner) journalPath() string {
	return filepath.Join(m.dir, macJournalName)
}

const maxMacJournal = 2 << 20

func (m *macOwner) save(j *proxyJournal) error {
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	if len(raw) > maxMacJournal {
		return errors.New("Mac proxy recovery record too large")
	}
	// This is the writer's recovery record, not a desktop data file. The
	// setuid helper has a non-root real UID. Transferring the temporary
	// inode to that UID makes the next helper reject its own journal.
	// Check the exact descriptor against the reader's policy before
	// publishing it. Never adopt or change the owner of an existing file.
	f, err := os.CreateTemp(m.dir, "."+macJournalName+"-*")
	if err != nil {
		return err
	}
	if _, err = f.Write(raw); err == nil {
		err = checkRecordFile(f)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), m.journalPath())
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

func (m *macOwner) recordRestore(prefs macPreferences, j *proxyJournal, from, to map[string]macService) error {
	next := *j
	var err error
	if next.RestoreFrom, err = proxyDigest(from); err != nil {
		return err
	}
	if next.RestoreTo, err = proxyDigest(to); err != nil {
		return err
	}
	if live, ok := prefs.(generationReader); ok {
		if next.FromGeneration, err = live.generation(); err != nil {
			return err
		}
	}
	next.RestorePending = true
	if err := m.save(&next); err != nil {
		return err
	}
	*j = next
	return nil
}

// Publish the new generation before Apply. Even if recording it fails,
// finish the immediate restore under the writer lock. A later process must
// never re-apply global preferences without the matching persisted proof.
func (m *macOwner) commitRestore(prefs macPreferences, j *proxyJournal) error {
	if err := prefs.Commit(); err != nil {
		return err
	}
	var proofErr error
	if live, ok := prefs.(generationReader); ok {
		j.ToGeneration, proofErr = live.generation()
		if proofErr == nil {
			proofErr = m.save(j)
		}
	}
	if err := prefs.Apply(); err != nil {
		return errors.Join(err, proofErr)
	}
	return nil
}

func verifyGeneration(prefs macPreferences, want string) error {
	live, ok := prefs.(generationReader)
	if !ok {
		return nil
	}
	if want == "" {
		return fmt.Errorf("%w: missing macOS preferences generation", ErrProxyRecoveryDeferred)
	}
	got, err := live.generation()
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("%w: macOS preferences changed during restore", ErrProxyChanged)
	}
	return nil
}

func checkRecordFile(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe Mac proxy ownership file")
	}
	return nil
}

// Keep the lease through tray/core-only handoff. The kernel releases it on
// abnormal termination. An unrelated process may never clear a live owner.
func (m *macOwner) acquire() error {
	if !filepath.IsAbs(m.dir) {
		return errors.New("missing Mac proxy data directory")
	}
	f, err := os.OpenFile(filepath.Join(m.dir, macLockName), os.O_CREATE|os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	if err = checkRecordFile(f); err != nil {
		_ = f.Close()
		return err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return errors.Join(ErrProxyRecoveryDeferred, err)
	}
	m.lease = f
	return nil
}

func (m *macOwner) release() {
	_ = m.lease.Close()
	m.lease = nil
}

// Desktop transactions must check both persistent settings and the values
// used by macOS. The offline transaction fixtures do not access SystemConfiguration.
type appliedPreferences interface {
	verifyTarget(map[string]macProxy, int, bool) bool
	clearOfTarget(string, int) bool
	canActivate(...string) bool
	canRestore(*proxyJournal, map[string]macService) bool
	primaryServices() (map[string]bool, error)
}

// ErrDetachedCleanup is only emitted after the listener's release has been
// independently confirmed. It must never be used for incomplete verification.
var ErrDetachedCleanup = errors.New("detached Mac proxy journal cleanup pending")

// Network configuration propagation is asynchronous. A successful API call
// by itself cannot establish that the mixed listener is in use (or safe to stop).
func verified(prefs macPreferences, j *proxyJournal, enabled bool) bool {
	live, ok := prefs.(appliedPreferences)
	if !ok {
		return true
	}
	for attempt := 0; attempt < 8; attempt++ {
		if attempt > 0 {
			time.Sleep(60 * time.Millisecond)
		}
		if live.verifyTarget(j.Before, j.Port, enabled) {
			return true
		}
	}
	return false
}

// A disabled endpoint can retain a host/port in macOS. A different, complete
// endpoint belongs to its new owner, even if both use the same loopback host.
// Never infer a handover from the bypass list, a missing service or PAC.
func (p macProxy) detached(port int) bool {
	return !p.Automatic && p.manualDetached(port)
}

// Used only for release. PAC settings are not ours to disable.
func (p macProxy) manualDetached(port int) bool {
	for _, ep := range p.Endpoints {
		if ep.Enabled == nil || *ep.Enabled == 0 {
			continue
		}
		if *ep.Enabled != 1 || ep.Port == nil || *ep.Port <= 0 || *ep.Port > 65535 || *ep.Port == int64(port) || ep.Host == nil || strings.TrimSpace(*ep.Host) == "" {
			return false
		}
	}
	return true
}

func (m *macOwner) finishRestore(prefs macPreferences, j *proxyJournal) error {
	if !verified(prefs, j, false) {
		return ErrProxyRecoveryDeferred
	}
	if _, real := prefs.(appliedPreferences); real {
		return m.retire(j)
	}
	return m.forget()
}

// Only call after both live macOS stores confirm the listener is detached.
// Failure to unlink a journal must not keep the user's proxy running. Nobody
// may acquire a new transaction until that exact record has been retired.
func (m *macOwner) retire(j *proxyJournal) error {
	if err := m.forget(); err != nil {
		m.retired = j
		m.owned = nil
		return errors.Join(ErrDetachedCleanup, err)
	}
	return nil
}

func (m *macOwner) enable(port int, bypass []string) error {
	if port < 1024 || port > 65535 {
		return errors.New("invalid proxy port")
	}
	// A reload must settle the previous transaction before taking a snapshot.
	if err := m.disable(); err != nil {
		return err
	}
	if err := m.acquire(); err != nil {
		return err
	}
	defer func() {
		if m.owned == nil {
			m.release()
		}
	}()
	if err := m.recoverLocked(context.Background()); err != nil {
		return err
	}
	if len(bypass) == 0 {
		bypass = DefaultBypassDomains
	}
	j := &proxyJournal{Version: 1, Port: port, Before: make(map[string]macProxy)}
	for _, domain := range bypass {
		if domain != "<local>" && domain != "" {
			j.Bypass = append(j.Bypass, domain)
		}
	}
	prefs, err := m.open()
	if err != nil {
		return err
	}
	defer prefs.Close()
	current, err := prefs.Snapshot()
	if err != nil {
		return err
	}
	live, real := prefs.(appliedPreferences)
	var primary map[string]bool
	if real {
		primary, err = live.primaryServices()
		if err != nil || len(primary) == 0 {
			return ErrProxyRecoveryDeferred
		}
		if !live.canActivate(slices.Collect(maps.Keys(primary))...) {
			return ErrProxyChanged
		}
	}
	for id, svc := range current {
		if !svc.Enabled || (real && !primary[id]) {
			continue
		}
		if svc.Proxy.protected() {
			return fmt.Errorf("%w: existing proxy, automatic configuration or authentication", ErrProxyChanged)
		}
		j.Before[id] = svc.Proxy
	}
	if real && len(primary) != len(j.Before) {
		return ErrProxyRecoveryDeferred
	}
	if len(j.Before) == 0 {
		return errors.New("no eligible macOS network services")
	}
	target := j.target()
	for id := range j.Before {
		if err := prefs.Stage(id, target); err != nil {
			return err
		}
	}
	// IPC and staging can outlive the listener. Check again just before
	// the write-ahead record and single commit.
	if m.ready != nil && !m.ready(port) {
		return errProxyUnavailable
	}
	// A different client or primary network may have won the race during staging.
	if real {
		ids, readErr := live.primaryServices()
		if readErr != nil || !maps.Equal(ids, primary) || !live.canActivate(slices.Collect(maps.Keys(ids))...) {
			return ErrProxyChanged
		}
	}
	// Write ahead of the single commit, even if the process dies inside it.
	if err := m.save(j); err != nil {
		return err
	}
	m.owned = j
	m.verifyAfterWrite = real
	if real {
		// On a failure, ServiceProxy.Enable closes this transaction first, then
		// compensates from a fresh locked snapshot. Never invent a successful
		// commit that did not happen, or use this session's staged values as proof.
		if err := commitAndApply(prefs); err != nil {
			return err
		}
		if !verified(prefs, j, true) {
			return errProxyNotApplied
		}
		m.active = true
		return nil
	}
	if err := commitAndApply(prefs); err != nil {
		// The previous transaction may have committed but failed to apply.
		// Re-stage every original under the same lock, never a partial batch.
		for id, original := range j.Before {
			if rollback := prefs.Stage(id, original); rollback != nil {
				return errors.Join(err, rollback)
			}
		}
		applied := maps.Clone(current)
		for id := range j.Before {
			applied[id] = macService{Enabled: true, Proxy: target}
		}
		persistErr := m.recordRestore(prefs, j, applied, current)
		// Even with a full disk, make the best effort to undo our change.
		var rollback error
		if persistErr != nil {
			rollback = commitAndApply(prefs)
		} else {
			rollback = m.commitRestore(prefs, j)
		}
		if rollback != nil {
			return errors.Join(err, persistErr, rollback)
		}
		return errors.Join(err, persistErr, m.forget())
	}
	m.active = true
	return nil
}

func commitAndApply(p macPreferences) error {
	if err := p.Commit(); err != nil {
		return err
	}
	return p.Apply()
}

func (m *macOwner) forget() error {
	if err := os.Remove(m.journalPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	m.owned = nil
	m.retired = nil
	return nil
}

// An unrelated preferences commit invalidates an interrupted restore's
// signature. Never replay Commit/Apply in this case. We can retire the record
// only with independent proof that every original service has been repaired
// and no longer points at our listener, both on disk and in the dynamic store.
func (m *macOwner) checkExternalRepair(prefs macPreferences, j *proxyJournal, current map[string]macService, conflict error) error {
	if _, strict := prefs.(appliedPreferences); strict {
		// restore already checked both stores, including scoped overrides.
		return conflict
	}
	live, ok := prefs.(interface {
		generationReader
		proxiesDisabled(map[string]macProxy) bool
	})
	if !ok || j.FromGeneration == "" || !(errors.Is(conflict, ErrProxyChanged) || errors.Is(conflict, ErrProxyRecoveryDeferred)) {
		return conflict
	}
	for id, original := range j.Before {
		svc, present := current[id]
		if !present || !svc.Enabled || svc.Proxy.protected() || !reflect.DeepEqual(svc.Proxy, original) {
			return conflict
		}
	}
	// A failed Commit has no ToGeneration. A later manual repair must still
	// have a new, readable signature distinct from our last recorded write.
	gen, err := live.generation()
	if err != nil || gen == "" || gen == j.FromGeneration || gen == j.ToGeneration || !live.proxiesDisabled(j.Before) {
		return conflict
	}
	return m.finishRestore(prefs, j)
}

// Restore endpoints independently. E.g. another application changing HTTPS must
// not cause us to turn it off, or strand our own HTTP and SOCKS listeners.
func (m *macOwner) restore(j *proxyJournal) error {
	prefs, err := m.open()
	if err != nil {
		return err
	}
	defer prefs.Close()
	current, err := prefs.Snapshot()
	if err != nil {
		return err
	}
	live, real := prefs.(appliedPreferences)
	if real && j.RestorePending && live.verifyTarget(j.Before, j.Port, false) {
		// All managed endpoints have already gone. Never replay a stale edit.
		return m.retire(j)
	}
	if j.RestorePending {
		if j.RestoreFrom == "" || j.RestoreTo == "" || j.RestoreFrom == j.RestoreTo {
			return fmt.Errorf("%w: unverified pending Mac proxy restore, record retained", ErrProxyRecoveryDeferred)
		}
		digest, err := proxyDigest(current)
		if err != nil {
			return err
		}
		switch digest {
		case j.RestoreTo:
			// Commit succeeded. Retry Apply only for the exact recorded result.
			if err := verifyGeneration(prefs, j.ToGeneration); err != nil {
				return m.checkExternalRepair(prefs, j, current, err)
			}
			if real && !live.canRestore(j, current) {
				return ErrProxyChanged
			}
			if err := prefs.Apply(); err != nil {
				return err
			}
			return m.finishRestore(prefs, j)
		case j.RestoreFrom:
			// Commit did not persist. Reconstruct and verify the same edit below.
			if err := verifyGeneration(prefs, j.FromGeneration); err != nil {
				return err
			}
		default:
			return m.checkExternalRepair(prefs, j, current, fmt.Errorf("%w: proxy settings changed during restore, record retained", ErrProxyChanged))
		}
	}
	target := j.target()
	planned := maps.Clone(current)
	for id, original := range j.Before {
		svc, present := current[id]
		if !present {
			// Snapshot enumerates every saved service, even when unplugged.
			// A deletion also needs independent confirmation from Setup.
			if real {
				continue
			}
			return fmt.Errorf("%w: proxy service missing", ErrProxyChanged)
		}
		if svc.Proxy.Automatic && !real {
			return ErrProxyChanged
		}
		if reflect.DeepEqual(svc.Proxy, original) {
			continue
		}
		next := svc.Proxy
		owned := false
		for i, ep := range next.Endpoints {
			if reflect.DeepEqual(ep, target.Endpoints[i]) {
				owned = true
				next.Endpoints[i] = original.Endpoints[i]
			}
		}
		// A common exceptions list alone cannot establish ownership.
		if !owned {
			// An external client can replace only the visible services. Do not
			// write them back or let them strand Boreal's other network services.
			if real && svc.Proxy.manualDetached(j.Port) && (svc.Proxy.Automatic || live.clearOfTarget(id, j.Port)) {
				continue
			}
			return fmt.Errorf("%w: no matching proxy endpoints, record retained", ErrProxyChanged)
		}
		if reflect.DeepEqual(next.Bypass, target.Bypass) && (!real || !next.protected()) {
			next.Bypass = original.Bypass
		}
		svc.Proxy = next
		planned[id] = svc
	}
	if j.RestorePending {
		digest, err := proxyDigest(planned)
		if err != nil {
			return err
		}
		if digest != j.RestoreTo {
			return fmt.Errorf("%w: restore plan changed, record retained", ErrProxyChanged)
		}
	}
	if reflect.DeepEqual(planned, current) {
		return m.finishRestore(prefs, j)
	}
	// An external proxy can become effective before its persistent settings
	// reach this snapshot. Never apply a plan that would overwrite it.
	if real && !live.canRestore(j, planned) {
		return ErrProxyChanged
	}
	// Validate the entire transaction before staging any service.
	for id := range j.Before {
		if reflect.DeepEqual(current[id], planned[id]) {
			continue
		}
		if err := prefs.Stage(id, planned[id].Proxy); err != nil {
			return err
		}
	}
	if !j.RestorePending {
		if err := m.recordRestore(prefs, j, current, planned); err != nil {
			return err
		}
	}
	if err := m.commitRestore(prefs, j); err != nil {
		return err
	}
	return m.finishRestore(prefs, j)
}

func (m *macOwner) disable() error {
	if m.owned == nil {
		return nil
	}
	if err := m.restore(m.owned); err != nil && !errors.Is(err, ErrDetachedCleanup) {
		return err // keep the last successful activation, lease and retry record together
	}
	m.active = false
	m.release()
	return nil
}

func (m *macOwner) recoverLocked(ctx context.Context) error {
	if ok, err := PendingRecovery(m.dir); err != nil || !ok {
		if err == nil {
			m.retired = nil
		}
		return err
	}
	j, err := m.readJournal()
	if err != nil {
		return err
	}
	if j == nil {
		m.retired = nil
		return nil
	}
	if m.retired != nil {
		if !reflect.DeepEqual(m.retired, j) {
			return ErrProxyChanged
		}
		return m.retire(j)
	}
	if (m.busy != nil && m.busy(ctx, j.Port)) || ctx.Err() != nil {
		return ErrProxyRecoveryDeferred
	}
	return m.restore(j)
}

func (m *macOwner) readJournal() (*proxyJournal, error) {
	f, err := os.OpenFile(m.journalPath(), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := checkRecordFile(f); err != nil {
		return nil, err
	}
	return decodeJournal(f)
}

func decodeJournal(f io.Reader) (*proxyJournal, error) {
	raw, err := io.ReadAll(io.LimitReader(f, maxMacJournal+1))
	if err != nil {
		return nil, err
	}
	var j proxyJournal
	if len(raw) > maxMacJournal || json.Unmarshal(raw, &j) != nil || j.Version != 1 || len(j.Before) == 0 || j.Port < 1024 || j.Port > 65535 {
		return nil, errors.New("invalid Mac proxy recovery record")
	}
	canonical, err := json.Marshal(j)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, errors.New("noncanonical Mac proxy recovery record")
	}
	for id, original := range j.Before {
		if id == "" || original.protected() {
			return nil, errors.New("unsafe Mac proxy recovery record")
		}
	}
	return &j, nil
}

func (m *macOwner) recover(ctx context.Context) error {
	if m.lease != nil {
		return ErrProxyRecoveryDeferred
	}
	if ok, err := PendingRecovery(m.dir); err != nil || !ok && m.retired == nil {
		return err
	}
	if err := m.acquire(); err != nil {
		return err
	}
	defer m.release()
	return m.recoverLocked(ctx)
}
