//go:build darwin && mac_release

package sysproxy

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/macidentity"
)

// Real IPC, system preferences and network probes are forbidden here.
func init() {
	releaseProxy.alive = func() bool { return true }
	releaseProxy.set = func(int, []string) error { panic("real proxy activation disabled during tests") }
	releaseProxy.clear = func() error { panic("real proxy deactivation disabled during tests") }
	releaseProxy.ready = func(int) bool { panic("live handshake disabled during tests") }
	releaseProxy.verifyRepair = func(map[string]macProxy) error { panic("native proxy query disabled during tests") }
}

type releaseFixture struct {
	*mockPrefs
	dir          string
	service      *ServiceProxy
	revision     int
	readyCalls   int
	lostAt       int
	manualRepair bool
	reviews      int
}

func (f *releaseFixture) generation() (string, error) {
	return fmt.Sprintf("revision-%d", f.revision), nil
}
func (f *releaseFixture) Commit() error {
	if err := f.mockPrefs.Commit(); err != nil {
		return err
	}
	f.revision++
	return nil
}

func setupRelease(t *testing.T) *releaseFixture {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	_, p := macFixture(t)
	f := &releaseFixture{mockPrefs: p, dir: filepath.Join(home, "Library", "Application Support", "Boreal")}
	if err := os.MkdirAll(f.dir, 0700); err != nil {
		t.Fatal(err)
	}
	ready := func(int) bool {
		f.readyCalls++
		return f.readyCalls != f.lostAt
	}
	f.service = &ServiceProxy{owner: macOwner{
		dir:   t.TempDir(),
		open:  func() (macPreferences, error) { _, err := p.open(); return f, err },
		ready: ready,
	}}
	prevDir, prior := releaseProxy.configured, releaseProxy.profile
	set, clear, probe, verify := releaseProxy.set, releaseProxy.clear, releaseProxy.ready, releaseProxy.verifyRepair
	releaseProxy.profile = macOwner{}
	releaseProxy.set = f.service.Enable
	releaseProxy.clear = f.service.Disable
	releaseProxy.ready = ready
	releaseProxy.verifyRepair = func(before map[string]macProxy) error {
		f.reviews++
		return confirmLegacyRepair(before, f.services, func(map[string]macProxy) bool { return f.manualRepair })
	}
	t.Cleanup(func() {
		if releaseProxy.profile.lease != nil {
			releaseProxy.profile.release()
		}
		if f.service.owner.lease != nil {
			f.service.owner.release()
		}
		releaseProxy.profile, releaseProxy.configured = prior, prevDir
		releaseProxy.set, releaseProxy.clear, releaseProxy.ready, releaseProxy.verifyRepair = set, clear, probe, verify
		releaseProxy.active.Store(false)
	})
	SetDataDir(f.dir)
	return f
}

func TestMacReleaseControlledLifecycle(t *testing.T) {
	f := setupRelease(t)
	before := maps.Clone(f.services)
	if err := Clear(""); err != nil || f.opens != 0 || IsActive() {
		t.Fatal("clear opened preferences without ownership", err)
	}
	if err := Enable("127.0.0.1", 17891, []string{"host.invalid", "<local>"}, ""); err != nil {
		t.Fatal(err)
	}
	if !IsActive() || f.readyCalls != 2 || f.commits != 1 || f.applies != 1 {
		t.Fatal("missing confirmation before IPC or before commit")
	}
	if _, err := os.Stat(filepath.Join(f.dir, "mac-system-proxy-v1.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("shared the Lab recovery file")
	}
	if err := Clear(""); !errors.Is(err, ErrProxyRecoveryDeferred) {
		t.Fatal("active lease cleared", err)
	}
	if err := Enable("127.0.0.1", 17892, nil, ""); err != nil {
		t.Fatal(err)
	}
	if *f.services["wifi"].Proxy.Endpoints[0].Port != 17892 {
		t.Fatal("port switch not applied")
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			if !IsActive() {
				t.Error("active owner disappeared")
			}
			if err := Clear(""); !errors.Is(err, ErrProxyRecoveryDeferred) {
				t.Error("cleanup raced active owner", err)
			}
		})
	}
	wg.Wait()
	if err := Disable(""); err != nil {
		t.Fatal(err)
	}
	if IsActive() || !reflect.DeepEqual(before, f.services) {
		t.Fatal("did not restore exact original")
	}
	if pending, err := PendingRecovery(f.dir); pending || err != nil {
		t.Fatal("stale record after successful restore", err)
	}
	if err := Disable(""); err != nil || f.commits != 4 || f.applies != 4 {
		t.Fatal("unexpected duplicate write", err)
	}
}

func TestMacPreserveManualExceptionsOnly(t *testing.T) {
	for _, scenario := range []string{"disable", "crash-recovery"} {
		t.Run(scenario, func(t *testing.T) {
			f := setupRelease(t)
			want := maps.Clone(f.services)
			original := want["wifi"]
			original.Proxy.Bypass = append(slices.Clone(original.Proxy.Bypass), "barium-qa.invalid")
			want["wifi"] = original
			if err := f.service.Enable(17891, []string{"managed.invalid"}); err != nil {
				t.Fatal(err)
			}

			// A user replaces only the exceptions with their own list plus a
			// marker. The HTTP, HTTPS and SOCKS endpoints still belong to us.
			edited := f.services["wifi"]
			if !slices.Equal(edited.Proxy.Bypass, []string{"managed.invalid"}) {
				t.Fatal("managed exceptions were not applied")
			}
			edited.Proxy.Bypass = slices.Clone(original.Proxy.Bypass)
			f.services["wifi"] = edited
			f.revision++
			if !matchesProxyTarget(edited.Proxy, 17891, true) {
				t.Fatal("editing exceptions alone should not invalidate the listener")
			}

			if scenario == "crash-recovery" {
				// Simulate the kernel releasing the file lease. The new helper
				// must recover from the journal alone, without in-memory state.
				m := &f.service.owner
				m.release()
				f.service = &ServiceProxy{owner: macOwner{dir: m.dir, open: m.open}}
				if err := f.service.Recover(); err != nil {
					t.Fatal(err)
				}
			} else if err := f.service.Disable(); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(f.services, want) {
				t.Fatal("manual exceptions lost or other proxy settings not restored")
			}
			if pending, err := PendingRecovery(f.service.owner.dir); err != nil || pending || f.service.owner.lease != nil {
				t.Fatal("recovery left a journal or an active lease", err)
			}
		})
	}
}

func TestMacReleaseRejectsForeignProfileAndTarget(t *testing.T) {
	f := setupRelease(t)
	for _, dir := range []string{"HacBox", "Boreal Lab"} {
		other := filepath.Join(filepath.Dir(f.dir), dir)
		if err := os.Mkdir(other, 0700); err != nil {
			t.Fatal(err)
		}
		if err := RecoverStaleProxy(t.Context(), other, false); err == nil {
			t.Fatal("accepted foreign recovery directory")
		}
		SetDataDir(other)
		if err := Enable("127.0.0.1", 17890, nil, ""); err == nil {
			t.Fatal("accepted foreign owner directory")
		}
		if err := Clear(""); err == nil {
			t.Fatal("accepted foreign cleanup directory")
		}
		if entries, err := os.ReadDir(other); err != nil || len(entries) > 0 {
			t.Fatal("wrote outside Boreal profile", err)
		}
	}
	SetDataDir(f.dir)
	for _, input := range []struct {
		host string
		port int
		sid  string
	}{
		{"127.0.0.1", 1023, ""}, {"127.0.0.1", 65536, ""}, {"0.0.0.0", 17891, ""}, {"127.0.0.1", 17891, "other"},
	} {
		if err := Enable(input.host, input.port, nil, input.sid); err == nil {
			t.Fatal("unexpected target accepted")
		}
	}
	if err := os.Remove(f.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(filepath.Dir(f.dir), "HacBox"), f.dir); err != nil {
		t.Fatal(err)
	}
	if err := Enable("127.0.0.1", 17891, nil, ""); err == nil {
		t.Fatal("followed directory symlink")
	}
	if f.opens != 0 || f.readyCalls != 0 {
		t.Fatal("unexpected probe or preferences session")
	}
}

func TestMacReleaseRejectsMissingListener(t *testing.T) {
	for _, lostAt := range []int{1, 2} {
		t.Run(fmt.Sprint(lostAt), func(t *testing.T) {
			f := setupRelease(t)
			f.lostAt = lostAt
			if err := Enable("127.0.0.1", 17891, nil, ""); !errors.Is(err, errProxyUnavailable) {
				t.Fatal(err)
			}
			if pending, err := PendingRecovery(f.dir); pending || err != nil || IsActive() || f.commits != 0 || f.opens != lostAt-1 {
				t.Fatal("changed settings with dead listener")
			}
		})
	}
}

func TestMacReleaseCrashRecoveryAndGeneration(t *testing.T) {
	for _, phase := range []string{"commit", "apply"} {
		t.Run(phase, func(t *testing.T) {
			f := setupRelease(t)
			before := maps.Clone(f.services)
			if err := Enable("127.0.0.1", 17891, nil, ""); err != nil {
				t.Fatal(err)
			}
			if phase == "commit" {
				f.failCommit = 2
			} else {
				f.failApply = 2
			}
			if err := Disable(""); err == nil {
				t.Fatal("missed restore error")
			}
			m := &f.service.owner
			if m.lease == nil || m.owned == nil || !m.owned.RestorePending || !IsActive() {
				t.Fatal("failed restore lost lease or intent")
			}
			m.release()
			m.owned = nil
			m.active = false
			releaseProxy.active.Store(false) // simulate a new process without a live owner
			// An active app lease or a still-live port must not prevent the
			// restarted helper from settling its own private journal.
			f.service = &ServiceProxy{owner: macOwner{dir: m.dir, open: m.open}}
			// A non-proxy OS setting changed after the failed operation.
			f.revision++
			commits, applies := f.commits, f.applies
			if err := f.service.Recover(); !errors.Is(err, ErrProxyChanged) {
				t.Fatal("global preferences conflict missed", err)
			}
			if pending, err := PendingRecovery(m.dir); !pending || err != nil || f.commits != commits || f.applies != applies {
				t.Fatal("overwrote other macOS preferences", err)
			}
			f.revision--
			if err := f.service.Recover(); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(f.services, before) {
				t.Fatal("incomplete original restore")
			}
			if pending, err := PendingRecovery(m.dir); pending || err != nil {
				t.Fatal("left completed journal", err)
			}
		})
	}
}

func TestMacReleaseRefusesUnsafeStateFiles(t *testing.T) {
	for _, name := range []string{macJournalName, macLockName} {
		t.Run(name, func(t *testing.T) {
			f := setupRelease(t)
			foreign := filepath.Join(t.TempDir(), "foreign")
			if err := os.WriteFile(foreign, []byte("sentinel"), 0600); err != nil {
				t.Fatal(err)
			}
			bad := filepath.Join(f.dir, name)
			for _, link := range []func(string, string) error{os.Symlink, os.Link} {
				if err := link(foreign, bad); err != nil {
					t.Fatal(err)
				}
				if err := Enable("127.0.0.1", 17891, nil, ""); err == nil {
					t.Fatal("unsafe link accepted")
				}
				if err := os.Remove(bad); err != nil {
					t.Fatal(err)
				}
			}
			if raw, err := os.ReadFile(foreign); err != nil || string(raw) != "sentinel" || f.opens != 0 {
				t.Fatal("affected foreign state or opened macOS preferences")
			}
		})
	}
}

func TestMacReleasePreferencesLifecycle(t *testing.T) {
	for _, phase := range []string{"missing", "busy", "ok", "readonly"} {
		t.Run(phase, func(t *testing.T) {
			opened, locked, unlocked, closed := 0, 0, 0, 0
			a := &preferencesAPI{
				CFStringCreateWithBytes: func(_ uintptr, s string, _ int, _ uint32, _ bool) uintptr {
					// Each build's fixed name is independently pinned by the
					// macnet identity tests through its required application path.
					if s != macidentity.ProductName {
						t.Fatal("app name mismatch")
					}
					return 1
				},
				CFRelease: func(ref uintptr) {
					if ref == 3 {
						closed++
					}
				},
				SCPreferencesCreate: func(allocator, name, domain uintptr) uintptr {
					if allocator != 0 || name != 1 || domain != 0 {
						t.Fatal("unexpected preferences parameters")
					}
					opened++
					if phase == "missing" {
						return 0
					}
					if opened > 1 {
						return 4
					}
					return 3
				},
				SCPreferencesLock: func(ref uintptr, wait bool) bool {
					if ref != 3 || wait {
						t.Fatal("unexpected lock parameters")
					}
					locked++
					return phase != "busy"
				},
				SCPreferencesUnlock: func(uintptr) bool { unlocked++; return true },
				SCPreferencesGetSignature: func(ref uintptr) uintptr {
					if ref != 4 {
						t.Fatal("stale session used for generation")
					}
					return 5
				},
				CFDataGetLength: func(uintptr) int { return 2 },
				CFDataGetBytes:  func(_ uintptr, _ cfByteRange, b []byte) { copy(b, "ab") },
			}
			p, err := a.openSystemPreferences(phase != "readonly")
			if phase == "ok" || phase == "readonly" {
				if err != nil {
					t.Fatal(err)
				}
				if sig, err := p.generation(); err != nil || len(sig) != 64 {
					t.Fatal("invalid generation", err)
				}
				if phase == "readonly" && (p.Stage("wifi", macProxy{}) == nil || p.Commit() == nil || p.Apply() == nil) {
					t.Fatal("legacy inspection permitted writes")
				}
				p.Close()
				p.Close()
				if locked != unlocked || (phase == "ok" && locked != 1) || (phase == "readonly" && locked != 0) {
					t.Fatal("incorrect writer lock lifecycle")
				}
			} else if err == nil || unlocked != 0 {
				t.Fatal("accepted failed open or lock")
			}
			if phase == "missing" && closed != 0 || phase != "missing" && closed != 1 {
				t.Fatal("incorrect preferences release count")
			}
		})
	}
}

// Check the actual CFData ABI using a new temporary plist as the only
// allowable preferences domain, including for the second read-only handle.
func TestMacReleasePrivateGeneration(t *testing.T) {
	f := newOfflineFixture(t, false)
	session, err := f.open(false)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	handle := session.newString(f.path)
	if handle == 0 {
		t.Fatal("missing fixture path")
	}
	defer session.CFRelease(handle)
	create := session.SCPreferencesCreate
	session.SCPreferencesCreate = func(allocator, name, domain uintptr) uintptr {
		return create(allocator, name, handle)
	}
	p := &livePreferences{session.nativePreferences}
	first, err := p.generation()
	if err != nil || len(first) != 64 {
		t.Fatal("cannot read private generation", err)
	}
	next, err := p.generation()
	if err != nil || first != next {
		t.Fatal("different generation for unchanged file", err)
	}
	fd, err := os.OpenFile(f.path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = fd.WriteString("\n")
	if err = errors.Join(err, fd.Close()); err != nil {
		t.Fatal(err)
	}
	next, err = p.generation()
	if err != nil || first == next {
		t.Fatal("did not detect replaced global generation", err)
	}
}

func TestMacReleaseFailedDisableRetainsActiveOwnership(t *testing.T) {
	for _, phase := range []string{"open", "stage", "commit", "apply"} {
		t.Run(phase, func(t *testing.T) {
			f := setupRelease(t)
			before := maps.Clone(f.services)
			if err := Enable("127.0.0.1", 17891, nil, ""); err != nil {
				t.Fatal(err)
			}
			m := &f.service.owner
			open := m.open
			switch phase {
			case "open":
				m.open = func() (macPreferences, error) { return nil, errors.New("preferences busy") }
			case "stage":
				f.failStage = f.stages + 1
			case "commit":
				f.failCommit = f.commits + 1
			case "apply":
				f.failApply = f.applies + 1
			}
			if err := Disable(""); err == nil || !IsActive() || !m.active || m.owned == nil || m.lease == nil {
				t.Fatal("failed disable lost active ownership", err)
			}
			if pending, err := PendingRecovery(m.dir); err != nil || !pending {
				t.Fatal("failed disable lost its recovery record", err)
			}
			if err := Clear(""); !errors.Is(err, ErrProxyRecoveryDeferred) {
				t.Fatal("cleanup raced an outstanding live transaction", err)
			}
			m.open = open
			if err := Disable(""); err != nil || IsActive() || m.owned != nil || m.lease != nil || !reflect.DeepEqual(f.services, before) {
				t.Fatal("retry did not restore and release ownership", err)
			}
			if phase == "apply" && f.commits != 2 {
				t.Fatal("retried a completed commit")
			}
		})
	}
}

type repairFixture struct {
	*releaseFixture
	disabled bool
}

func (f *repairFixture) proxiesDisabled(original map[string]macProxy) bool {
	return f.disabled && len(original) == 2
}

func TestMacReleaseVerifiedExternalRepair(t *testing.T) {
	for _, phase := range []string{"commit", "apply"} {
		t.Run(phase, func(t *testing.T) {
			f := &repairFixture{releaseFixture: setupRelease(t)}
			m := &f.service.owner
			m.open = func() (macPreferences, error) { _, err := f.open(); return f, err }
			before := maps.Clone(f.services)
			if err := Enable("127.0.0.1", 17891, nil, ""); err != nil {
				t.Fatal(err)
			}
			if phase == "commit" {
				f.failCommit = 2
			} else {
				f.failApply = 2
			}
			if err := Disable(""); err == nil || !IsActive() {
				t.Fatal("restore unexpectedly completed", err)
			}
			record, err := os.ReadFile(m.journalPath())
			if err != nil {
				t.Fatal(err)
			}
			stages, commits, applies := f.stages, f.commits, f.applies
			f.revision++
			f.services = maps.Clone(before)
			requirePending := func() {
				t.Helper()
				if err := Disable(""); err == nil || !IsActive() {
					t.Fatal("unverified repair cleared the journal", err)
				}
				requireRecord(t, m.journalPath(), record)
			}
			requirePending() // Disk restored, effective proxy still unconfirmed.
			f.disabled = true
			delete(f.services, "wifi")
			requirePending()
			wifi := before["wifi"]
			wifi.Proxy.Bypass = []string{"external.invalid"}
			f.services["wifi"] = wifi
			requirePending() // Disabled endpoints with different exceptions are not an exact match.
			f.services["wifi"] = before["wifi"]
			if err := Disable(""); err != nil || IsActive() || m.lease != nil || m.owned != nil {
				t.Fatal("complete manual repair left an unrecoverable owner", err)
			}
			if pending, err := PendingRecovery(m.dir); pending || err != nil {
				t.Fatal("completed repair left a record", err)
			}
			if f.stages != stages || f.commits != commits || f.applies != applies {
				t.Fatal("replayed global settings against a changed signature")
			}
		})
	}
}

// Synthetic CoreFoundation handles only. No dynamic-store session is opened.
func TestMacReleaseDynamicStoreProof(t *testing.T) {
	for _, mode := range []string{"disabled", "missing", "malformed", "global active", "service active", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			var keys []uintptr
			names := map[uintptr]string{}
			const array, values, global, service, number uintptr = 1, 2, 3, 4, 5
			a := &preferencesAPI{
				CFRelease:              func(uintptr) {},
				CFArrayCreateMutable:   func(uintptr, int, uintptr) uintptr { return array },
				CFArrayAppendValue:     func(_, key uintptr) { keys = append(keys, key) },
				CFArrayGetValueAtIndex: func(_ uintptr, i int) uintptr { return keys[i] },
				CFStringCreateWithBytes: func(_ uintptr, name string, _ int, _ uint32, _ bool) uintptr {
					key := uintptr(len(names) + 10)
					names[key] = name
					return key
				},
				SCDynamicStoreCopyMultiple: func(session, list, patterns uintptr) uintptr {
					if session != 0 || list != array || patterns != 0 || len(keys) != 2 ||
						names[keys[0]] != "State:/Network/Global/Proxies" || names[keys[1]] != "Setup:/Network/Service/wifi/Proxies" {
						t.Fatal("read keys outside the expected set")
					}
					if mode == "unavailable" {
						return 0
					}
					return values
				},
				CFDictionaryGetTypeID: func() uintptr { return 100 },
				CFNumberGetTypeID:     func() uintptr { return 101 },
				CFGetTypeID: func(v uintptr) uintptr {
					if v == number || v == service && mode == "malformed" {
						return 101
					}
					return 100
				},
				CFNumberGetValue: func(_ uintptr, _ int, value *int64) bool { *value = 1; return true },
				CFDictionaryGetValue: func(dict, key uintptr) uintptr {
					if dict == values {
						if key == keys[0] {
							return global
						}
						if mode == "missing" {
							return 0
						}
						return service
					}
					if dict == global && mode == "global active" && names[key] == "HTTPEnable" ||
						dict == service && mode == "service active" && names[key] == "SOCKSEnable" {
						return number
					}
					return 0
				},
			}
			tx := &livePreferences{&nativePreferences{preferencesAPI: a}}
			if tx.proxiesDisabled(map[string]macProxy{"wifi": {}}) != (mode == "disabled") {
				t.Fatal("incorrect dynamic proxy state")
			}
		})
	}
}

func TestMacReleaseServiceSeparatesUserJournal(t *testing.T) {
	f := setupRelease(t)
	if os.Getuid() != 0 {
		if _, err := NewServiceProxy(f.dir); err == nil {
			t.Fatal("regular user obtained a live system proxy driver")
		}
	}
	if err := f.service.Recover(); err != nil || f.opens != 0 {
		t.Fatal("unexpected recovery without record", err)
	}
	if err := Enable("127.0.0.1", 17891, nil, ""); err != nil {
		t.Fatal(err)
	}
	if pending, err := PendingRecovery(f.dir); err != nil || pending {
		t.Fatal("service wrote a user journal", err)
	}
	m := &f.service.owner
	info, err := os.Lstat(m.journalPath())
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("missing private service journal", err)
	}
	if err := f.service.Recover(); !errors.Is(err, ErrProxyRecoveryDeferred) {
		t.Fatal("recovery displaced a live transaction", err)
	}
	path := filepath.Join(f.dir, macJournalName)
	sentinel := []byte("untrusted user file")
	if err := os.WriteFile(path, sentinel, 0600); err != nil {
		t.Fatal(err)
	}
	if err := Disable(""); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Recover(); err != nil {
		t.Fatal(err)
	}
	requireRecord(t, path, sentinel)
	if pending, err := PendingRecovery(m.dir); pending || err != nil {
		t.Fatal("service failed to remove its own stale record", err)
	}
	if err := Clear(""); err == nil || f.reviews != 0 {
		t.Fatal("legacy check accepted a malformed record or opened preferences", err)
	}
	requireRecord(t, path, sentinel)
}

func TestMacReleaseLegacyRepairNeedsSavedAndAppliedProof(t *testing.T) {
	f := setupRelease(t)
	m := macOwner{dir: f.dir}
	before := map[string]macProxy{"wifi": f.services["wifi"].Proxy, "ethernet": {}}
	j := &proxyJournal{Version: 1, Port: 17891, Before: before, RestorePending: true}
	if err := m.save(j); err != nil {
		t.Fatal(err)
	}
	record, err := os.ReadFile(m.journalPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := Enable("127.0.0.1", 17891, nil, ""); !errors.Is(err, ErrProxyRecoveryDeferred) || f.opens != 0 {
		t.Fatal("new ownership displaced a legacy journal", err)
	}
	if err := m.acquire(); err != nil {
		t.Fatal(err)
	}
	if err := Clear(""); !errors.Is(err, ErrProxyRecoveryDeferred) || f.reviews != 0 {
		t.Fatal("older live owner displaced", err)
	}
	m.release()

	wifi := f.services["wifi"]
	checkBlocked := func() {
		t.Helper()
		if err := Clear(""); !errors.Is(err, ErrProxyRecoveryDeferred) {
			t.Fatal("unsafe record retirement", err)
		}
		requireRecord(t, m.journalPath(), record)
	}
	checkBlocked() // Current saved settings alone are insufficient.
	f.manualRepair = true
	delete(f.services, "wifi")
	checkBlocked()
	f.services["wifi"] = macService{Enabled: true, Proxy: j.target()}
	checkBlocked()
	f.services["wifi"] = macService{Enabled: true, Proxy: macProxy{Automatic: true}}
	checkBlocked()
	f.services["wifi"] = macService{Enabled: true, Proxy: macProxy{Endpoints: [3]macEndpoint{{Auth: true}}}}
	checkBlocked()
	// A manual switch-off can leave the disabled endpoint's host and port.
	host := "127.0.0.1"
	wifi.Proxy.Endpoints[0].Host = &host
	f.services["wifi"] = wifi
	if err := Clear(""); err != nil {
		t.Fatal(err)
	}
	if pending, err := PendingRecovery(f.dir); pending || err != nil {
		t.Fatal("confirmed profile still blocked", err)
	}
	files, err := filepath.Glob(m.journalPath() + ".verified-*")
	if err != nil || len(files) != 1 {
		t.Fatal("expected one preserved record", err)
	}
	requireRecord(t, files[0], record)
	if f.opens != 0 || f.commits != 0 || f.applies != 0 {
		t.Fatal("legacy journal modified system preferences")
	}
}

func TestMacReleaseServiceRetryAfterDisconnect(t *testing.T) {
	f := setupRelease(t)
	before := maps.Clone(f.services)
	if err := f.service.Enable(17891, nil); err != nil {
		t.Fatal(err)
	}
	f.failApply = 2
	if err := f.service.Disable(); err == nil {
		t.Fatal("missed failed cleanup on disconnect")
	}
	if err := f.service.Recover(); err != nil {
		t.Fatal("could not retry before next client", err)
	}
	if f.service.owner.lease != nil || f.service.retry || !reflect.DeepEqual(before, f.services) || f.commits != 2 || f.applies != 3 {
		t.Fatal("recovery lost saved state or repeated a successful commit")
	}
}

func TestMacReleaseServiceRejectsInvalidRequest(t *testing.T) {
	f := setupRelease(t)
	for _, port := range []int{0, 1023, 65536} {
		if err := f.service.Enable(port, nil); err == nil {
			t.Fatal("invalid port", port)
		}
	}
	for _, entries := range [][]string{{"foo\x00bar"}, {"foo\nbar"}, {"bad\xff"}, {strings.Repeat("a", 1025)}, make([]string, len(DefaultBypassDomains)+maxCustomBypassEntries+1)} {
		if err := f.service.Enable(17891, entries); err == nil {
			t.Fatal("invalid bypass entry")
		}
	}
	if f.opens != 0 || f.readyCalls != 0 {
		t.Fatal("invalid request reached driver")
	}
}

func TestMacReleaseTransportErrorRetainsLease(t *testing.T) {
	f := setupRelease(t)
	before := maps.Clone(f.services)
	lost := errors.New("simulated lost response")
	releaseProxy.set = func(port int, bypass []string) error {
		if err := f.service.Enable(port, bypass); err != nil {
			t.Fatal(err)
		}
		return lost
	}
	releaseProxy.clear = func() error { return lost }
	if err := Enable("127.0.0.1", 17891, nil, ""); !errors.Is(err, lost) || releaseProxy.profile.lease == nil || IsActive() {
		t.Fatal("uncertain transaction did not retain cleanup lease", err)
	}
	releaseProxy.clear = f.service.Disable
	if err := Disable(""); err != nil || releaseProxy.profile.lease != nil || !reflect.DeepEqual(before, f.services) {
		t.Fatal("cleanup failed", err)
	}
}

func TestMacReleaseServiceRejectsLinkedFiles(t *testing.T) {
	for _, name := range []string{macJournalName, macLockName} {
		t.Run(name, func(t *testing.T) {
			f := setupRelease(t)
			m := macOwner{dir: f.dir}
			if err := m.save(&proxyJournal{Version: 1, Port: 17891, Before: map[string]macProxy{"wifi": {}}}); err != nil {
				t.Fatal(err)
			}
			contents, err := os.ReadFile(m.journalPath())
			if err != nil {
				t.Fatal(err)
			}
			bad := filepath.Join(f.service.owner.dir, name)
			for _, link := range []func(string, string) error{os.Link, os.Symlink} {
				if err := link(m.journalPath(), bad); err != nil {
					t.Fatal(err)
				}
				if err := f.service.Enable(17891, nil); err == nil || f.opens != 0 {
					t.Fatal("followed user-controlled link", err)
				}
				requireRecord(t, m.journalPath(), contents)
				if err := os.Remove(bad); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestMacReleaseLegacyJournalChangedDuringVerification(t *testing.T) {
	f := setupRelease(t)
	m := macOwner{dir: f.dir}
	j := &proxyJournal{Version: 1, Port: 17891, Before: map[string]macProxy{"wifi": {}}}
	if err := m.save(j); err != nil {
		t.Fatal(err)
	}
	releaseProxy.verifyRepair = func(map[string]macProxy) error {
		j.Port++
		return m.save(j)
	}
	if err := Clear(""); !errors.Is(err, ErrProxyRecoveryDeferred) {
		t.Fatal("archived a changed journal", err)
	}
	if current, err := m.readJournal(); err != nil || !reflect.DeepEqual(current, j) {
		t.Fatal("lost replacement record", err)
	}
}
