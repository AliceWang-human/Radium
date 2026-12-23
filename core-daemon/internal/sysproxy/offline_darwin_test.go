//go:build darwin

package sysproxy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/ebitengine/purego"
)

// The services exist only inside a new plist. No hardware enumeration,
// authorization request, live listener probe, or system Apply is needed.
const offlinePlist = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CurrentSet</key><string>/Sets/local</string>
<key>Sets</key><dict>
  <key>local</key><dict><key>Network</key><dict><key>Service</key><dict>
    <key>first</key><dict><key>__LINK__</key><string>/NetworkServices/first</string></dict>
    <key>second</key><dict><key>__LINK__</key><string>/NetworkServices/second</string></dict>
    <key>disabled</key><dict><key>__LINK__</key><string>/NetworkServices/disabled</string></dict>
  </dict></dict></dict>
  <key>remote</key><dict><key>Network</key><dict><key>Service</key><dict>
    <key>other</key><dict><key>__LINK__</key><string>/NetworkServices/other</string></dict>
  </dict></dict></dict>
</dict>
<key>NetworkServices</key><dict>
  <key>first</key><dict>
    <key>Interface</key><dict><key>Type</key><string>Ethernet</string><key>DeviceName</key><string>zzoffline1</string></dict>
    <key>Proxies</key><dict>
      <key>HTTPEnable</key><integer>0</integer>
      <key>HTTPProxy</key><string>old.invalid</string><key>HTTPPort</key><integer>3128</integer>
      <key>ExceptionsList</key><array><string>*.测试.invalid</string><string>localhost</string></array>
      <key>ExcludeSimpleHostnames</key><integer>1</integer>
    </dict>
  </dict>
  <key>second</key><dict>
    <key>Interface</key><dict><key>Type</key><string>Ethernet</string><key>DeviceName</key><string>zzoffline2</string></dict>
    <key>Proxies</key><dict><key>ExceptionsList</key><array/></dict>
  </dict>
  <key>disabled</key><dict>
    <key>Interface</key><dict><key>Type</key><string>Ethernet</string><key>DeviceName</key><string>zzoffline3</string></dict>
    <key>__INACTIVE__</key><integer>1</integer>
    <key>Proxies</key><dict><key>ProxyAutoConfigEnable</key><integer>1</integer></dict>
  </dict>
  <key>other</key><dict>
    <key>Interface</key><dict><key>Type</key><string>Ethernet</string><key>DeviceName</key><string>zzoffline4</string></dict>
    <key>Proxies</key><dict><key>SOCKSUser</key><string>offline</string></dict>
  </dict>
</dict></dict></plist>`

type offlineFixture struct {
	path                      string
	nativeCommit              bool
	writes, checks, failCheck int
	busy                      bool
}

type offlineSession struct {
	*nativePreferences
	f *offlineFixture
}

var (
	errOfflinePermission = errors.New("SCPreferencesLock(private plist): kSCStatusAccessError (1003)")
	errOfflineApply      = errors.New("simulated failure after offline readback")
)

func newOfflineFixture(t *testing.T, nativeCommit bool) *offlineFixture {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "boreal-offline-*.plist")
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.WriteString(offlinePlist)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		t.Fatal(err)
	}
	return &offlineFixture{path: file.Name(), nativeCommit: nativeCommit}
}

func (f *offlineFixture) owner(t *testing.T) *macOwner {
	m := &macOwner{
		dir:  filepath.Dir(f.path),
		open: func() (macPreferences, error) { return f.open(true) },
		busy: func(context.Context, int) bool { return f.busy },
	}
	t.Cleanup(func() {
		if m.lease != nil {
			m.release()
		}
	})
	return m
}

func (f *offlineFixture) open(writer bool) (*offlineSession, error) {
	// SCPreferences treats a null ID as the system preferences and a relative
	// name as a file under the system directory. Reject both before entering C.
	info, err := os.Lstat(f.path)
	if err != nil || !info.Mode().IsRegular() || !filepath.IsAbs(f.path) ||
		!strings.HasPrefix(filepath.Base(f.path), "boreal-offline-") {
		return nil, errors.New("expected an existing private offline plist")
	}
	base, err := loadPreferencesAPI()
	if err != nil {
		return nil, err
	}
	a := *base
	a.SCPreferencesApplyChanges = nil
	label, id := a.newString("Boreal offline test"), a.newString(f.path)
	if label == 0 || id == 0 {
		return nil, errors.New("cannot allocate offline preferences ID")
	}
	defer a.CFRelease(label)
	defer a.CFRelease(id)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ref := a.SCPreferencesCreate(0, label, id)
	if ref == 0 {
		return nil, fmt.Errorf("open private plist: SCError=%d", a.SCError())
	}
	if writer && f.nativeCommit {
		if !a.SCPreferencesLock(ref, false) {
			status := a.SCError()
			a.CFRelease(ref)
			if status == 1003 {
				return nil, errOfflinePermission
			}
			return nil, fmt.Errorf("lock private plist: SCError=%d", status)
		}
	} else {
		a.SCPreferencesCommitChanges = nil
		a.SCPreferencesUnlock = func(uintptr) bool { return true }
	}
	return &offlineSession{nativePreferences: &nativePreferences{
		preferencesAPI: &a, prefs: ref, protocols: make(map[string]uintptr),
	}, f: f}, nil
}

func (s *offlineSession) Commit() error {
	var err error
	if s.f.nativeCommit {
		err = s.nativePreferences.Commit()
	} else {
		err = s.serializeFixture()
	}
	if err == nil {
		s.f.writes++
	}
	return err
}

// macOS can require privileges even to lock a user-owned private plist. Test
// native staging separately on such hosts by serializing the three fixture keys
// from the SC session. This path never claims to have tested native Commit.
func (s *offlineSession) serializeFixture() error {
	cf, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW)
	if err != nil {
		return err
	}
	defer purego.Dlclose(cf)
	sc, err := purego.Dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", purego.RTLD_NOW)
	if err != nil {
		return err
	}
	defer purego.Dlclose(sc)
	type cfRange struct{ Location, Length int }
	var get func(uintptr, uintptr) uintptr
	var encode func(uintptr, uintptr, int, int, uintptr) uintptr
	var length func(uintptr) int
	var read func(uintptr, cfRange, []byte)
	purego.RegisterLibFunc(&get, sc, "SCPreferencesGetValue")
	purego.RegisterLibFunc(&encode, cf, "CFPropertyListCreateData")
	purego.RegisterLibFunc(&length, cf, "CFDataGetLength")
	purego.RegisterLibFunc(&read, cf, "CFDataGetBytes")
	root := s.CFDictionaryCreateMutable(0, 0, s.KeyCallbacks, s.ValueCallbacks)
	if root == 0 {
		return errors.New("cannot allocate offline plist")
	}
	defer s.CFRelease(root)
	for _, name := range []string{"CurrentSet", "Sets", "NetworkServices"} {
		key := s.newString(name)
		if key == 0 {
			return errors.New("cannot allocate offline plist key")
		}
		defer s.CFRelease(key)
		value := get(s.prefs, key)
		if value == 0 {
			return fmt.Errorf("missing offline plist key %s", name)
		}
		s.CFDictionarySetValue(root, key, value)
	}
	data := encode(0, root, 100, 0, 0) // kCFPropertyListXMLFormat_v1_0
	if data == 0 {
		return errors.New("cannot serialize offline plist")
	}
	defer s.CFRelease(data)
	raw := make([]byte, length(data))
	read(data, cfRange{0, len(raw)}, raw)
	return os.WriteFile(s.f.path, raw, 0600)
}

// Never apply anything to the running OS. Read the private file through a
// second SCPreferences reference, even while the writer still holds its lock.
func (s *offlineSession) Apply() error {
	expected, err := s.Snapshot()
	if err != nil {
		return err
	}
	fresh, err := s.f.open(false)
	if err != nil {
		return err
	}
	defer fresh.Close()
	actual, err := fresh.Snapshot()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(expected, actual) {
		return errors.New("private plist does not match staged services")
	}
	s.f.checks++
	if s.f.checks == s.f.failCheck {
		return errOfflineApply
	}
	return nil
}

func (f *offlineFixture) snapshot(t *testing.T) map[string]macService {
	t.Helper()
	s, err := f.open(false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	state, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(state) != 4 || !state["first"].Enabled || !state["second"].Enabled ||
		state["disabled"].Enabled || !state["disabled"].Proxy.Automatic ||
		state["other"].Enabled || !state["other"].Proxy.Endpoints[2].Auth {
		t.Fatalf("unexpected offline service membership: %#v", state)
	}
	cfg, err := s.configuration(s.protocols["first"])
	if err != nil || cfg == 0 {
		t.Fatalf("missing first proxy dictionary: %v", err)
	}
	key := s.newString("ExcludeSimpleHostnames")
	defer s.CFRelease(key)
	value := s.CFDictionaryGetValue(cfg, key)
	var flag int64
	if value == 0 || !s.CFNumberGetValue(value, cfInt64, &flag) || flag != 1 {
		t.Fatal("lost an unrelated native proxy property")
	}
	return state
}

func (f *offlineFixture) externalChange(t *testing.T, id string, p macProxy) {
	t.Helper()
	s, err := f.open(true)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Snapshot(); err != nil {
		t.Fatal(err)
	}
	if err := s.Stage(id, p); err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestMacOfflineNativeCommit(t *testing.T) {
	s, err := newOfflineFixture(t, true).open(true)
	if errors.Is(err, errOfflinePermission) {
		t.Skipf("%v; no privilege escalation or authorization attempted", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	runOfflineCases(t, true)
}

func TestMacOfflineNativeStageWithCFSerialization(t *testing.T) {
	runOfflineCases(t, false)
}

func runOfflineCases(t *testing.T, nativeCommit bool) {
	for _, scenario := range []string{"multiple-services", "occupied", "rollback", "external-takeover", "crash-recovery"} {
		t.Run(scenario, func(t *testing.T) {
			f := newOfflineFixture(t, nativeCommit)
			m := f.owner(t)
			want := f.snapshot(t)
			target := (&proxyJournal{Port: 17890, Bypass: []string{"lab.invalid"}}).target()
			switch scenario {
			case "occupied":
				f.externalChange(t, "second", target)
				want["second"] = macService{Enabled: true, Proxy: target}
				if err := m.enable(17890, nil); !errors.Is(err, ErrProxyChanged) || f.writes != 1 || f.checks != 0 {
					t.Fatalf("existing proxy was not protected: %v", err)
				}
			case "rollback":
				f.failCheck = 1
				if err := m.enable(17890, nil); !errors.Is(err, errOfflineApply) || f.writes != 2 || f.checks != 2 {
					t.Fatalf("failed to roll back after a confirmed write: %v", err)
				}
			default:
				if err := m.enable(17890, []string{"<local>", "lab.invalid"}); err != nil {
					t.Fatal(err)
				}
				active := f.snapshot(t)
				if !reflect.DeepEqual(active["first"].Proxy, target) || !reflect.DeepEqual(active["second"].Proxy, target) ||
					f.writes != 1 || f.checks != 1 {
					t.Fatal("two active services did not change in one transaction")
				}
				if scenario == "external-takeover" {
					changed := active["first"].Proxy
					host := "third-party.invalid"
					changed.Endpoints[1].Host = &host
					changed.Bypass = []string{}
					f.externalChange(t, "first", changed)
					original := want["first"]
					original.Proxy.Endpoints[1] = changed.Endpoints[1]
					original.Proxy.Bypass = []string{}
					want["first"] = original
				}
				if scenario == "crash-recovery" {
					restart := f.owner(t)
					if err := restart.recover(t.Context()); !errors.Is(err, ErrProxyRecoveryDeferred) {
						t.Fatalf("interfered with live owner: %v", err)
					}
					m.release() // process died without a normal shutdown
					f.busy = true
					if err := restart.recover(t.Context()); !errors.Is(err, ErrProxyRecoveryDeferred) || f.writes != 1 {
						t.Fatalf("reused listener was not protected: %v", err)
					}
					f.busy, f.failCheck = false, 2
					if err := restart.recover(t.Context()); !errors.Is(err, errOfflineApply) {
						t.Fatalf("missed an interrupted restore: %v", err)
					}
					if err := restart.recover(t.Context()); err != nil || f.writes != 2 || f.checks != 3 {
						t.Fatalf("pending readback was not retried: %v", err)
					}
				} else if err := m.disable(); err != nil {
					t.Fatal(err)
				}
			}
			if got := f.snapshot(t); !reflect.DeepEqual(got, want) {
				t.Fatalf("unexpected private plist after recovery: got %#v, want %#v", got, want)
			}
			if _, err := os.Stat(m.journalPath()); !errors.Is(err, os.ErrNotExist) || m.lease != nil {
				t.Fatal("left a recovery record or lease behind")
			}
		})
	}
}
