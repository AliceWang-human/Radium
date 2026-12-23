//go:build darwin && !ios

package keychain

import (
	"bytes"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"
	"unsafe"

	"github.com/ebitengine/purego"
)

// Resolve the symbols, but never invoke any real Keychain operation in tests.
func TestMacKeychainSymbols(t *testing.T) {
	a, err := loadSecurity()
	if err != nil || a.open == nil || a.status == nil || a.find == nil ||
		a.add == nil || a.free == nil || a.release == nil {
		t.Fatal("cannot bind Security.framework and CoreFoundation")
	}
}

const mockRef uintptr = 123

func mockStore(t *testing.T) (*Store, *securityAPI) {
	t.Helper()
	var active bool
	a := &securityAPI{
		open: func(path string, ref *uintptr) int32 {
			if active || path != "fixture" {
				t.Fatal("unexpected keychain open")
			}
			active = true
			*ref = mockRef
			return 0
		},
		status: func(ref uintptr, flags *uint32) int32 {
			if !active || ref != mockRef {
				t.Fatal("unexpected keychain status query")
			}
			*flags = unlocked | readPerm | writePerm
			return 0
		},
		release: func(ref uintptr) {
			if !active || ref != mockRef {
				t.Fatal("unexpected keychain release")
			}
			active = false
		},
	}
	t.Cleanup(func() {
		if active {
			t.Error("leaked keychain reference")
		}
	})
	s := &Store{
		service: "fixture.lab", account: "master",
		login: func() (string, error) { return "fixture", nil },
		api:   func() (*securityAPI, error) { return a, nil },
	}
	return s, a
}

// Exercise the two eight-argument C calls via purego trampolines. These point
// only to test functions and map-backed data, never to Security.framework.
func TestMacKeychainBinaryRoundTrip(t *testing.T) {
	lab, a := mockStore(t)
	release := *lab
	release.service = "fixture.release"
	other := *lab
	other.account = "other"
	items := map[[2]string][]byte{}
	var buffer []byte
	id := func(ns uint32, service *byte, na uint32, account *byte) [2]string {
		return [2]string{string(unsafe.Slice(service, ns)), string(unsafe.Slice(account, na))}
	}
	purego.RegisterFunc(&a.add, purego.NewCallback(func(ref uintptr, ns uint32, service *byte, na uint32, account *byte, size uint32, data *byte, item uintptr) int32 {
		if ref != mockRef || item != 0 || size != keySize {
			return -50
		}
		name := id(ns, service, na, account)
		if _, ok := items[name]; ok {
			return duplicateItem
		}
		items[name] = bytes.Clone(unsafe.Slice(data, size))
		return 0
	}))
	purego.RegisterFunc(&a.find, purego.NewCallback(func(ref uintptr, ns uint32, service *byte, na uint32, account *byte, size *uint32, out **byte, item uintptr) int32 {
		if ref != mockRef || item != 0 || buffer != nil {
			return -50
		}
		stored, ok := items[id(ns, service, na, account)]
		if !ok {
			return itemNotFound
		}
		buffer = bytes.Clone(stored)
		*size, *out = uint32(len(buffer)), &buffer[0]
		return 0
	}))
	a.free = func(attrs uintptr, ptr *byte) int32 {
		if attrs != 0 || ptr != &buffer[0] || !bytes.Equal(buffer, make([]byte, keySize)) {
			t.Fatal("returned native buffer was not cleared before release")
		}
		buffer = nil
		return 0
	}
	for i, s := range []*Store{lab, &release, &other} {
		if key, err := s.Load(); key != nil || !errors.Is(err, ErrNotFound) {
			t.Fatalf("crossed service or account boundary: %v", err)
		}
		want := bytes.Repeat([]byte{0, byte(i + 1), 0xff, 0x7f}, 8)
		if err := s.Create(want); err != nil || !bytes.Equal(items[[2]string{s.service, s.account}], want) {
			t.Fatalf("binary add failed: %v", err)
		}
		if err := s.Create(make([]byte, keySize)); !errors.Is(err, ErrDuplicate) {
			t.Fatalf("duplicate add returned %v", err)
		}
		for range 2 {
			got, err := s.Load()
			if err != nil || !bytes.Equal(got, want) || buffer != nil {
				t.Fatalf("binary load failed: %v", err)
			}
			clear(got)
		}
	}
}

func TestMacKeychainRefusesInvalidInput(t *testing.T) {
	for _, name := range []string{"", "bad\x00suffix"} {
		for _, s := range []*Store{{service: name, account: "ok"}, {service: "ok", account: name}} {
			if got, err := s.Load(); got != nil || !errors.Is(err, ErrUnavailable) {
				t.Fatal("accepted an invalid name on read")
			}
			if !errors.Is(s.Create(make([]byte, keySize)), ErrUnavailable) {
				t.Fatal("accepted an invalid name on add")
			}
		}
	}
	s := &Store{service: "service", account: "account"}
	for _, n := range []int{0, 1, 31, 33} {
		if !errors.Is(s.Create(make([]byte, n)), ErrUnavailable) {
			t.Fatalf("accepted %d-byte master key", n)
		}
	}
}

func TestMacKeychainUnavailable(t *testing.T) {
	for _, tc := range []string{"path", "symbols", "open", "null", "status", "locked", "no-permission", "denied"} {
		t.Run(tc, func(t *testing.T) {
			s, a := mockStore(t)
			switch tc {
			case "path":
				s.login = func() (string, error) { return "", os.ErrNotExist }
			case "symbols":
				s.api = func() (*securityAPI, error) { return nil, os.ErrNotExist }
			case "open":
				a.open = func(string, *uintptr) int32 { return itemNotFound }
			case "null":
				a.open = func(string, *uintptr) int32 { return 0 }
			case "status", "locked", "no-permission":
				a.status = func(_ uintptr, flags *uint32) int32 {
					switch tc {
					case "status":
						return itemNotFound
					case "locked":
						*flags = readPerm | writePerm
					case "no-permission":
						*flags = unlocked
					}
					return 0
				}
			case "denied":
				a.find = func(uintptr, uint32, string, uint32, string, *uint32, **byte, uintptr) int32 { return -25293 }
				a.add = func(uintptr, uint32, string, uint32, string, uint32, []byte, uintptr) int32 { return -25293 }
			}
			if got, err := s.Load(); got != nil || !errors.Is(err, ErrUnavailable) {
				t.Fatalf("unsafe load result: %v", err)
			}
			if err := s.Create(make([]byte, keySize)); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("unsafe add result: %v", err)
			}
		})
	}
}

func TestMacKeychainMalformedItem(t *testing.T) {
	for _, tc := range []string{"nil", "short", "long", "empty", "inconsistent", "release-failed"} {
		t.Run(tc, func(t *testing.T) {
			s, a := mockStore(t)
			var buffer [keySize + 1]byte
			freed := false
			a.find = func(_ uintptr, _ uint32, _ string, _ uint32, _ string, n *uint32, p **byte, _ uintptr) int32 {
				*n, *p = keySize, &buffer[0]
				switch tc {
				case "nil":
					*p = nil
				case "short":
					*n = keySize - 1
				case "long":
					*n = keySize + 1
				case "empty":
					*n = 0
				case "inconsistent":
					return itemNotFound
				}
				return 0
			}
			a.free = func(_ uintptr, data *byte) int32 {
				if freed || data != &buffer[0] {
					t.Fatal("unexpected native buffer release")
				}
				freed = true
				if tc == "release-failed" {
					return -50
				}
				return 0
			}
			if got, err := s.Load(); got != nil || !errors.Is(err, ErrUnavailable) || freed != (tc != "nil") {
				t.Fatalf("malformed item handling failed: %v", err)
			}
		})
	}
}

// Only synthetic account records and ordinary scratch files are inspected.
func TestMacKeychainLoginPath(t *testing.T) {
	home := t.TempDir()
	uid := os.Getuid()
	acct := &user.User{Uid: strconv.Itoa(uid), HomeDir: home}
	reject := func(subject *user.User, real, effective int, env string) {
		t.Helper()
		if path, err := checkedLoginPath(subject, real, effective, env); path != "" || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("accepted unsafe login keychain path: %v", err)
		}
	}
	dir := filepath.Join(home, "Library", "Keychains")
	path := filepath.Join(dir, "login.keychain-db")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	reject(acct, uid, uid, home) // missing file
	if err := os.WriteFile(path, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	reject(&user.User{Uid: "0", HomeDir: home}, 0, 0, home)
	if uid == 0 {
		t.Skip("remaining checks require unprivileged fixture ownership")
	}
	if got, err := checkedLoginPath(acct, uid, uid, home); err != nil || got != path {
		t.Fatalf("rejected normal fixture: %v", err)
	}
	reject(acct, uid, 0, home)
	reject(acct, uid, uid, t.TempDir())
	reject(&user.User{Uid: strconv.Itoa(uid + 1), HomeDir: home}, uid, uid, home)
	reject(&user.User{Uid: strconv.Itoa(uid + 1), HomeDir: home}, uid+1, uid+1, home)
	if err := os.Chmod(path, 0620); err != nil {
		t.Fatal(err)
	}
	reject(acct, uid, uid, home)
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".fixture"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".fixture", path); err != nil {
		t.Fatal(err)
	}
	reject(acct, uid, uid, home)
}
