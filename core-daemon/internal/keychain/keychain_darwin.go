//go:build darwin && !ios

package keychain

import (
	"bytes"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	keySize = 32

	// SecBase.h and SecKeychain.h
	duplicateItem = -25299
	itemNotFound  = -25300
	unlocked      = 1
	readPerm      = 2
	writePerm     = 4
)

// Use the macOS file-based Keychain API to scope both operations to a single
// local keychain, including in ad-hoc builds without access-group entitlements.
// Leave user interaction and Apple's default item ACL intact.
type securityAPI struct {
	open    func(string, *uintptr) int32
	status  func(uintptr, *uint32) int32
	find    func(uintptr, uint32, string, uint32, string, *uint32, **byte, uintptr) int32
	add     func(uintptr, uint32, string, uint32, string, uint32, []byte, uintptr) int32
	free    func(uintptr, *byte) int32
	release func(uintptr)
}

// Bind lazily. Missing SDK symbols must fail closed instead of panicking.
var loadSecurity = sync.OnceValues(func() (*securityAPI, error) {
	sec, err := purego.Dlopen("/System/Library/Frameworks/Security.framework/Security", purego.RTLD_NOW)
	if err != nil {
		return nil, ErrUnavailable
	}
	cf, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW)
	if err != nil {
		return nil, ErrUnavailable
	}
	a := new(securityAPI)
	for _, f := range []struct {
		lib  uintptr
		name string
		out  any
	}{
		{sec, "SecKeychainOpen", &a.open},
		{sec, "SecKeychainGetStatus", &a.status},
		{sec, "SecKeychainFindGenericPassword", &a.find},
		{sec, "SecKeychainAddGenericPassword", &a.add},
		{sec, "SecKeychainItemFreeContent", &a.free},
		{cf, "CFRelease", &a.release},
	} {
		addr, err := purego.Dlsym(f.lib, f.name)
		if err != nil || addr == 0 {
			return nil, ErrUnavailable
		}
		purego.RegisterFunc(f.out, addr)
	}
	return a, nil
})

type Store struct {
	service, account string
	login            func() (string, error)
	api              func() (*securityAPI, error)
}

// New performs no Keychain operations.
func New(service, account string) *Store {
	return &Store{service: service, account: account, login: loginPath, api: loadSecurity}
}

func loginPath() (string, error) {
	current, err := user.Current()
	if err != nil {
		return "", ErrUnavailable
	}
	return checkedLoginPath(current, os.Getuid(), os.Geteuid(), os.Getenv("HOME"))
}

// A redirected test HOME must never select a real user's credentials. Use the
// account database's home and reject symlinks or writable shared directories.
func checkedLoginPath(current *user.User, uid, euid int, home string) (string, error) {
	if uid <= 0 || uid != euid || current.Uid != strconv.Itoa(uid) ||
		home != current.HomeDir || !filepath.IsAbs(home) || home == "/" || filepath.Clean(home) != home {
		return "", ErrUnavailable
	}
	path := home
	for _, part := range []string{"", "Library", "Keychains", "login.keychain-db"} {
		path = filepath.Join(path, part)
		info, err := os.Lstat(path)
		if err != nil || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(uid) {
			return "", ErrUnavailable
		}
		if part == "login.keychain-db" {
			if !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
				return "", ErrUnavailable
			}
		} else if !info.IsDir() {
			return "", ErrUnavailable
		}
	}
	return path, nil
}

func validName(s string) bool {
	return len(s) != 0 && len(s) <= math.MaxUint32 && !strings.ContainsRune(s, 0)
}

func (s *Store) open(perm uint32) (*securityAPI, uintptr, error) {
	if s == nil || !validName(s.service) || !validName(s.account) {
		return nil, 0, ErrUnavailable
	}
	path, err := s.login()
	if err != nil || path == "" {
		return nil, 0, ErrUnavailable
	}
	api, err := s.api()
	if err != nil {
		return nil, 0, ErrUnavailable
	}
	var ref uintptr
	// A NULL keychain would use the default search list on find.
	if api.open(path, &ref) != 0 || ref == 0 {
		return nil, 0, ErrUnavailable
	}
	var status uint32
	if api.status(ref, &status) != 0 || status&(unlocked|perm) != unlocked|perm {
		api.release(ref)
		return nil, 0, ErrUnavailable
	}
	return api, ref, nil
}

// Load returns a caller-owned copy. Only a missing item in an accessible
// keychain can be treated as permission to provision a new key.
func (s *Store) Load() ([]byte, error) {
	api, ref, err := s.open(readPerm)
	if err != nil {
		return nil, err
	}
	defer api.release(ref)
	var length uint32
	var data *byte
	status := api.find(ref, uint32(len(s.service)), s.service, uint32(len(s.account)), s.account, &length, &data, 0)
	if status == itemNotFound && data == nil {
		return nil, ErrNotFound
	}
	if data == nil {
		return nil, ErrUnavailable
	}
	if status != 0 || length != keySize {
		api.free(0, data)
		return nil, ErrUnavailable
	}
	raw := unsafe.Slice(data, keySize)
	key := bytes.Clone(raw)
	clear(raw)
	if api.free(0, data) != 0 {
		clear(key)
		return nil, ErrUnavailable
	}
	return key, nil
}

// Create adds the key atomically. A racing creator never overwrites the winner.
func (s *Store) Create(key []byte) error {
	if len(key) != keySize {
		return ErrUnavailable
	}
	api, ref, err := s.open(writePerm)
	if err != nil {
		return err
	}
	defer api.release(ref)
	switch api.add(ref, uint32(len(s.service)), s.service, uint32(len(s.account)), s.account, keySize, key, 0) {
	case 0:
		return nil
	case duplicateItem:
		return ErrDuplicate
	default:
		return ErrUnavailable
	}
}
