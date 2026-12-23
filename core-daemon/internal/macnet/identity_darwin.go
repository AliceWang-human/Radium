//go:build darwin && mac_release

package macnet

import (
	"encoding/hex"
	"net"
	"reflect"
	"strings"
	"sync"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

// Bind to the actual process represented by the kernel's audit token. A PID
// lookup or a check of a replaceable file in /Applications is insufficient.
type signatureAPI struct {
	SecCodeCopySelf                func(uint32, *uintptr) int32
	SecCodeCopyGuestWithAttributes func(uintptr, uintptr, uint32, *uintptr) int32
	SecCodeCheckValidity           func(uintptr, uint32, uintptr) int32
	SecCodeCopySigningInformation  func(uintptr, uint32, *uintptr) int32
	CFDictionaryCreateMutable      func(uintptr, int, uintptr, uintptr) uintptr
	CFDictionarySetValue           func(uintptr, uintptr, uintptr)
	CFDictionaryGetValue           func(uintptr, uintptr) uintptr
	CFDataCreate                   func(uintptr, *[8]uint32, int) uintptr
	CFDataGetBytePtr               func(uintptr) *[20]byte
	CFDataGetLength                func(uintptr) int
	CFRelease                      func(uintptr)
	Getsockopt                     func(int32, int32, int32, *[8]uint32, *uint32) int32
	Memcpy                         func(*uintptr, uintptr, uintptr) uintptr
	Audit, Unique                  uintptr
}

var signature = sync.OnceValues(func() (*signatureAPI, error) {
	a := new(signatureAPI)
	sec, err := purego.Dlopen("/System/Library/Frameworks/Security.framework/Security", purego.RTLD_NOW)
	if err != nil {
		return nil, err
	}
	cf, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW)
	if err != nil {
		return nil, err
	}
	fields := reflect.ValueOf(a).Elem()
	for i := range fields.NumField() {
		f := fields.Field(i)
		name := fields.Type().Field(i).Name
		lib := sec
		switch {
		case strings.HasPrefix(name, "CF"):
			lib = cf
		case name == "Getsockopt" || name == "Memcpy":
			lib = purego.RTLD_DEFAULT
			name = strings.ToLower(name)
		case name == "Audit":
			name = "kSecGuestAttributeAudit"
		case name == "Unique":
			name = "kSecCodeInfoUnique"
		}
		addr, e := purego.Dlsym(lib, name)
		if e != nil {
			return nil, e
		}
		if f.Kind() == reflect.Func {
			purego.RegisterFunc(f.Addr().Interface(), addr)
		} else {
			a.Memcpy(f.Addr().Interface().(*uintptr), addr, 8)
			if f.Uint() == 0 {
				return nil, ErrUnavailable
			}
		}
	}
	return a, nil
})

func (a *signatureAPI) verifiedHash(code uintptr) (string, error) {
	if code == 0 {
		return "", ErrUnavailable
	}
	defer a.CFRelease(code)
	var info uintptr
	if a.SecCodeCheckValidity(code, 0, 0) != 0 || a.SecCodeCopySigningInformation(code, 2, &info) != 0 || info == 0 {
		return "", ErrUnavailable
	}
	defer a.CFRelease(info)
	data := a.CFDictionaryGetValue(info, a.Unique)
	if data == 0 || a.CFDataGetLength(data) != 20 {
		return "", ErrUnavailable
	}
	digest := a.CFDataGetBytePtr(data)
	if digest == nil {
		return "", ErrUnavailable
	}
	return hex.EncodeToString(digest[:]), nil
}

func SelfHash() (string, error) {
	a, err := signature()
	if err != nil {
		return "", err
	}
	var code uintptr
	if a.SecCodeCopySelf(0, &code) != 0 {
		return "", ErrUnavailable
	}
	return a.verifiedHash(code)
}

func CheckPeer(c *net.UnixConn, owner uint32, expected string) (int, error) {
	uid, err := peerUID(c)
	if err != nil || uid == 0 || uid != owner {
		return 0, ErrUnavailable
	}
	a, err := signature()
	if err != nil {
		return 0, err
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var token [8]uint32
	length := uint32(32)
	ok := false
	if err = raw.Control(func(fd uintptr) {
		ok = a.Getsockopt(int32(fd), 0, unix.LOCAL_PEERTOKEN, &token, &length) == 0
	}); err != nil || !ok || length != 32 || token[1] != owner || token[3] != owner || token[5] == 0 {
		return 0, ErrUnavailable
	}
	data := a.CFDataCreate(0, &token, 32)
	if data == 0 {
		return 0, ErrUnavailable
	}
	defer a.CFRelease(data)
	attrs := a.CFDictionaryCreateMutable(0, 1, 0, 0)
	if attrs == 0 {
		return 0, ErrUnavailable
	}
	defer a.CFRelease(attrs)
	a.CFDictionarySetValue(attrs, a.Audit, data)
	var code uintptr
	if a.SecCodeCopyGuestWithAttributes(0, attrs, 0, &code) != 0 {
		return 0, ErrUnavailable
	}
	got, err := a.verifiedHash(code)
	if err != nil || got != expected {
		return 0, ErrUnavailable
	}
	return int(token[5]), nil
}
