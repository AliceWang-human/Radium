//go:build darwin

package sysproxy

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"

	"github.com/ebitengine/purego"
)

const (
	cfUTF8  = 0x08000100 // kCFStringEncodingUTF8
	cfInt64 = 4          // kCFNumberSInt64Type
	scNoKey = 1004       // kSCStatusNoKey
)

// Keep the native names and signatures together. Both macOS builds use CGO_ENABLED=0.
type cfByteRange struct{ Location, Length int }

type preferencesAPI struct {
	CFRelease                     func(uintptr)
	CFDataGetLength               func(uintptr) int
	CFDataGetBytes                func(uintptr, cfByteRange, []byte)
	CFGetTypeID                   func(uintptr) uintptr
	CFStringGetTypeID             func() uintptr
	CFStringCreateWithBytes       func(uintptr, string, int, uint32, bool) uintptr
	CFStringGetLength             func(uintptr) int
	CFStringGetCString            func(uintptr, []byte, int, uint32) bool
	CFNumberGetTypeID             func() uintptr
	CFNumberCreate                func(uintptr, int, *int64) uintptr
	CFNumberGetValue              func(uintptr, int, *int64) bool
	CFBooleanGetTypeID            func() uintptr
	CFBooleanGetValue             func(uintptr) bool
	CFArrayGetTypeID              func() uintptr
	CFArrayCreateMutable          func(uintptr, int, uintptr) uintptr
	CFArrayAppendValue            func(uintptr, uintptr)
	CFArrayGetCount               func(uintptr) int
	CFArrayGetValueAtIndex        func(uintptr, int) uintptr
	CFDictionaryGetTypeID         func() uintptr
	CFDictionaryCreateMutable     func(uintptr, int, uintptr, uintptr) uintptr
	CFDictionaryCreateMutableCopy func(uintptr, int, uintptr) uintptr
	CFDictionaryGetCount          func(uintptr) int
	CFDictionaryGetKeysAndValues  func(uintptr, []uintptr, []uintptr)
	CFDictionaryGetValue          func(uintptr, uintptr) uintptr
	CFDictionaryRemoveValue       func(uintptr, uintptr)
	CFDictionarySetValue          func(uintptr, uintptr, uintptr)
	ArrayCallbacks                uintptr `symbol:"kCFTypeArrayCallBacks"`
	KeyCallbacks                  uintptr `symbol:"kCFTypeDictionaryKeyCallBacks"`
	ValueCallbacks                uintptr `symbol:"kCFTypeDictionaryValueCallBacks"`

	SCError                           func() int32
	SCDynamicStoreCopyMultiple        func(uintptr, uintptr, uintptr) uintptr
	SCPreferencesCreate               func(uintptr, uintptr, uintptr) uintptr
	SCPreferencesGetSignature         func(uintptr) uintptr
	SCPreferencesLock                 func(uintptr, bool) bool
	SCPreferencesUnlock               func(uintptr) bool
	SCPreferencesCommitChanges        func(uintptr) bool
	SCPreferencesApplyChanges         func(uintptr) bool
	SCNetworkSetCopyCurrent           func(uintptr) uintptr
	SCNetworkSetCopyServices          func(uintptr) uintptr
	SCNetworkServiceCopyAll           func(uintptr) uintptr
	SCNetworkServiceGetServiceID      func(uintptr) uintptr
	SCNetworkServiceGetEnabled        func(uintptr) bool
	SCNetworkServiceCopyProtocol      func(uintptr, uintptr) uintptr
	SCNetworkProtocolGetEnabled       func(uintptr) bool
	SCNetworkProtocolGetConfiguration func(uintptr) uintptr
	SCNetworkProtocolSetConfiguration func(uintptr, uintptr) bool
}

var loadPreferencesAPI = sync.OnceValues(func() (*preferencesAPI, error) {
	api := new(preferencesAPI)
	fields := reflect.ValueOf(api).Elem()
	libs := make(map[string]uintptr)
	for i := range fields.NumField() {
		field := fields.Type().Field(i)
		name := field.Name
		lib := "CoreFoundation"
		switch {
		case field.Tag.Get("symbol") != "":
			name = field.Tag.Get("symbol")
		case strings.HasPrefix(name, "SC"):
			lib = "SystemConfiguration"
		}
		if libs[lib] == 0 {
			handle, err := purego.Dlopen("/System/Library/Frameworks/"+lib+".framework/"+lib, purego.RTLD_NOW)
			if err != nil {
				return nil, err
			}
			libs[lib] = handle
		}
		addr, err := purego.Dlsym(libs[lib], name)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", name, err)
		}
		if field.Type.Kind() == reflect.Func {
			purego.RegisterFunc(fields.Field(i).Addr().Interface(), addr)
		} else {
			fields.Field(i).SetUint(uint64(addr))
		}
	}
	return api, nil
})

func (a *preferencesAPI) newString(s string) uintptr {
	return a.CFStringCreateWithBytes(0, s, len(s), cfUTF8, false)
}

func (a *preferencesAPI) readString(ref uintptr) (string, error) {
	if ref == 0 || a.CFGetTypeID(ref) != a.CFStringGetTypeID() {
		return "", errors.New("expected CFString")
	}
	n := a.CFStringGetLength(ref)
	buf := make([]byte, 3*n+1) // At most three UTF-8 bytes per UTF-16 code unit.
	if !a.CFStringGetCString(ref, buf, len(buf), cfUTF8) {
		return "", errors.New("cannot convert CFString to UTF-8")
	}
	// Reject embedded NULs instead of silently truncating a value on restore.
	s := string(buf[:bytes.IndexByte(buf, 0)])
	for _, r := range s {
		n -= utf16.RuneLen(r)
	}
	if n != 0 {
		return "", errors.New("invalid proxy string length")
	}
	return s, nil
}

type nativePreferences struct {
	*preferencesAPI
	prefs     uintptr
	readOnly  bool
	protocols map[string]uintptr
}

func (tx *nativePreferences) Close() {
	if tx.prefs == 0 {
		return
	}
	for _, proto := range tx.protocols {
		tx.CFRelease(proto)
	}
	if !tx.readOnly {
		tx.SCPreferencesUnlock(tx.prefs)
	}
	tx.CFRelease(tx.prefs)
	tx.prefs = 0
}

// Only the current location can be enabled, but retain stable IDs from every
// location so a location change cannot strand an earlier configuration.
func (tx *nativePreferences) Snapshot() (map[string]macService, error) {
	current := tx.SCNetworkSetCopyCurrent(tx.prefs)
	if current == 0 {
		return nil, errors.New("no current macOS network location")
	}
	defer tx.CFRelease(current)
	services := tx.SCNetworkSetCopyServices(current)
	if services == 0 {
		return nil, errors.New("list services for current macOS network location")
	}
	defer tx.CFRelease(services)
	enabled := make(map[string]bool)
	for i := range tx.CFArrayGetCount(services) {
		service := tx.CFArrayGetValueAtIndex(services, i)
		id, err := tx.readString(tx.SCNetworkServiceGetServiceID(service))
		if err != nil || id == "" {
			return nil, errors.New("invalid current macOS network service ID")
		}
		enabled[id] = tx.SCNetworkServiceGetEnabled(service)
	}
	all := tx.SCNetworkServiceCopyAll(tx.prefs)
	if all == 0 {
		return nil, errors.New("list macOS network services")
	}
	defer tx.CFRelease(all)
	key := tx.newString("Proxies")
	if key == 0 {
		return nil, errors.New("allocate macOS proxy protocol key")
	}
	defer tx.CFRelease(key)
	state := make(map[string]macService)
	for i := range tx.CFArrayGetCount(all) {
		service := tx.CFArrayGetValueAtIndex(all, i)
		id, err := tx.readString(tx.SCNetworkServiceGetServiceID(service))
		if err != nil || id == "" {
			return nil, errors.New("invalid macOS network service ID")
		}
		// SCError is thread-local. Some services do not have a proxy protocol.
		runtime.LockOSThread()
		proto := tx.SCNetworkServiceCopyProtocol(service, key)
		status := tx.SCError()
		runtime.UnlockOSThread()
		if proto == 0 {
			if status == scNoKey {
				continue
			}
			return nil, fmt.Errorf("read macOS proxy protocol for %s: status %d", id, status)
		}
		if old := tx.protocols[id]; old != 0 {
			tx.CFRelease(old)
		}
		tx.protocols[id] = proto
		cfg, err := tx.configuration(proto)
		if err != nil {
			return nil, err
		}
		proxy, err := tx.readProxy(cfg)
		if err != nil {
			return nil, fmt.Errorf("read macOS proxy for %s: %w", id, err)
		}
		state[id] = macService{Enabled: enabled[id] && tx.SCNetworkProtocolGetEnabled(proto), Proxy: proxy}
	}
	return state, nil
}

func (tx *nativePreferences) configuration(proto uintptr) (uintptr, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cfg := tx.SCNetworkProtocolGetConfiguration(proto)
	if cfg == 0 {
		if status := tx.SCError(); status != 0 && status != scNoKey {
			return 0, fmt.Errorf("read macOS proxy configuration: status %d", status)
		}
	}
	return cfg, nil
}

func (tx *nativePreferences) Stage(id string, next macProxy) error {
	if tx.readOnly {
		return errors.New("read-only macOS network preferences")
	}
	proto := tx.protocols[id]
	if proto == 0 {
		return fmt.Errorf("unknown macOS proxy service %s", id)
	}
	cfg, err := tx.configuration(proto)
	if err != nil {
		return err
	}
	updated, err := tx.copyWithProxy(cfg, next)
	if err != nil {
		return err
	}
	defer tx.CFRelease(updated)
	if !tx.SCNetworkProtocolSetConfiguration(proto, updated) {
		return fmt.Errorf("stage macOS proxy for %s", id)
	}
	return nil
}

func (tx *nativePreferences) Commit() error {
	if tx.readOnly {
		return errors.New("read-only macOS network preferences")
	}
	if !tx.SCPreferencesCommitChanges(tx.prefs) {
		return errors.New("failed to commit macOS proxy preferences")
	}
	return nil
}

func (tx *nativePreferences) Apply() error {
	if tx.readOnly {
		return errors.New("read-only macOS network preferences")
	}
	if !tx.SCPreferencesApplyChanges(tx.prefs) {
		return errors.New("failed to apply macOS proxy preferences")
	}
	return nil
}

var macProxyPrefixes = [...]string{"HTTP", "HTTPS", "SOCKS"}

// A boolean enable flag and a decimal port may be returned in different
// plist representations. Keep absent values distinct from explicit zero.
// Never coerce an unrecognized value to a disabled flag or matching port.
func (a *preferencesAPI) proxyNumber(v uintptr, flag bool) (*int64, error) {
	var n int64
	switch a.CFGetTypeID(v) {
	case a.CFNumberGetTypeID():
		if a.CFNumberGetValue(v, cfInt64, &n) {
			return &n, nil
		}
	case a.CFBooleanGetTypeID():
		if flag {
			if a.CFBooleanGetValue(v) {
				n = 1
			}
			return &n, nil
		}
	case a.CFStringGetTypeID():
		s, err := a.readString(v)
		if err == nil {
			n, err = strconv.ParseInt(s, 10, 64)
			if err == nil && s == strconv.FormatInt(n, 10) && n >= 0 && n <= 65535 && (!flag || n <= 1) {
				return &n, nil
			}
		}
	}
	return nil, errors.New("invalid numeric proxy field")
}

// These are the SCSchemaDefinitions keys. Only inspect the presence of
// authentication fields; their values must never leave the native dictionary.
func (a *preferencesAPI) readProxy(cfg uintptr) (macProxy, error) {
	var p macProxy
	if cfg == 0 {
		return p, nil
	}
	var err error
	get := func(name string) uintptr {
		if err != nil {
			return 0
		}
		key := a.newString(name)
		if key == 0 {
			err = fmt.Errorf("allocate proxy key %s", name)
			return 0
		}
		defer a.CFRelease(key)
		return a.CFDictionaryGetValue(cfg, key)
	}
	number := func(name string) *int64 {
		v := get(name)
		if v == 0 {
			return nil
		}
		n, e := a.proxyNumber(v, strings.HasSuffix(name, "Enable"))
		if e != nil {
			err = fmt.Errorf("%w %s", e, name)
		}
		return n
	}
	for i, prefix := range macProxyPrefixes {
		ep := &p.Endpoints[i]
		ep.Enabled, ep.Port = number(prefix+"Enable"), number(prefix+"Port")
		if v := get(prefix + "Proxy"); v != 0 {
			host, e := a.readString(v)
			if e != nil {
				return p, fmt.Errorf("invalid %s proxy host: %w", prefix, e)
			}
			ep.Host = &host
		}
		for _, suffix := range []string{"User", "Password", "Authentication", "ProxyAuthenticated"} {
			if get(prefix+suffix) != 0 {
				ep.Auth = true
				break
			}
		}
	}
	for _, key := range []string{"ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"} {
		if enabled := number(key); enabled != nil && *enabled != 0 {
			p.Automatic = true
		}
	}
	if list := get("ExceptionsList"); list != 0 {
		if a.CFGetTypeID(list) != a.CFArrayGetTypeID() {
			return p, errors.New("invalid proxy ExceptionsList")
		}
		p.Bypass = make([]string, a.CFArrayGetCount(list))
		for i := range p.Bypass {
			p.Bypass[i], err = a.readString(a.CFArrayGetValueAtIndex(list, i))
			if err != nil {
				return p, fmt.Errorf("invalid proxy exception %d: %w", i, err)
			}
		}
	}
	return p, err
}

// Clone the native dictionary rather than rebuilding it from the snapshot.
// Unknown preferences, credentials and automatic proxy settings stay intact.
func (a *preferencesAPI) copyWithProxy(cfg uintptr, p macProxy) (uintptr, error) {
	original, err := a.readProxy(cfg)
	if err != nil {
		return 0, err
	}
	var result uintptr
	if cfg == 0 {
		result = a.CFDictionaryCreateMutable(0, 0, a.KeyCallbacks, a.ValueCallbacks)
	} else {
		result = a.CFDictionaryCreateMutableCopy(0, 0, cfg)
	}
	if result == 0 {
		return 0, errors.New("allocate macOS proxy configuration")
	}
	set := func(name string, value uintptr, present bool) {
		if value != 0 {
			defer a.CFRelease(value)
		}
		if err != nil {
			return
		}
		key := a.newString(name)
		if key == 0 {
			err = fmt.Errorf("allocate proxy key %s", name)
			return
		}
		defer a.CFRelease(key)
		switch {
		case !present:
			a.CFDictionaryRemoveValue(result, key)
		case value == 0:
			err = fmt.Errorf("allocate proxy field %s", name)
		default:
			a.CFDictionarySetValue(result, key, value)
		}
	}
	number := func(name string, n *int64) {
		var value uintptr
		if n != nil {
			value = a.CFNumberCreate(0, cfInt64, n)
		}
		set(name, value, n != nil)
	}
	for i, prefix := range macProxyPrefixes {
		ep := p.Endpoints[i]
		// Preserve the exact plist types of independently edited endpoints.
		if reflect.DeepEqual(ep, original.Endpoints[i]) {
			continue
		}
		number(prefix+"Enable", ep.Enabled)
		number(prefix+"Port", ep.Port)
		var host uintptr
		if ep.Host != nil {
			host = a.newString(*ep.Host)
		}
		set(prefix+"Proxy", host, ep.Host != nil)
	}
	var list uintptr
	if p.Bypass != nil && err == nil {
		list = a.CFArrayCreateMutable(0, 0, a.ArrayCallbacks)
		if list != 0 {
			for _, s := range p.Bypass {
				v := a.newString(s)
				if v == 0 {
					err = errors.New("allocate macOS proxy exception")
					break
				}
				a.CFArrayAppendValue(list, v)
				a.CFRelease(v)
			}
		}
	}
	set("ExceptionsList", list, p.Bypass != nil)
	if err != nil {
		a.CFRelease(result)
		return 0, err
	}
	return result, nil
}
