//go:build darwin

package sysproxy

import (
	"reflect"
	"testing"
)

// Resolve framework symbols, but never create an authorization request, open
// SCPreferences, or access a real network service. All objects live in memory.
func memoryAPI(t *testing.T) *preferencesAPI {
	t.Helper()
	a, err := loadPreferencesAPI()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func memoryProxy(t *testing.T, a *preferencesAPI, original uintptr, p macProxy) uintptr {
	t.Helper()
	cfg, err := a.copyWithProxy(original, p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.CFRelease(cfg) })
	return cfg
}

func TestMacPreferencesCFRoundTrip(t *testing.T) {
	a := memoryAPI(t)
	on, off, port, other := int64(1), int64(0), int64(65535), int64(12345)
	host, empty := "测试.例子🌏", ""
	original := macProxy{
		Endpoints: [3]macEndpoint{
			{Enabled: &off, Host: &host, Port: &port},
			{Enabled: &on, Host: &empty, Port: &off},
			{Port: &other},
		},
		Bypass: []string{"localhost", "*.测试🌏", "::1", "*.测试🌏"},
	}
	cfg := memoryProxy(t, a, 0, original)
	for _, p := range []macProxy{{}, {Bypass: []string{}}, original} {
		copy := memoryProxy(t, a, cfg, p)
		got, err := a.readProxy(copy)
		if err != nil || !reflect.DeepEqual(got, p) {
			t.Fatalf("round trip = %#v (%v), want %#v", got, err, p)
		}
	}
	if got, err := a.readProxy(cfg); err != nil || !reflect.DeepEqual(got, original) {
		t.Fatalf("original changed: %#v (%v)", got, err)
	}
}

func TestMacPreferencesCFReadOnlyFields(t *testing.T) {
	a := memoryAPI(t)
	for _, automatic := range []string{"ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"} {
		cfg := memoryProxy(t, a, 0, macProxy{})
		on := int64(1)
		for _, name := range []string{automatic, "HTTPUser", "HTTPSAuthentication", "SOCKSUser", "UnknownField"} {
			key := a.newString(name)
			defer a.CFRelease(key)
			var v uintptr
			if name == automatic {
				v = a.CFNumberCreate(0, cfInt64, &on)
			} else {
				v = a.newString("opaque")
			}
			defer a.CFRelease(v)
			a.CFDictionarySetValue(cfg, key, v)
		}
		copy := memoryProxy(t, a, cfg, macProxy{})
		got, err := a.readProxy(copy)
		if err != nil || !got.Automatic {
			t.Fatalf("missing %s (%v)", automatic, err)
		}
		for i, ep := range got.Endpoints {
			if !ep.Auth {
				t.Fatalf("missing authentication for endpoint %d", i)
			}
		}
		for _, name := range []string{automatic, "HTTPUser", "HTTPSAuthentication", "SOCKSUser", "UnknownField"} {
			key := a.newString(name)
			defer a.CFRelease(key)
			if a.CFDictionaryGetValue(copy, key) != a.CFDictionaryGetValue(cfg, key) {
				t.Fatalf("changed read-only field %s", name)
			}
		}
	}
}

func TestMacPreferencesCFRejectMalformedFields(t *testing.T) {
	a := memoryAPI(t)
	for _, name := range []string{"HTTPEnable", "HTTPSPort", "ExceptionsList", "SOCKSProxy", "ProxyAutoConfigEnable"} {
		cfg := memoryProxy(t, a, 0, macProxy{})
		key := a.newString(name)
		defer a.CFRelease(key)
		v := a.newString("bad\x00value")
		defer a.CFRelease(v)
		a.CFDictionarySetValue(cfg, key, v)
		if _, err := a.readProxy(cfg); err == nil {
			t.Fatalf("accepted malformed %s", name)
		}
	}
}

// Synthetic handles exercise plist conversions without loading any framework.
func TestMacProxyNumericRepresentation(t *testing.T) {
	const number, boolean, text uintptr = 10, 11, 12
	var s string
	a := &preferencesAPI{
		CFGetTypeID:        func(v uintptr) uintptr { return v },
		CFNumberGetTypeID:  func() uintptr { return number },
		CFBooleanGetTypeID: func() uintptr { return boolean },
		CFStringGetTypeID:  func() uintptr { return text },
		CFNumberGetValue:   func(_ uintptr, _ int, out *int64) bool { *out = 17891; return true },
		CFBooleanGetValue:  func(uintptr) bool { return s == "true" },
		CFStringGetLength:  func(uintptr) int { return len(s) },
		CFStringGetCString: func(_ uintptr, out []byte, _ int, _ uint32) bool { copy(out, s); return true },
	}
	for _, c := range []struct {
		v     uintptr
		input string
		flag  bool
		want  int64
	}{
		{number, "", false, 17891}, {boolean, "true", true, 1}, {boolean, "false", true, 0},
		{text, "1", true, 1}, {text, "0", true, 0}, {text, "17891", false, 17891},
		{boolean, "true", false, -1}, {text, "65536", false, -1}, {text, "017891", false, -1},
		{text, " 17891", false, -1}, {text, "2", true, -1}, {text, "1\x00", true, -1}, {text, "", true, -1},
	} {
		s = c.input
		got, err := a.proxyNumber(c.v, c.flag)
		if c.want < 0 {
			if err == nil || got != nil {
				t.Fatalf("accepted ambiguous field %#v", c)
			}
		} else if err != nil || got == nil || *got != c.want {
			t.Fatalf("conversion failed %#v: %v", c, err)
		}
	}
}
