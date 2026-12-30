//go:build darwin && mac_release

package sysproxy

import (
	"reflect"
	"testing"
)

// Only synthetic handles. No frameworks, preferences files, dynamic store,
// listener, or privileges are needed. Every write function is left nil.
type verificationDict map[string]any

type verificationFixture struct {
	*livePreferences
	before        map[string]macProxy
	disk          map[string]verificationDict
	store         verificationDict
	requests      [][]string
	opens, closes int
}

func verificationEndpoints(port int) verificationDict {
	if port == 0 {
		return verificationDict{"ExceptionsList": []any{"localhost"}, "FTPPassive": 1}
	}
	return verificationDict{
		"HTTPEnable": true, "HTTPProxy": "127.0.0.1", "HTTPPort": port,
		"HTTPSEnable": 1, "HTTPSProxy": "127.0.0.1", "HTTPSPort": port,
		"SOCKSEnable": "1", "SOCKSProxy": "127.0.0.1", "SOCKSPort": port,
	}
}

func (f *verificationFixture) setService(id string, port int) {
	f.before[id] = macProxy{}
	f.disk[id] = verificationEndpoints(port)
	f.store["Setup:/Network/Service/"+id+"/Proxies"] = verificationEndpoints(port)
}

func newVerificationFixture(t *testing.T, port int) *verificationFixture {
	t.Helper()
	f := &verificationFixture{
		before: make(map[string]macProxy), disk: make(map[string]verificationDict),
		store: verificationDict{"State:/Network/Global/Proxies": verificationEndpoints(port)},
	}
	f.setService("wifi", port)
	f.setService("wired", port)
	const (
		dict uintptr = iota + 1
		array
		text
		number
		boolean
	)
	objects := []any{nil}
	ref := func(v any) uintptr {
		if v == nil {
			return 0
		}
		objects = append(objects, v)
		return uintptr(len(objects) - 1)
	}
	writer := ref("original stale writer")
	current := ref("current set")
	var fresh uintptr
	services := func() uintptr {
		var ids []any
		for id := range f.disk {
			ids = append(ids, id)
		}
		return ref(ids)
	}
	api := &preferencesAPI{
		CFRelease: func(v uintptr) {
			if v == fresh {
				f.closes++
			}
		},
		CFDictionaryGetTypeID: func() uintptr { return dict },
		CFArrayGetTypeID:      func() uintptr { return array },
		CFStringGetTypeID:     func() uintptr { return text },
		CFNumberGetTypeID:     func() uintptr { return number },
		CFBooleanGetTypeID:    func() uintptr { return boolean },
		CFGetTypeID: func(v uintptr) uintptr {
			switch objects[v].(type) {
			case verificationDict:
				return dict
			case []any:
				return array
			case string:
				return text
			case int:
				return number
			case bool:
				return boolean
			}
			t.Fatalf("invalid CF handle %d", v)
			return 0
		},
		CFStringCreateWithBytes: func(_ uintptr, s string, _ int, _ uint32, _ bool) uintptr { return ref(s) },
		CFStringGetLength:       func(v uintptr) int { return len(objects[v].(string)) },
		CFStringGetCString:      func(v uintptr, b []byte, _ int, _ uint32) bool { copy(b, objects[v].(string)); return true },
		CFNumberGetValue:        func(v uintptr, _ int, n *int64) bool { *n = int64(objects[v].(int)); return true },
		CFBooleanGetValue:       func(v uintptr) bool { return objects[v].(bool) },
		CFArrayCreateMutable:    func(uintptr, int, uintptr) uintptr { return ref([]any{}) },
		CFArrayAppendValue:      func(a, v uintptr) { objects[a] = append(objects[a].([]any), objects[v]) },
		CFArrayGetCount:         func(a uintptr) int { return len(objects[a].([]any)) },
		CFArrayGetValueAtIndex:  func(a uintptr, i int) uintptr { return ref(objects[a].([]any)[i]) },
		CFDictionaryGetCount:    func(d uintptr) int { return len(objects[d].(verificationDict)) },
		CFDictionaryGetKeysAndValues: func(d uintptr, keys, values []uintptr) {
			i := 0
			for key, value := range objects[d].(verificationDict) {
				if keys != nil {
					keys[i] = ref(key)
				}
				values[i] = ref(value)
				i++
			}
		},
		CFDictionaryGetValue: func(d, k uintptr) uintptr {
			return ref(objects[d].(verificationDict)[objects[k].(string)])
		},
		SCError: func() int32 { return 0 },
		SCPreferencesCreate: func(alloc, label, domain uintptr) uintptr {
			f.opens++
			fresh = ref("fresh read-only")
			return fresh
		},
		SCNetworkSetCopyCurrent: func(p uintptr) uintptr {
			if p == writer || p != fresh {
				t.Fatal("inspected stale preferences")
			}
			return current
		},
		SCNetworkSetCopyServices: func(uintptr) uintptr { return services() },
		SCNetworkServiceCopyAll: func(p uintptr) uintptr {
			if p != fresh {
				t.Fatal("inspected stale services")
			}
			return services()
		},
		SCNetworkServiceGetServiceID: func(id uintptr) uintptr { return id },
		SCNetworkServiceGetEnabled:   func(uintptr) bool { return true },
		SCNetworkServiceCopyProtocol: func(id, key uintptr) uintptr {
			if objects[key] != "Proxies" {
				t.Fatal("read unrelated protocol")
			}
			return id
		},
		SCNetworkProtocolGetConfiguration: func(id uintptr) uintptr { return ref(f.disk[objects[id].(string)]) },
		SCNetworkProtocolGetEnabled:       func(uintptr) bool { return true },
		SCDynamicStoreCopyMultiple: func(session, keys, patterns uintptr) uintptr {
			if session != 0 || patterns != 0 {
				t.Fatal("unexpected dynamic store request")
			}
			result := verificationDict{}
			var requested []string
			for _, k := range objects[keys].([]any) {
				key := k.(string)
				requested = append(requested, key)
				result[key] = f.store[key]
			}
			f.requests = append(f.requests, requested)
			return ref(result)
		},
	}
	f.livePreferences = &livePreferences{&nativePreferences{preferencesAPI: api, prefs: writer}}
	t.Cleanup(func() {
		if f.opens != f.closes {
			t.Fatalf("leaked verification session: %d opens, %d closes", f.opens, f.closes)
		}
	})
	return f
}

func TestMacVerifyTarget(t *testing.T) {
	for _, mode := range []string{"match", "other host", "disk stale", "system stale", "service stale", "service missing", "disk missing", "service disabled", "store missing", "global missing", "global invalid", "fresh open fails"} {
		t.Run(mode, func(t *testing.T) {
			f := newVerificationFixture(t, 17891)
			global := f.store[globalProxiesKey].(verificationDict)
			global["HTTPPort"] = "17891"
			global["__SCOPED__"] = verificationDict{"en0": verificationEndpoints(17891)}
			global["__SUPPLEMENTAL__"] = []any{verificationEndpoints(17891)}
			global["__SERVICES__"] = verificationDict{"7": verificationEndpoints(17891)}
			switch mode {
			case "other host":
				global["SOCKSProxy"] = "external.invalid"
			case "disk stale":
				f.disk["wifi"] = verificationEndpoints(2080)
			case "system stale":
				f.store[globalProxiesKey] = verificationEndpoints(0)
			case "service stale":
				f.store[serviceProxiesKey("wired")] = verificationEndpoints(2080)
			case "service missing":
				delete(f.store, serviceProxiesKey("wired"))
			case "disk missing":
				delete(f.disk, "wifi")
			case "service disabled":
				f.SCNetworkProtocolGetEnabled = func(uintptr) bool { return false }
			case "store missing":
				f.SCDynamicStoreCopyMultiple = func(uintptr, uintptr, uintptr) uintptr { return 0 }
			case "global missing":
				delete(f.store, globalProxiesKey)
			case "global invalid":
				f.store[globalProxiesKey] = "invalid"
			case "fresh open fails":
				f.SCPreferencesCreate = func(uintptr, uintptr, uintptr) uintptr { return 0 }
			}
			if got := f.verifyTarget(f.before, 17891, true); got != (mode == "match") {
				t.Fatalf("unexpected activation proof %v", got)
			}
			if mode == "match" && (f.opens != 1 || len(f.requests) != 1 || len(f.requests[0]) != 3) {
				t.Fatal("required a fresh session and one consistent snapshot")
			}
			if f.verifyTarget(f.before, 17891, false) {
				t.Fatal("reported successful release while original endpoints were still active")
			}
		})
	}
}

func TestMacVerifyPartialHandoff(t *testing.T) {
	f := newVerificationFixture(t, 2080)
	global := f.store[globalProxiesKey].(verificationDict)
	global["__SCOPED__"] = verificationDict{"en0": verificationEndpoints(2080)}
	for _, id := range []string{"dock", "usb", "bridge"} {
		f.setService(id, 17891)
	}
	if f.canActivate() || f.verifyTarget(f.before, 17891, true) || f.verifyTarget(f.before, 17891, false) {
		t.Fatal("mistook a mixed network configuration for complete ownership or release")
	}
	for _, id := range []string{"wifi", "wired", "dock", "usb", "bridge"} {
		if got := f.clearOfTarget(id, 17891); got != (id == "wifi" || id == "wired") {
			t.Fatalf("incorrect single-service handoff for %s", id)
		}
		if !reflect.DeepEqual(f.requests[len(f.requests)-1], []string{serviceProxiesKey(id)}) {
			t.Fatal("single-service proof used an unrelated proxy")
		}
	}
	for _, id := range []string{"dock", "usb", "bridge"} {
		f.disk[id] = verificationEndpoints(0)
	}
	if f.verifyTarget(f.before, 17891, false) {
		t.Fatal("accepted restored disk while Setup still pointed to the listener")
	}
	for _, id := range []string{"dock", "usb", "bridge"} {
		f.store[serviceProxiesKey(id)] = verificationEndpoints(0)
	}
	if !f.verifyTarget(f.before, 17891, false) || f.canActivate() {
		t.Fatal("could not distinguish release of 17891 from permission to replace 2080")
	}
}

func TestMacVerifyOverrides(t *testing.T) {
	for _, key := range []string{"__SCOPED__", "__SERVICES__", "__SUPPLEMENTAL__"} {
		t.Run(key, func(t *testing.T) {
			f := newVerificationFixture(t, 0)
			global := f.store[globalProxiesKey].(verificationDict)
			leaf := verificationDict{}
			if key == "__SUPPLEMENTAL__" {
				global[key] = []any{verificationDict{}, leaf}
			} else {
				global[key] = verificationDict{"en0": verificationDict{}, "en1": leaf}
			}
			if !f.canActivate() || !f.verifyTarget(f.before, 17891, false) {
				t.Fatal("empty override incorrectly treated as a running proxy")
			}
			leaf["ProxyAutoConfigEnable"] = true
			if f.canActivate() || f.verifyTarget(f.before, 17891, false) {
				t.Fatal("ignored PAC")
			}
			delete(leaf, "ProxyAutoConfigEnable")
			leaf["HTTPEnable"], leaf["HTTPProxy"], leaf["HTTPPort"] = 1, "127.0.0.1", 17891
			if f.canActivate() || f.verifyTarget(f.before, 17891, false) {
				t.Fatal("ignored a higher-priority endpoint")
			}
			leaf["HTTPPort"] = "2080"
			if f.canActivate() || !f.verifyTarget(f.before, 17891, false) {
				t.Fatal("misidentified an external endpoint")
			}
			leaf["__SCOPED__"] = verificationDict{"en2": verificationEndpoints(17891)}
			if f.verifyTarget(f.before, 17891, false) {
				t.Fatal("accepted nested overrides")
			}
			global[key] = true
			if f.canActivate() || f.verifyTarget(f.before, 17891, false) {
				t.Fatal("accepted invalid container")
			}
			f.setService("wired", 17891)
			f.setService("wifi", 17891)
			global = verificationEndpoints(17891)
			f.store[globalProxiesKey] = global
			if key == "__SUPPLEMENTAL__" {
				global[key] = []any{verificationEndpoints(2080)}
			} else {
				global[key] = verificationDict{"en0": verificationEndpoints(2080)}
			}
			if f.verifyTarget(f.before, 17891, true) {
				t.Fatal("claimed exclusive activation despite a different active override")
			}
		})
	}
}

func TestMacVerifyReleaseEvidence(t *testing.T) {
	f := newVerificationFixture(t, 0)
	for _, port := range []any{nil, false, "2080 ", 65536, -1, 0, "17891", 17891} {
		f.store[serviceProxiesKey("wifi")] = verificationDict{"HTTPEnable": 1, "HTTPProxy": "other.invalid", "HTTPPort": port}
		if f.clearOfTarget("wifi", 17891) {
			t.Fatalf("accepted unsafe port %v", port)
		}
	}
	for _, disabled := range []any{false, 0, "0", nil} {
		f.store[serviceProxiesKey("wifi")] = verificationDict{"HTTPEnable": disabled, "HTTPProxy": "127.0.0.1", "HTTPPort": 17891}
		if !f.clearOfTarget("wifi", 17891) {
			t.Fatalf("disabled endpoint retaining its old port is still off: %v", disabled)
		}
	}
	delete(f.store, globalProxiesKey)
	if f.canActivate() || f.verifyTarget(f.before, 17891, false) {
		t.Fatal("missing global dictionary treated as empty")
	}
	f.store[globalProxiesKey] = verificationDict{}
	f.SCNetworkServiceGetEnabled = func(uintptr) bool { return false }
	if !f.canActivate() || !f.verifyTarget(f.before, 17891, false) {
		t.Fatal("empty global dictionary treated as missing")
	}
	delete(f.store, serviceProxiesKey("wifi"))
	if f.clearOfTarget("wifi", 17891) || f.verifyTarget(f.before, 17891, false) {
		t.Fatal("missing service dictionary treated as empty")
	}
	if f.clearOfTarget("wifi/Proxies", 17891) || f.clearOfTarget("wired", 0) || f.verifyTarget(nil, 17891, false) {
		t.Fatal("accepted invalid proof inputs")
	}
}

func TestMacVerifyPrimaryServices(t *testing.T) {
	const v4, v6 = "State:/Network/Global/IPv4", "State:/Network/Global/IPv6"
	for _, c := range []struct {
		name       string
		ipv4, ipv6 any
		want       map[string]bool
	}{
		{"missing", nil, nil, nil},
		{"v4", "wifi", nil, map[string]bool{"wifi": true}},
		{"v6", nil, "wired", map[string]bool{"wired": true}},
		{"same", "wifi", "wifi", map[string]bool{"wifi": true}},
		{"split", "wifi", "wired", map[string]bool{"wifi": true, "wired": true}},
		{"malformed", 123, "wired", nil},
		{"empty", "", nil, nil},
		{"path", "wifi/Proxies", nil, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newVerificationFixture(t, 0)
			if c.ipv4 != nil {
				f.store[v4] = verificationDict{"PrimaryService": c.ipv4}
			}
			if c.ipv6 != nil {
				f.store[v6] = verificationDict{"PrimaryService": c.ipv6}
			}
			got, err := f.primaryServices()
			if (err != nil) != (c.want == nil) || !reflect.DeepEqual(got, c.want) {
				t.Fatalf("primary services = %v, err = %v", got, err)
			}
			if !reflect.DeepEqual(f.requests, [][]string{{v4, v6}}) || f.opens != 0 {
				t.Fatal("unexpected reads while resolving primary services")
			}
		})
	}
}

func TestMacVerifyIgnoresDisconnectedServiceOnly(t *testing.T) {
	f := newVerificationFixture(t, 17891)
	f.store[serviceProxiesKey("unused")] = verificationEndpoints(2080)
	if !f.verifyTarget(f.before, 17891, true) {
		t.Fatal("unrelated service rejected")
	}
	f.store[serviceProxiesKey("wired")] = verificationEndpoints(2080)
	if f.verifyTarget(f.before, 17891, true) {
		t.Fatal("missed conflicting primary service")
	}
}

func TestMacRetireRemovedServiceOnlyWhenBothStoresAgree(t *testing.T) {
	f := newVerificationFixture(t, 0)
	delete(f.disk, "wifi")
	if f.verifyTarget(f.before, 17891, false) {
		t.Fatal("Setup still present")
	}
	delete(f.store, serviceProxiesKey("wifi"))
	if !f.verifyTarget(f.before, 17891, false) || f.verifyTarget(f.before, 17891, true) {
		t.Fatal("deleted service not retired")
	}
	f.store[globalProxiesKey] = verificationEndpoints(17891)
	if f.verifyTarget(f.before, 17891, false) {
		t.Fatal("global still references listener")
	}
}
func TestMacRetireConfirmedPACWithoutAllowingNewWrites(t *testing.T) {
	f := newVerificationFixture(t, 0)
	f.disk["wifi"]["ProxyAutoConfigEnable"] = true
	if f.verifyTarget(f.before, 17891, false) {
		t.Fatal("unconfirmed PAC")
	}
	f.store[serviceProxiesKey("wifi")] = verificationDict{"ProxyAutoConfigEnable": true}
	f.store[globalProxiesKey] = verificationDict{"ProxyAutoConfigEnable": true}
	if !f.verifyTarget(f.before, 17891, false) || f.canActivate("wifi") {
		t.Fatal("confirmed PAC was overwritten or blocked release")
	}
	f.store[globalProxiesKey].(verificationDict)["__SCOPED__"] = verificationDict{"en0": verificationEndpoints(17891)}
	if f.verifyTarget(f.before, 17891, false) {
		t.Fatal("scoped listener still in use")
	}
}
