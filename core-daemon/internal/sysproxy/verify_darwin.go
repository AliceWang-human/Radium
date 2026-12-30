//go:build darwin && mac_release

package sysproxy

import (
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"
)

// Check a fresh preferences session and a single snapshot of the applied
// settings. Neither the writer's in-memory dictionary nor a successful Apply
// proves that the running system is using the new endpoints.
func (tx *livePreferences) verifyTarget(before map[string]macProxy, port int, active bool) bool {
	if len(before) == 0 || port < 1024 || port > 65535 {
		return false
	}
	fresh, err := tx.openSystemPreferences(false)
	if err != nil {
		return false
	}
	defer fresh.Close()
	current, err := fresh.Snapshot()
	if err != nil {
		return false
	}
	ids := slices.Collect(maps.Keys(before))
	keys := []string{globalProxiesKey}
	pac := false
	for _, id := range ids {
		key := serviceProxiesKey(id)
		svc, present := current[id]
		if key == "" {
			return false
		}
		if active {
			if !present || !svc.Enabled || !matchesProxyTarget(svc.Proxy, port, true) {
				return false
			}
		} else if present {
			if !svc.Proxy.manualDetached(port) {
				return false
			}
			pac = pac || svc.Proxy.Automatic
		}
		keys = append(keys, key)
	}
	index := -1
	return tx.visitDynamicEntries(keys, func(value uintptr) bool {
		index++
		allowPAC := pac
		if index > 0 {
			svc, present := current[ids[index-1]]
			if !present {
				return !active && value == 0
			}
			allowPAC = svc.Proxy.Automatic
		}
		// A removed service is different from a temporarily absent Setup
		// entry. A PAC handover requires both stores, not just one flag.
		first := true
		return tx.checkProxyDictionary(value, func(p macProxy) bool {
			top := first
			first = false
			if active {
				return matchesProxyTarget(p, port, true)
			}
			if top && index > 0 && allowPAC != p.Automatic {
				return false
			}
			return (!p.Automatic || allowPAC) && p.manualDetached(port)
		}, true)
	})
}

const globalProxiesKey = "State:/Network/Global/Proxies"

func serviceProxiesKey(id string) string {
	if strings.TrimSpace(id) == "" || id == "." || id == ".." || !utf8.ValidString(id) || strings.ContainsAny(id, "/\x00") {
		return ""
	}
	return "Setup:/Network/Service/" + id + "/Proxies"
}

// An enabled network service may be unplugged. Only a route's current
// primary service is eligible for a new write. IPv4 and IPv6 can disagree.
func (tx *livePreferences) primaryServices() (map[string]bool, error) {
	key := tx.newString("PrimaryService")
	if key == 0 {
		return nil, errors.New("allocate primary network service key")
	}
	defer tx.CFRelease(key)
	primary := make(map[string]bool)
	keys := []string{"State:/Network/Global/IPv4", "State:/Network/Global/IPv6"}
	ok := tx.visitDynamicEntries(keys, func(state uintptr) bool {
		if state == 0 {
			return true // Single-stack network.
		}
		if tx.CFGetTypeID(state) != tx.CFDictionaryGetTypeID() {
			return false
		}
		v := tx.CFDictionaryGetValue(state, key)
		if v == 0 {
			return true
		}
		id, err := tx.readString(v)
		if err != nil || serviceProxiesKey(id) == "" {
			return false
		}
		primary[id] = true
		return true
	})
	if !ok || len(primary) == 0 {
		return nil, errors.New("cannot determine current macOS primary network services")
	}
	return primary, nil
}

// A single Setup record can independently confirm a handoff. Its caller
// checks the corresponding persisted service under the preferences lock.
func (tx *livePreferences) clearOfTarget(id string, port int) bool {
	key := serviceProxiesKey(id)
	if key == "" || port < 1024 || port > 65535 {
		return false
	}
	return tx.checkDynamicProxies([]string{key}, func(p macProxy) bool {
		return matchesProxyTarget(p, port, false)
	})
}

// A higher-priority proxy may be active even if all the services selected
// for writing appear unused in the preferences file.
func (tx *livePreferences) canActivate(primary ...string) bool {
	keys := []string{globalProxiesKey}
	for _, id := range primary {
		if serviceProxiesKey(id) == "" {
			return false
		}
		keys = append(keys, serviceProxiesKey(id))
	}
	return tx.checkDynamicProxies(keys, func(p macProxy) bool {
		return !p.protected()
	})
}

// A restore may remove our own exact endpoints and leave somebody else's
// active endpoints unchanged. A delayed update on a single protocol is
// enough to veto a global Apply, even if the preferences still look owned.
func (p macProxy) preservedBy(next, ours macProxy) bool {
	if p.Automatic != next.Automatic {
		return false
	}
	for i, ep := range p.Endpoints {
		if ep.Enabled == nil || *ep.Enabled == 0 || reflect.DeepEqual(ep, ours.Endpoints[i]) {
			continue
		}
		if !reflect.DeepEqual(ep, next.Endpoints[i]) {
			return false
		}
	}
	return true
}

func (tx *livePreferences) canRestore(j *proxyJournal, next map[string]macService) bool {
	ids := slices.Collect(maps.Keys(j.Before))
	keys := []string{globalProxiesKey}
	for _, id := range ids {
		key := serviceProxiesKey(id)
		if key == "" {
			return false
		}
		keys = append(keys, key)
	}
	primary, _ := tx.primaryServices()
	ours := j.target()
	index := -1
	return tx.visitDynamicEntries(keys, func(value uintptr) bool {
		index++
		if index > 0 {
			svc, ok := next[ids[index-1]]
			if !ok {
				return value == 0
			}
			return tx.checkProxyDictionary(value, func(p macProxy) bool {
				return p.preservedBy(svc.Proxy, ours)
			}, true)
		}
		return tx.checkProxyDictionary(value, func(p macProxy) bool {
			if p.preservedBy(macProxy{}, ours) {
				return true
			}
			for id := range primary {
				if svc, ok := next[id]; ok && svc.Enabled && p.preservedBy(svc.Proxy, ours) {
					return true
				}
			}
			return false
		}, true)
	})
}

// This predicate only proves the state of the local listener. It does not
// authorize a write to any endpoint, including one taken over by another app.
func matchesProxyTarget(p macProxy, port int, active bool) bool {
	if !active {
		return p.detached(port)
	}
	if p.Automatic {
		return false
	}
	for _, ep := range p.Endpoints {
		if ep.Auth || ep.Enabled == nil || *ep.Enabled != 1 || ep.Host == nil ||
			*ep.Host != "127.0.0.1" || ep.Port == nil || *ep.Port != int64(port) {
			return false
		}
	}
	return true
}

func (tx *livePreferences) checkDynamicProxies(names []string, check func(macProxy) bool) bool {
	return tx.visitDynamicEntries(names, func(cfg uintptr) bool {
		return tx.checkProxyDictionary(cfg, check, true)
	})
}

// Read all requested keys in one call so a network change cannot splice
// together different global and per-service snapshots. Pass missing entries
// to the visitor explicitly so they cannot be mistaken for empty dictionaries.
func (tx *livePreferences) visitDynamicEntries(names []string, visit func(uintptr) bool) bool {
	keys := tx.CFArrayCreateMutable(0, 0, tx.ArrayCallbacks)
	if keys == 0 {
		return false
	}
	defer tx.CFRelease(keys)
	for _, name := range names {
		k := tx.newString(name)
		if k == 0 {
			return false
		}
		tx.CFArrayAppendValue(keys, k)
		tx.CFRelease(k)
	}
	values := tx.SCDynamicStoreCopyMultiple(0, keys, 0)
	if values == 0 {
		return false
	}
	defer tx.CFRelease(values)
	if tx.CFGetTypeID(values) != tx.CFDictionaryGetTypeID() {
		return false
	}
	for i := range names {
		value := tx.CFDictionaryGetValue(values, tx.CFArrayGetValueAtIndex(keys, i))
		if !visit(value) {
			return false
		}
	}
	return true
}

// macOS may use interface-, service- or domain-specific proxies instead of
// the default entries. Require every override to satisfy the same predicate.
// Malformed or nested override containers cannot establish ownership.
func (tx *livePreferences) checkProxyDictionary(cfg uintptr, check func(macProxy) bool, top bool) bool {
	if cfg == 0 || tx.CFGetTypeID(cfg) != tx.CFDictionaryGetTypeID() {
		return false
	}
	p, err := tx.readProxy(cfg)
	if err != nil || !check(p) {
		return false
	}
	for _, name := range []string{"__SCOPED__", "__SERVICES__", "__SUPPLEMENTAL__"} {
		key := tx.newString(name)
		if key == 0 {
			return false
		}
		overrides := tx.CFDictionaryGetValue(cfg, key)
		tx.CFRelease(key)
		if overrides == 0 {
			continue
		}
		if !top {
			return false
		}
		if name == "__SUPPLEMENTAL__" {
			if tx.CFGetTypeID(overrides) != tx.CFArrayGetTypeID() {
				return false
			}
			for i := range tx.CFArrayGetCount(overrides) {
				if !tx.checkProxyDictionary(tx.CFArrayGetValueAtIndex(overrides, i), check, false) {
					return false
				}
			}
			continue
		}
		if tx.CFGetTypeID(overrides) != tx.CFDictionaryGetTypeID() {
			return false
		}
		n := tx.CFDictionaryGetCount(overrides)
		if n == 0 {
			continue
		}
		keys, values := make([]uintptr, n), make([]uintptr, n)
		tx.CFDictionaryGetKeysAndValues(overrides, keys, values)
		for i, value := range values {
			id, err := tx.readString(keys[i])
			if err != nil || id == "" || !tx.checkProxyDictionary(value, check, false) {
				return false
			}
		}
	}
	return true
}
