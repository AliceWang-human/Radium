//go:build windows

package sysproxy

import (
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
)

func TestProxyHelperDiagnostics(t *testing.T) {
	for _, cause := range []error{ErrProxyChanged, ErrProxyRecoveryDeferred, errProxyUnavailable, errProxyNotApplied, syscall.ERROR_ACCESS_DENIED} {
		code := HelperExitCode(fmt.Errorf("private.example: %w", cause))
		err := HelperError(uint32(code))
		if !errors.Is(err, cause) || strings.Contains(err.Error(), "private.example") {
			t.Fatalf("unexpected helper result for %v: code=%d err=%v", cause, code, err)
		}
	}
	if HelperError(0) != nil || HelperExitCode(nil) != 0 || HelperError(1) == nil {
		t.Fatal("lost normal or unknown helper exit code")
	}
}

func TestWakeProxyOwnership(t *testing.T) {
	const target = "127.0.0.1:7890"
	const other = "127.0.0.1:8080"
	for _, tc := range []struct {
		name             string
		state            userProxyState
		matches, changed bool
	}{
		{"confirmed", userProxyState{enabled: true, server: target, current: target}, true, false},
		{"cleared", userProxyState{}, false, false},
		{"flag lost", userProxyState{server: target}, false, false},
		{"active connection lost", userProxyState{enabled: true, server: target}, false, false},
		{"registry lost", userProxyState{current: target}, false, false},
		{"VPN proxy", userProxyState{enabled: true, server: target, current: other}, false, true},
		{"new LAN proxy", userProxyState{enabled: true, server: other, current: target}, false, true},
		{"per-protocol", userProxyState{current: "http=" + target}, false, true},
		{"disabled old endpoint", userProxyState{server: other}, false, false},
		{"disabled old LAN value", userProxyState{lan: lanProxy{flags: proxyTypeDirect, server: other}}, false, false},
		{"auto detect", userProxyState{lan: lanProxy{flags: proxyTypeAutoDetect}}, false, false},
		{"manual with auto detect", userProxyState{enabled: true, server: target, current: target, lan: lanProxy{flags: proxyTypeAutoDetect | proxyTypeProxy, server: target}}, true, false},
		{"explicit PAC", userProxyState{pac: true, server: target, current: target}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.state.matches(target) != tc.matches || tc.state.changedOwner(target) != tc.changed {
				t.Fatalf("unexpected ownership for %+v", tc.state)
			}
		})
	}
}

func TestClearPreservesAutomaticProxySettings(t *testing.T) {
	const target = "127.0.0.1:7890"
	for _, flags := range []uintptr{proxyTypeDirect, proxyTypeAutoDetect, proxyTypeAutoURL, proxyTypeAutoDetect | proxyTypeAutoURL} {
		lan := lanProxy{flags: flags | proxyTypeProxy, server: target}
		if next, ok := lan.withoutProxy(target); !ok || next != flags {
			t.Fatalf("flags=%x, got %x, changed=%v", lan.flags, next, ok)
		}
		if _, ok := lan.withoutProxy("127.0.0.1:8080"); ok {
			t.Fatal("cleared a different LAN proxy")
		}
		lan.flags = flags
		if _, ok := lan.withoutProxy(target); ok {
			t.Fatal("rewrote an already disabled manual proxy")
		}
	}
}
