//go:build windows

package sysproxy

import (
	"context"
	"net"
	"strings"
	"testing"
	"unsafe"
)

func TestWinINetStructLayoutAMD64(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("64-bit ABI layout check")
	}
	var opt internetPerConnectionOption
	if got := unsafe.Sizeof(opt); got != 16 {
		t.Fatalf("sizeof(internetPerConnectionOption) = %d, want 16", got)
	}
	if got := unsafe.Offsetof(opt.value); got != 8 {
		t.Fatalf("offsetof(opt.value) = %d, want 8", got)
	}

	var list internetPerConnectionOptionList
	if got := unsafe.Sizeof(list); got != 32 {
		t.Fatalf("sizeof(internetPerConnectionOptionList) = %d, want 32", got)
	}
	if got := unsafe.Offsetof(list.pszConnection); got != 8 {
		t.Fatalf("offsetof(list.pszConnection) = %d, want 8", got)
	}
	if got := unsafe.Offsetof(list.dwOptionCount); got != 16 {
		t.Fatalf("offsetof(list.dwOptionCount) = %d, want 16", got)
	}
	if got := unsafe.Offsetof(list.dwOptionError); got != 20 {
		t.Fatalf("offsetof(list.dwOptionError) = %d, want 20", got)
	}
	if got := unsafe.Offsetof(list.pOptions); got != 24 {
		t.Fatalf("offsetof(list.pOptions) = %d, want 24", got)
	}
}

func TestFormatWinINetBypassNormalizesIPv6AndFiltersInvalidTokens(t *testing.T) {
	gotDefault := formatWinINetBypass(DefaultBypassDomains)
	parts := strings.Split(gotDefault, ";")
	foundBracketedLoopback := false
	for _, p := range parts {
		if p == "::1" {
			t.Fatalf("bare IPv6 ::1 must never be sent to WinINet: %q", gotDefault)
		}
		if p == "[::1]" {
			foundBracketedLoopback = true
		}
	}
	if !foundBracketedLoopback {
		t.Fatalf("expected bracketed [::1] in formatted default bypass: %q", gotDefault)
	}
	if !strings.Contains(gotDefault, ";169.254.*;") || !strings.HasSuffix(gotDefault, ";<local>") {
		t.Fatalf("expected 169.254.* and <local> preserved in default bypass: %q", gotDefault)
	}

	gotCustom := formatWinINetBypass([]string{
		" ::1 ",
		"[::1]",
		"2001:db8::1",
		"fe80::1%eth0",
		"[::1]:8080",
		"localhost:8080",
		"http://intranet.local",
		"http://::1",
		"fe80::*",
		"2001:db8::/32",
		"foo:bar",
		"bad host",
		"[unclosed",
		"*.example.com",
		"<local>",
	})
	wantCustom := "[::1];[2001:db8::1];[fe80::1];[::1]:8080;localhost:8080;http://intranet.local;http://[::1];*.example.com;<local>"
	if gotCustom != wantCustom {
		t.Fatalf("formatWinINetBypass custom =\n  %q\nwant:\n  %q", gotCustom, wantCustom)
	}
}

func TestEnableAndSyncUseMatchingNormalizedWinINetBypass(t *testing.T) {
	env := newMockProxyEnv(t)
	env.lan = lanProxy{flags: proxyTypeDirect}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	target := ln.Addr().String()

	if err := Enable("127.0.0.1", port, DefaultBypassDomains, ""); err != nil {
		t.Fatalf("Enable with DefaultBypassDomains: %v", err)
	}
	wantBypass := formatWinINetBypass(DefaultBypassDomains)
	if env.lastBypass != wantBypass || !strings.Contains(env.lastBypass, ";[::1];") || strings.Contains(env.lastBypass, ";::1;") {
		t.Fatalf("Enable wrote unexpected WinINet bypass: %q", env.lastBypass)
	}

	// Subsequent guarded SyncUserProxy with identical DefaultBypassDomains must match
	// state.bypass without rewriting WinINet.
	callsBefore := env.applyCalls
	if err := SyncUserProxy(context.Background(), target, DefaultBypassDomains, false); err != nil {
		t.Fatalf("SyncUserProxy with DefaultBypassDomains: %v", err)
	}
	if env.applyCalls != callsBefore {
		t.Fatalf("expected SyncUserProxy fast-path match without WinINet rewrite, applyCalls=%d -> %d", callsBefore, env.applyCalls)
	}
}
