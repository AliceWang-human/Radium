package controller

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestExternalControllerSettings(t *testing.T) {
	s := Defaults()
	var opts option.Options
	if err := s.Apply(&opts); err != nil || opts.Experimental != nil {
		t.Fatal("disabled controller changed options")
	}
	s.Enabled = true
	if s.Apply(&opts) == nil {
		t.Fatal("accepted an empty secret")
	}
	s.Secret = strings.Repeat("a", 32)
	for _, p := range []int{0, 1023, 2080, 65536} {
		s.Port = p
		if s.Validate(2080) == nil {
			t.Errorf("accepted port %d", p)
		}
	}
	s.Port = 9090
	for _, u := range []string{
		"https://*.example",
		"https://panel..example",
		"https://-bad.example",
		"https://demo:token@host",
		"https://host/?secret=demo",
		"https://host/#token",
		"file:///tmp/ui",
		"javascript:alert(1)",
		"http://example.org",
		"https://localhost:65536",
		"https://host\\foo",
		"https://host:",
		"https://ho st",
		"https://panel.example/%zz",
		"https://panel.123",
		"https://[2001:db8::1%25eth0]",
		"http://[2001:db8::1]",
		"https://2001:db8::1",
	} {
		s.PanelURL = u
		if s.Validate(2080) == nil {
			t.Errorf("accepted invalid URL %q", u)
		}
	}
	for raw, want := range map[string]string{
		"HTTPS://D.MetaCubeX.One:443/panel/": "https://d.metacubex.one",
		"https://D.MetaCubeX.One:443/panel/": "https://d.metacubex.one",
		"https://d.metacubex.one":            "https://d.metacubex.one",
		"https://127.0.0.1:9090":             "https://127.0.0.1:9090",
		"https://[2001:0db8::1]:8443/a":      "https://[2001:db8::1]:8443",
		"https://[0:0:0:0:0:0:0:1]":          "https://[::1]",
		"http://[0:0:0:0:0:0:0:1]:8080":      "http://[::1]:8080",
		"http://127.0.0.1:8080/ui":           "http://127.0.0.1:8080",
		"http://[::1]:8080":                  "http://[::1]:8080",
		"":                                   "",
	} {
		s.PanelURL = raw
		cache := &option.CacheFileOptions{Enabled: true}
		opts.Experimental = &option.ExperimentalOptions{CacheFile: cache, ClashAPI: &option.ClashAPIOptions{DefaultMode: "rule", ExternalUI: "old"}}
		if err := s.Apply(&opts); err != nil {
			t.Fatal(err)
		}
		api := opts.Experimental.ClashAPI
		origins := api.AccessControlAllowOrigin
		if opts.Experimental.CacheFile != cache || api.DefaultMode != "rule" || api.ExternalUI != "" || api.ExternalController != "127.0.0.1:9090" || api.Secret != s.Secret || len(origins) == 0 || origins[0] != "http://127.0.0.1:9090" {
			t.Fatal("bad controller or cache settings")
		}
		if want != "" && (len(origins) != 2 || origins[1] != want || !api.AccessControlAllowPrivateNetwork) {
			t.Errorf("wrong panel origin %v", origins)
		}
		if want == "" && (len(origins) != 1 || api.AccessControlAllowPrivateNetwork) {
			t.Fatal("native client must not default to wildcard CORS")
		}
		s.Enabled = false
		if err := s.Apply(&opts); err != nil || api != opts.Experimental.ClashAPI {
			t.Fatal("disabled switch replaced custom API")
		}
		s.Enabled = true
	}
}

func TestNativeAPIConfiguration(t *testing.T) {
	cfg := Defaults()
	if cfg.Enabled || cfg.Native.Enabled || cfg.Native.Address() != "127.0.0.1:9091" {
		t.Fatal("controllers must be opt-in")
	}
	cfg.Native.Enabled = true
	for _, secret := range []string{"", "short", "has a space", "secret\nvalue", strings.Repeat("s", 129)} {
		cfg.Native.Secret = secret
		if cfg.Validate(2080) == nil {
			t.Fatal("accepted invalid secret")
		}
	}
	cfg.Native.Secret = "test-123"
	if cfg.Validate(cfg.Native.Port) == nil {
		t.Fatal("native listener can shadow the mixed proxy")
	}
	var opts option.Options
	if err := cfg.Apply(&opts); err != nil {
		t.Fatal(err)
	}
	if len(opts.Services) != 1 || opts.Experimental != nil {
		t.Fatal("native API did not start independently")
	}
	api := opts.Services[0].Options.(*option.APIServiceOptions)
	if api.Listen == nil || netip.Addr(*api.Listen).String() != "127.0.0.1" || api.ListenPort != 9091 || api.Secret != cfg.Native.Secret ||
		len(api.AccessControlAllowOrigin) != 1 || api.AccessControlAllowOrigin[0] != "http://127.0.0.1:9091" ||
		api.Dashboard == nil || !api.Dashboard.Enabled || api.Dashboard.Path != DashboardPath {
		t.Fatal("native listener or dashboard path misconfigured")
	}
	opts.Services[0].Tag = "existing"
	cfg.Native.Dashboard = false
	if err := cfg.Apply(&opts); err != nil || len(opts.Services) != 1 ||
		opts.Services[0].Tag != "existing" || opts.Services[0].Options.(*option.APIServiceOptions).Dashboard != nil {
		t.Fatal("native API added a duplicate service or kept the dashboard")
	}
	const clashCfg = `{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}}}`
	const nativeCfg = `{"services":[{"type":"api","listen":"127.0.0.1","listen_port":9091}]}`
	const inboundCfg = `{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":7890}]}`

	if !ConfigDeclaresClashPort(clashCfg, 9090) || ConfigDeclaresNativePort(clashCfg, 9090) {
		t.Fatal("failed to distinguish custom clash_api port")
	}
	if !ConfigDeclaresNativePort(nativeCfg, 9091) || ConfigDeclaresClashPort(nativeCfg, 9091) {
		t.Fatal("failed to distinguish custom native api service port")
	}
	if !ConfigHasPortConflict(nativeCfg, 9091, false) {
		t.Fatal("clash API must detect conflict with custom native api service port")
	}
	if ConfigHasPortConflict(nativeCfg, 9091, true) {
		t.Fatal("native API should be allowed to replace custom native api service port")
	}
	if !ConfigHasPortConflict(clashCfg, 9090, true) {
		t.Fatal("native API must detect conflict with custom clash_api port")
	}
	if ConfigHasPortConflict(clashCfg, 9090, false) {
		t.Fatal("clash API should be allowed to replace custom clash_api port")
	}
	if !ConfigHasPortConflict(inboundCfg, 7890, false) || !ConfigHasPortConflict(inboundCfg, 7890, true) {
		t.Fatal("both APIs must detect conflict with custom inbound listen_port")
	}
	if ConfigDeclaresNativePort(nativeCfg, 9092) || ConfigHasPortConflict(nativeCfg, 9092, false) {
		t.Fatal("false positive for unrelated port")
	}
}

func TestPanelOriginGoldenParity(t *testing.T) {
	cases := []struct {
		input string
		want  string // empty means REJECT
	}{
		{"https://[2001:0db8::1]:8443/a", "https://[2001:db8::1]:8443"},
		{"https://[0:0:0:0:0:0:0:1]", "https://[::1]"},
		{"https://panel.example/%zz", ""},
		{"https://panel.123", ""},
		{"https://d.metacubex.one", "https://d.metacubex.one"},
		{"https://[::ffff:192.0.2.1]:8443/a", "https://[::ffff:c000:201]:8443"},
		{"https://[::ffff:c000:201]/", "https://[::ffff:c000:201]"},
		{"https://[127.0.0.1]/", ""},
		{"https://[panel.example]/", ""},
		{"https://panel.example:000443/", ""},
		{"https://panel.example:00443/", ""},
		{"https://[2001:db8::192.0.2.9]/", "https://[2001:db8::c000:209]"},
		{"https://0x7f000001/", ""},
		{"https://panel.0x1/", ""},
		{"https://0177.0.0.1/", ""},
		{"https://127.1/", ""},
		{"https://2130706433/", ""},
		{"http://localhost:80/ui", "http://localhost"},
		{"https://d.metacubex.one:443/path", "https://d.metacubex.one"},
	}
	for _, tc := range cases {
		got, err := panelOrigin(tc.input)
		if tc.want == "" {
			if err == nil {
				t.Errorf("panelOrigin(%q) = %q, want REJECT", tc.input, got)
			}
		} else {
			if err != nil || got != tc.want {
				t.Errorf("panelOrigin(%q) = (%q, %v), want %q", tc.input, got, err, tc.want)
			}
		}
	}
}

func TestTransportAndAddressAwareConflicts(t *testing.T) {
	const udpDirect = `{"inbounds":[{"type":"direct","listen":"127.0.0.1","network":"udp","listen_port":9091}]}`
	const udpArray = `{"inbounds":[{"type":"direct","listen":"127.0.0.1","network":["udp"],"listen_port":9091}]}`
	const hy2Inbound = `{"inbounds":[{"type":"hysteria2","listen":"0.0.0.0","listen_port":9091}]}`
	const tcpDirect = `{"inbounds":[{"type":"direct","listen":"127.0.0.1","network":"tcp","listen_port":9091}]}`
	const defaultDirect = `{"inbounds":[{"type":"direct","listen":"127.0.0.1","listen_port":9091}]}`
	const otherIPInbound = `{"inbounds":[{"type":"mixed","listen":"192.168.1.5","listen_port":9091}]}`
	const wildcardInbound = `{"inbounds":[{"type":"mixed","listen":"0.0.0.0","listen_port":9091}]}`
	const ipv6Wildcard = `{"inbounds":[{"type":"mixed","listen":"::","listen_port":9091}]}`

	for name, cfg := range map[string]string{
		"udpDirect":      udpDirect,
		"udpArray":       udpArray,
		"hy2Inbound":     hy2Inbound,
		"otherIPInbound": otherIPInbound,
	} {
		if ConfigHasPortConflict(cfg, 9091, true) || ConfigHasPortConflict(cfg, 9091, false) {
			t.Errorf("%s should not conflict with 127.0.0.1 TCP controller", name)
		}
	}
	for name, cfg := range map[string]string{
		"tcpDirect":       tcpDirect,
		"defaultDirect":   defaultDirect,
		"wildcardInbound": wildcardInbound,
		"ipv6Wildcard":    ipv6Wildcard,
	} {
		if !ConfigHasPortConflict(cfg, 9091, true) || !ConfigHasPortConflict(cfg, 9091, false) {
			t.Errorf("%s must conflict with 127.0.0.1 TCP controller", name)
		}
	}

	// Post-Apply effective conflicts: managed Clash replaces custom Clash on 9091 so
	// managed Native on 9091 no longer collides with the replaced custom Clash.
	const customClashOn9091 = `{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9091"}}}`
	both := Defaults()
	both.Enabled = true
	both.Port = 9090
	both.Secret = strings.Repeat("a", 16)
	both.Native = NativeSettings{Enabled: true, Port: 9091, Secret: strings.Repeat("b", 16)}
	if err := CheckEffectiveConflicts(customClashOn9091, both); err != nil {
		t.Fatalf("managed Clash takeover should eliminate conflict with managed Native: %v", err)
	}
	// Whereas when managed Clash is OFF, custom Clash on 9091 collides with managed Native on 9091.
	onlyNative := both
	onlyNative.Enabled = false
	if err := CheckEffectiveConflicts(customClashOn9091, onlyNative); err == nil {
		t.Fatal("expected native conflict against unreplaced custom clash_api")
	}
	// Duplicate custom API services on the same port must still fail.
	const dupNative = `{"services":[{"type":"api","listen":"127.0.0.1","listen_port":9091},{"type":"api","listen":"0.0.0.0","listen_port":9091}]}`
	if err := CheckEffectiveConflicts(dupNative, onlyNative); err == nil {
		t.Fatal("expected conflict for duplicate custom API services on same port")
	}
}

func TestSuppressedControllerConflictsAndOwnership(t *testing.T) {
	const customClash = `{"experimental":{"clash_api":{"external_controller":"127.0.0.1:9091"}}}`
	const customNative = `{"services":[{"type":"api","listen":"127.0.0.1","listen_port":9091}]}`
	for _, native := range []bool{false, true} {
		cfg := customClash
		s := Defaults()
		if native {
			cfg = customNative
			s.Native.SuppressCustom = true
			s.Enabled, s.Port, s.Secret = true, 9091, "clash-test-secret"
		} else {
			s.SuppressCustom = true
			s.Native.Enabled, s.Native.Secret = true, "native-test-secret"
		}
		if err := CheckEffectiveConflicts(cfg, s); err != nil {
			t.Errorf("suppressed override should not conflict with the other API: %v", err)
		}
		if IsLoopbackTCPPortHeldBySameKind(cfg, s, 9091, native) {
			t.Error("suppressed override incorrectly reported as listening")
		}
		if native {
			s.Native.Port++ // Native takeover only removes an API on the same port.
		} else {
			s.SuppressCustom = false // A user-disabled controller allows the override.
		}
		if CheckEffectiveConflicts(cfg, s) == nil || !IsLoopbackTCPPortHeldBySameKind(cfg, s, 9091, native) {
			t.Error("active override was ignored")
		}
	}
}

func TestClashCustomHost(t *testing.T) {
	validHosts := map[string]string{
		"":                "127.0.0.1",
		"  ":              "127.0.0.1",
		"localhost":       "127.0.0.1",
		"0.0.0.0":         "0.0.0.0",
		"192.168.1.20":    "192.168.1.20",
		"::1":             "::1",
		"[::1]":           "::1",
		"[0:0:0:0:0:0:0:0]": "::",
		"::":              "::",
	}
	for raw, want := range validHosts {
		got, err := NormalizeHost(raw)
		if err != nil || got != want {
			t.Errorf("NormalizeHost(%q) = (%q, %v), want (%q, nil)", raw, got, err, want)
		}
	}
	for _, bad := range []string{"http://127.0.0.1", "127.0.0.1:9090", "example.com", "[127.0.0.1]", "fe80::1%eth0", "[::1"} {
		if got, err := NormalizeHost(bad); err == nil {
			t.Errorf("NormalizeHost(%q) unexpectedly accepted -> %q", bad, got)
		}
	}

	s := Defaults()
	s.Enabled = true
	s.Host = "0.0.0.0"
	s.Port = 9090
	s.Secret = strings.Repeat("a", 16)
	var opts option.Options
	if err := s.Apply(&opts); err != nil {
		t.Fatalf("Apply(0.0.0.0) failed: %v", err)
	}
	if opts.Experimental.ClashAPI.ExternalController != "0.0.0.0:9090" {
		t.Fatalf("ExternalController = %q, want 0.0.0.0:9090", opts.Experimental.ClashAPI.ExternalController)
	}
	if opts.Experimental.ClashAPI.AccessControlAllowOrigin[0] != "http://127.0.0.1:9090" {
		t.Fatalf("LocalOrigin for wildcard = %q", opts.Experimental.ClashAPI.AccessControlAllowOrigin[0])
	}

	sV6 := s
	sV6.Host = "[::1]"
	if sV6.Address() != "[::1]:9090" || sV6.LocalOrigin() != "http://[::1]:9090" {
		t.Fatalf("IPv6 address/origin mismatch: addr=%q origin=%q", sV6.Address(), sV6.LocalOrigin())
	}

	// Same-kind reload from 127.0.0.1:9090 -> 0.0.0.0:9090 must recognize overlap as self-owned.
	active := Defaults()
	active.Enabled = true
	active.Host = "127.0.0.1"
	active.Port = 9090
	if !IsTCPPortHeldBySameKind("", active, "0.0.0.0", 9090, false) {
		t.Fatal("expected 0.0.0.0:9090 to overlap active 127.0.0.1:9090 Clash listener")
	}

	// Non-overlapping Clash host (::1:9091) should not conflict with Native on 127.0.0.1:9091.
	nonOverlap := Defaults()
	nonOverlap.Enabled = true
	nonOverlap.Host = "::1"
	nonOverlap.Port = 9091
	nonOverlap.Secret = strings.Repeat("a", 16)
	nonOverlap.Native = NativeSettings{Enabled: true, Port: 9091, Secret: strings.Repeat("b", 16)}
	if err := nonOverlap.Validate(2080); err != nil {
		t.Fatalf("non-overlapping IPv6 Clash host should not conflict with IPv4 loopback Native: %v", err)
	}
	if err := CheckEffectiveConflicts(`{}`, nonOverlap); err != nil {
		t.Fatalf("CheckEffectiveConflicts rejected non-overlapping hosts: %v", err)
	}
}
