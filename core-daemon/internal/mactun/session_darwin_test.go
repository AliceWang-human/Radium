//go:build darwin && mac_release

package mactun

import (
	"encoding/xml"
	"errors"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/macnet"
	"github.com/sagernet/sing-tun"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestMacTunPolicy(t *testing.T) {
	for _, cfg := range []macnet.TunConfig{
		{}, {MTU: 1279}, {MTU: 9001},
		{MTU: 1500, Exclude: []string{"172.19.0.0/30"}},
		{MTU: 1500, Exclude: []string{"0.0.0.0/0"}},
		{MTU: 1500, Exclude: []string{"::/0"}},
		{MTU: 1500, Exclude: []string{"10.0.0.1/8"}},
		{MTU: 1500, Exclude: []string{"-interface"}},
		{MTU: 1500, Exclude: []string{"10.0.0.0/8", "10.0.0.0/8"}},
		{MTU: 1500, Exclude: make([]string, 12)},
	} {
		// Every operation is nil. Reaching device allocation would fail.
		if _, err := openSession(cfg, network{}); err == nil {
			t.Fatalf("accepted invalid configuration %+v", cfg)
		}
	}

	lan := []string{
		"10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/15",
		"172.18.0.0/16", "172.20.0.0/14", "172.24.0.0/13", "192.168.0.0/16",
		"224.0.0.0/4", "fe80::/10", "ff00::/8",
	}
	for _, cfg := range []macnet.TunConfig{
		{MTU: 1280}, {MTU: 9000, IPv6: true},
		{MTU: 1500, Exclude: lan}, {MTU: 1500, IPv6: true, Exclude: lan},
	} {
		// Compare with the unprivileged stack without constructing a device.
		opts := tun.Options{AutoRoute: true, Inet4Address: []netip.Prefix{netip.MustParsePrefix(local4)}}
		if cfg.IPv6 {
			opts.Inet6Address = []netip.Prefix{netip.MustParsePrefix(local6)}
		}
		for _, raw := range cfg.Exclude {
			p := netip.MustParsePrefix(raw)
			if p.Addr().Is4() {
				opts.Inet4RouteExcludeAddress = append(opts.Inet4RouteExcludeAddress, p)
			} else {
				opts.Inet6RouteExcludeAddress = append(opts.Inet6RouteExcludeAddress, p)
			}
		}
		want, err := opts.BuildAutoRouteRanges(false)
		if err != nil {
			t.Fatal(err)
		}
		got, err := routePlan(cfg)
		if err != nil || len(got) == 0 || got[0].String() != "172.19.0.2/32" || !slices.Equal(got[1:], want) {
			t.Fatalf("unexpected route plan %v, expected DNS host and %v: %v", got, want, err)
		}
	}
}

func TestMacTunRouteMessages(t *testing.T) {
	plan, err := routePlan(macnet.TunConfig{MTU: 1500, IPv6: true})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	err = writeRoutes(17, plan, func(b []byte) (int, error) {
		messages, err := route.ParseRIB(route.RIBTypeRoute, b)
		if err != nil || len(messages) != 1 {
			t.Fatalf("invalid route request: %v", err)
		}
		m := messages[0].(*route.RouteMessage)
		if m.Type != unix.RTM_ADD || m.Index != 17 || m.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr).Index != 17 ||
			m.Flags&unix.RTF_UP == 0 || m.Flags&(unix.RTF_GATEWAY|unix.RTF_IFSCOPE|unix.RTF_STATIC) != 0 ||
			(m.Flags&unix.RTF_HOST != 0) != (count == 0) {
			t.Fatalf("unexpected route request: %#v", m)
		}
		count++
		return len(b), nil
	})
	if err != nil || count != len(plan) {
		t.Fatalf("wrote %d requests: %v", count, err)
	}
	count = 0
	err = writeRoutes(17, plan, func(b []byte) (int, error) {
		count++
		if count == 2 {
			return 0, unix.EEXIST
		}
		return len(b), nil
	})
	if !errors.Is(err, unix.EEXIST) || count != 2 {
		t.Fatalf("existing route must stop all edits: %d / %v", count, err)
	}
	if err := writeRoutes(17, plan, func([]byte) (int, error) { return 0, nil }); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write: %v", err)
	}
}

func TestMacTunSession(t *testing.T) {
	for _, tc := range []struct{ stage, want string }{
		{"bad_name", "close"},
		{"ipv4", "ipv4 close"},
		{"ipv6", "ipv4 ipv6 close"},
		{"aborted", "ipv4 ipv6 close"},
		{"routes", "ipv4 ipv6 routes close"},
		{"dns", "ipv4 ipv6 routes dns close"},
		{"success", "ipv4 ipv6 routes dns release close"},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			var events []string
			step := func(name string) error {
				events = append(events, name)
				if name == tc.stage {
					return errors.New(name)
				}
				return nil
			}
			mock := network{
				allocate: func(mtu uint32) (int, string, error) {
					if mtu != 1500 {
						t.Fatal("wrong queue MTU")
					}
					if tc.stage == "bad_name" {
						return 42, "utun3 -alias", nil
					}
					return 42, "utun7", nil
				},
				ifconfig: func(args ...string) error {
					switch strings.Join(args, " ") {
					case "utun7 inet 172.19.0.1/30 172.19.0.1 mtu 1500 up":
						return step("ipv4")
					case "utun7 inet6 fdfe:dcba:9877::1/126 alias":
						return step("ipv6")
					default:
						t.Fatalf("unexpected ifconfig args %q", args)
						return nil
					}
				},
				addRoutes: func(name string, prefixes []netip.Prefix) error {
					if name != "utun7" || len(prefixes) == 0 {
						t.Fatal("unexpected route parameters")
					}
					return step("routes")
				},
				publish: func() (func(), error) {
					if err := step("dns"); err != nil {
						return nil, err
					}
					return func() { step("release") }, nil
				},
				close: func(fd int) error {
					if fd != 42 {
						t.Fatal("wrong FD")
					}
					return step("close")
				},
			}
			s, err := openSession(macnet.TunConfig{MTU: 1500, IPv6: true}, mock)
			if err == nil {
				if s.FD() != 42 || strings.Join(events, " ") != "ipv4 ipv6" {
					t.Fatalf("unexpected open side effects: %v", events)
				}
				if tc.stage != "aborted" {
					err = s.Start()
					if err == nil && (s.FD() != 42 || s.Start() != nil) {
						t.Fatal("start did not retain the session")
					}
				}
				if s.Close() != nil || s.Close() != nil || s.FD() != -1 || !errors.Is(s.Start(), os.ErrClosed) {
					t.Fatal("expected idempotent close")
				}
			}
			if (err == nil) != (tc.stage == "success" || tc.stage == "aborted") || strings.Join(events, " ") != tc.want {
				t.Fatalf("got %v / %v, expected %s", events, err, tc.want)
			}
		})
	}
}

func TestMacTunResolverLifecycle(t *testing.T) {
	// Substitute all framework calls, including store creation and teardown.
	var releases []uintptr
	var refuse bool
	api := systemConfiguration{
		stringCreate: func(_ uintptr, key string, _ uint32) uintptr {
			if key != macnet.DNSKey {
				t.Fatal("unexpected service key")
			}
			return 1
		},
		dataCreate: func(_ uintptr, raw string, size int) uintptr {
			var plist struct {
				Keys   []string `xml:"dict>key"`
				Arrays []string `xml:"dict>array>string"`
			}
			if size != len(raw) || xml.Unmarshal([]byte(raw), &plist) != nil ||
				!slices.Equal(plist.Keys, []string{"ServerAddresses", "SupplementalMatchDomains", "SearchOrder"}) ||
				!slices.Equal(plist.Arrays, []string{"172.19.0.2", ""}) {
				t.Fatalf("unexpected resolver: %s", raw)
			}
			return 2
		},
		parsePlist:  func(_, _, _, _, _ uintptr) uintptr { return 3 },
		createStore: func(_, _, _, _ uintptr) uintptr { return 4 },
		addTemporary: func(store, key, resolver uintptr) bool {
			if store != 4 || key != 1 || resolver != 3 {
				t.Fatal("invalid store arguments")
			}
			return !refuse
		},
		release: func(ref uintptr) { releases = append(releases, ref) },
	}
	stop, err := api.publish()
	if err != nil || stop == nil || !slices.Equal(releases, []uintptr{3, 2, 1}) {
		t.Fatalf("registration: %v / %v", releases, err)
	}
	stop()
	stop()
	if !slices.Equal(releases, []uintptr{3, 2, 1, 4}) {
		t.Fatalf("release: %v", releases)
	}
	refuse, releases = true, nil
	if stop, err := api.publish(); err == nil || stop != nil || !slices.Equal(releases, []uintptr{4, 3, 2, 1}) {
		t.Fatalf("failed registration: %v / %v", releases, err)
	}
}
