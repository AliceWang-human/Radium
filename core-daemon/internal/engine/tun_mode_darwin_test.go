package engine

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/controller"
	"github.com/sagernet/sing-box/option"
)

// Exercise the live topology builder and the full core configuration checker.
// Never call Start, create a system device or publish a DNS entry.
func TestMacTunDesktopConfigs(t *testing.T) {
	e := New(t.TempDir(), t.TempDir())
	if os.Getuid() != 0 && os.Geteuid() != 0 && checkTunAuthorization() == nil {
		t.Fatal("a normal desktop process should not be authorized for TUN")
	}
	for _, test := range []struct {
		stack  string
		mtu    int
		ipv6   string
		bypass bool
	}{
		{"gvisor", 1500, "DISABLE", true},
		{"mixed", 1280, "PREFER", false},
		{"system", 9000, "PREFER", true},
	} {
		t.Run(test.stack, func(t *testing.T) {
			s := model.DefaultAppSettings()
			s.TunEnabled, s.BypassLan, s.OutboundMode = true, test.bypass, "DIRECT"
			s.TunStack, s.TunMtu, s.Ipv6Mode = test.stack, test.mtu, test.ipv6
			topology, err := config.BuildRuntimeConfigWithTopology(-1, nil, nil, s, nil, nil, "")
			if err != nil {
				t.Fatal(err)
			}
			for _, cfg := range []string{topology.ConfigJSON} {
				if _, err := parseNetworkOptions(e.newBaseContext(), cfg, false); err == nil {
					t.Fatal("TUN from a profile bypassed the local switch")
				}
				err := e.CheckConfigWithNetworkMode(cfg, controller.Settings{}, true)
				if !model.IsMacRelease() {
					if !errors.Is(err, model.ErrLabTUN) {
						t.Fatalf("Lab did not refuse a TUN request: %v", err)
					}
					continue
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := e.CheckMixedProxy(cfg, s.MixedPort); err != nil {
					t.Fatalf("mixed listener was lost: %v", err)
				}
				opts, err := parseNetworkOptions(e.newBaseContext(), cfg, true)
				if err != nil {
					t.Fatal(err)
				}
				in := opts.Inbounds[0].Options.(*option.TunInboundOptions)
				if in.Stack != test.stack || int(in.MTU) != test.mtu || (len(in.Address) == 2) != (test.ipv6 == "PREFER") ||
					(len(in.RouteExcludeAddress) != 0) != test.bypass {
					t.Fatal("stack, MTU, addresses, or LAN exclusions changed")
				}
			}
		})
	}
	if e.IsRunning() || e.ManagedTunActive() {
		t.Fatal("configuration check opened a live device or DNS resolver")
	}
}

func TestMacTunImportedOptions(t *testing.T) {
	const inbound = `{"type":"tun","tag":"tun-in","address":["172.19.0.1/30"],"mtu":1500,"stack":"gvisor","auto_route":true,"udp_timeout":"1m"}`
	const cfg = `{"inbounds":[` + inbound + `],"dns":{"servers":[{"type":"local"}]},"route":{"auto_detect_interface":true,"rules":[{"port":53,"action":"hijack-dns"}]}}`
	ctx := New(t.TempDir(), t.TempDir()).newBaseContext()
	raw, err := decodeListeners(ctx, cfg)
	if !model.IsMacRelease() {
		if !errors.Is(err, model.ErrLabTUN) {
			t.Fatal("Lab accepted imported device")
		}
		if _, err := parseNetworkOptions(ctx, "{}", true); !errors.Is(err, model.ErrLabTUN) {
			t.Fatal("Lab accepted enabled switch without an inbound")
		}
		return
	}
	if err != nil || validateMacTun(raw, *model.DesktopNetwork(), true) != nil {
		t.Fatal("invalid fixture", err)
	}
	if _, err := parseSingBoxOptions(ctx, cfg); !errors.Is(err, errMacTunDisabled) {
		t.Fatal("untagged probe could change routing", err)
	}
	for _, pair := range [][2]string{
		{inbound, ""},
		{inbound, inbound + "," + inbound},
		{"tun-in", "other"},
		{"172.19.0.1/30", "10.11.0.1/24"},
		{"1500", "1279"},
		{"1500", "9001"},
		{"gvisor", "legacy"},
		{`"mtu":1500`, `"mtu":1500,"interface_name":"utun0"`},
		{`"mtu":1500`, `"mtu":1500,"dns_mode":"disabled"`},
		{`"mtu":1500`, `"mtu":1500,"dns_address":["192.0.2.53"]`},
		{`"mtu":1500`, `"mtu":1500,"route_exclude_address":["0.0.0.0/0"]`},
		{`"mtu":1500`, `"mtu":1500,"route_address":["192.0.2.0/24"]`},
		{`"auto_route":true`, `"auto_route":false`},
		{`"auto_detect_interface":true`, `"auto_detect_interface":false`},
		{`"port":53`, `"port":853`},
		{`"port":53`, `"port":53,"invert":true`},
		{`{"type":"local"}`, ""},
	} {
		candidate := strings.Replace(cfg, pair[0], pair[1], 1)
		if candidate == cfg {
			t.Fatalf("fixture replacement missed %q", pair[0])
		}
		if _, err := parseNetworkOptions(ctx, candidate, true); err == nil {
			t.Errorf("accepted unsafe replacement %q", pair[1])
		}
	}
}
