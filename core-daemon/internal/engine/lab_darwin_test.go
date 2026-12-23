package engine

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/controller"
	"github.com/sagernet/sing-box/option"
)

func TestMacLabRejectUnmanagedSystemChanges(t *testing.T) {
	ctx := New(t.TempDir(), t.TempDir()).newBaseContext()
	for _, kind := range []string{"mixed", "http"} {
		cfg := fmt.Sprintf(`{"inbounds":[{"type":"%s","listen_port":17890,"set_system_proxy":true}]}`, kind)
		if _, err := parseSingBoxOptions(ctx, cfg); !errors.Is(err, model.ErrLabSystemProxy) || !strings.Contains(err.Error(), "set_system_proxy") {
			t.Fatalf("%s inbound could take over proxies: %v", kind, err)
		}
	}
	const tun = `{"inbounds":[{"type":"tun","auto_route":true,"address":["172.19.0.1/30"]}]}`
	wantErr := model.ErrLabTUN
	if model.IsMacRelease() {
		wantErr = errMacTunDisabled
	}
	if _, err := parseSingBoxOptions(ctx, tun); !errors.Is(err, wantErr) {
		t.Fatal("probe or imported profile could start TUN", err)
	}
}

func TestMacLabOnlyLoopbackListeners(t *testing.T) {
	e := New(t.TempDir(), t.TempDir())
	ctx := e.newBaseContext()
	for _, raw := range []string{
		`{"inbounds":[{"type":"mixed","listen":"0.0.0.0","listen_port":17890}]}`,
		`{"inbounds":[{"type":"http","listen":"::","listen_port":17890}]}`,
		`{"inbounds":[{"type":"mixed","listen":"127.0.0.1"},{"type":"socks","listen":"192.0.2.1"}]}`,
		`{"services":[{"type":"api","listen":"::ffff:192.0.2.1","listen_port":9091}]}`,
		`{"experimental":{"clash_api":{"external_controller":"0.0.0.0:9090"}}}`,
		`{"experimental":{"v2ray_api":{"listen":"[::]:9092"}}}`,
		`{"experimental":{"debug":{"listen":":9093"}}}`,
	} {
		if _, err := parseSingBoxOptions(ctx, raw); !errors.Is(err, model.ErrLabLAN) {
			t.Fatalf("expected LAN listener rejection for %s: %v", raw, err)
		}
	}
	const local = `{"inbounds":[{"type":"mixed","listen_port":17890},{"type":"socks","listen":"::1","listen_port":17891},{"type":"http","listen":"127.0.0.1","listen_port":17892}],"outbounds":[{"type":"direct","tag":"direct"}],"experimental":{"clash_api":{"external_controller":"[::1]:9090"}}}`
	opts, err := parseSingBoxOptions(ctx, local)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range opts.Inbounds {
		host := in.Options.(option.ListenOptionsWrapper).TakeListenOptions().Listen
		if host == nil || !netip.Addr(*host).IsLoopback() {
			t.Fatal("missing explicit loopback address")
		}
	}
	c := controller.Settings{Enabled: true, Host: "192.0.2.1", Port: 9090, Secret: "offline-only"}
	if err := e.CheckConfigWithController(local, c); !errors.Is(err, model.ErrLabLAN) {
		t.Fatalf("non-local managed controller accepted: %v", err)
	}
}

func TestMacLabEndpointsStayInUserspace(t *testing.T) {
	for _, options := range []any{
		&option.WireGuardEndpointOptions{System: true},
		&option.OpenConnectEndpointOptions{System: true},
		&option.OpenVPNClientEndpointOptions{OpenVPNEndpointOptions: option.OpenVPNEndpointOptions{System: true}},
		&option.OpenVPNServerEndpointOptions{OpenVPNEndpointOptions: option.OpenVPNEndpointOptions{System: true}},
		&option.TailscaleEndpointOptions{SystemInterface: true},
	} {
		if err := validateLabListeners(option.Options{Endpoints: []option.Endpoint{{Options: options}}}); !errors.Is(err, model.ErrLabTUN) {
			t.Fatalf("system device accepted for %T: %v", options, err)
		}
	}
	for _, options := range []any{&option.WireGuardEndpointOptions{}, &option.OpenConnectEndpointOptions{}, &option.OpenVPNClientEndpointOptions{}, &option.TailscaleEndpointOptions{}} {
		if err := validateLabListeners(option.Options{Endpoints: []option.Endpoint{{Options: options}}}); err != nil {
			t.Fatalf("user-space profile rejected for %T: %v", options, err)
		}
	}
}

func TestMacLabProbeRequiresMatchingListener(t *testing.T) {
	e := New(t.TempDir(), t.TempDir())
	for _, test := range []struct {
		body string
		ok   bool
	}{
		{`{"type":"mixed","listen":"127.0.0.1","listen_port":17890}`, true},
		{`{"type":"mixed","listen_port":17890}`, true},
		{`{"type":"mixed","listen":"0.0.0.0","listen_port":17890}`, false},
		{`{"type":"mixed","listen":"::1","listen_port":17890}`, false},
		{`{"type":"mixed","listen":"127.0.0.1","listen_port":2080}`, false},
		{`{"type":"mixed","listen_port":17890,"users":[{"username":"test","password":"test"}]}`, false},
		{`{"type":"mixed","listen_port":17890,"tls":{"enabled":true}}`, false},
		{`{"type":"http","listen_port":17890}`, false},
		{"", false},
	} {
		if err := e.CheckMixedProxy(`{"inbounds":[`+test.body+`]}`, 17890); (err == nil) != test.ok {
			t.Fatalf("listener %s returned %v", test.body, err)
		}
	}
}
