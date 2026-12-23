//go:build darwin && mac_release && with_gvisor

package engine

import (
	"sync/atomic"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/macnet"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/service"
	"golang.org/x/sys/unix"
)

type localDevice struct {
	macPlatform
	started, closed int
	peer            int
	lost            func()
	fail            bool
}

func (d *localDevice) OpenInterface(o *tun.Options, _ option.TunPlatformOptions) (tun.Tun, error) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		return nil, err
	}
	d.peer = fds[1]
	return d.adopt(o, d, fds[0], "utunFixture")
}
func (d *localDevice) Start(lost func()) error {
	d.started++
	d.lost = lost
	if d.fail {
		return macnet.ErrTun
	}
	return nil
}
func (d *localDevice) Close() error {
	d.closed++
	return unix.Close(d.peer)
}

// Drive the actual sing-box inbound and gVisor stack over an anonymous
// datagram socket. No utun, default route, DNS registration or admin action.
func TestMacManagedDeviceLifecycle(t *testing.T) {
	for _, mode := range []string{"stop", "lost", "refused"} {
		t.Run(mode, func(t *testing.T) {
			ctx := New(t.TempDir(), t.TempDir()).newBaseContext()
			var live atomic.Bool
			dev := &localDevice{macPlatform: macPlatform{&live}, fail: mode == "refused"}
			ctx = service.ContextWith[adapter.PlatformInterface](ctx, dev)
			const cfg = `{"inbounds":[{"type":"tun","tag":"tun-in","address":["172.19.0.1/30"],"mtu":1500,"stack":"gvisor","auto_route":true,"udp_timeout":"1m"}],"dns":{"servers":[{"type":"local"}]},"route":{"auto_detect_interface":true,"rules":[{"port":53,"action":"hijack-dns"}]}}`
			opts, e := parseNetworkOptions(ctx, cfg, true)
			if e != nil {
				t.Fatal(e)
			}
			app, e := box.New(box.Options{Context: ctx, Options: opts})
			if e != nil {
				t.Fatal(e)
			}
			e = app.Start()
			if dev.started != 1 || live.Load() == dev.fail || (e != nil) != dev.fail {
				app.Close()
				t.Fatalf("started=%d, live=%v, error=%v", dev.started, live.Load(), e)
			}
			if mode == "lost" {
				dev.lost()
				if live.Load() {
					t.Fatal("lost session remained active")
				}
			}
			_ = app.Close()
			if dev.closed != 1 || live.Load() {
				t.Fatalf("released %d times, live=%v", dev.closed, live.Load())
			}
		})
	}
}
