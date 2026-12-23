//go:build darwin && mac_release

package engine

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"github.com/hacrubin/hacbox/core-daemon/internal/macnet"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
	"golang.org/x/sys/unix"
)

// Use sing-box's public device factory only for a validated desktop TUN.
// Routing, process lookup and interface monitoring remain native to sing-box.
type macPlatform struct{ live *atomic.Bool }

func withManagedTun(ctx context.Context, live *atomic.Bool) context.Context {
	return service.ContextWith[adapter.PlatformInterface](ctx, macPlatform{live})
}

func (macPlatform) Initialize(adapter.NetworkManager) error                { return nil }
func (macPlatform) UsePlatformInterface() bool                             { return true }
func (macPlatform) ProcessPlatformOptions(option.TunPlatformOptions) error { return nil }

func (p macPlatform) OpenInterface(o *tun.Options, _ option.TunPlatformOptions) (tun.Tun, error) {
	cfg := macnet.TunConfig{MTU: o.MTU, IPv6: len(o.Inet6Address) > 0}
	for _, set := range [][]netip.Prefix{o.Inet4RouteExcludeAddress, o.Inet6RouteExcludeAddress} {
		for _, prefix := range set {
			cfg.Exclude = append(cfg.Exclude, prefix.String())
		}
	}
	session, fd, err := macnet.OpenTunnel(cfg)
	if err != nil {
		return nil, err
	}
	name, err := unix.GetsockoptString(fd, 2, 2) // SYSPROTO_CONTROL, UTUN_OPT_IFNAME
	if err != nil {
		name = ""
	}
	return p.adopt(o, session, fd, name)
}

type deviceSession interface {
	Start(func()) error
	Close() error
}

func (p macPlatform) adopt(o *tun.Options, session deviceSession, fd int, name string) (tun.Tun, error) {
	if name == "" || o.InterfaceMonitor == nil {
		unix.Close(fd)
		session.Close()
		return nil, macnet.ErrTun
	}
	o.Name = name
	opts := *o
	opts.FileDescriptor = fd
	opts.EXP_ExternalConfiguration = true
	// The privileged side already configured the packet queue.
	opts.EXP_MultiPendingPackets = false
	native, err := tun.New(opts)
	if err != nil {
		unix.Close(fd)
		session.Close()
		return nil, macnet.ErrTun
	}
	device, ok := native.(*tun.NativeTun)
	if !ok {
		native.Close()
		session.Close()
		return nil, macnet.ErrTun
	}
	o.InterfaceMonitor.RegisterMyInterface(name)
	return &managedDevice{NativeTun: device, session: session, live: p.live}, nil
}

// Embedding the native device preserves Darwin batch IO and gVisor support.
type managedDevice struct {
	*tun.NativeTun
	session deviceSession
	live    *atomic.Bool
	once    sync.Once
	err     error
}

func (d *managedDevice) Start() error {
	if err := d.NativeTun.Start(); err != nil {
		return err
	}
	// sing-box invokes this only once the packet stack is ready.
	d.live.Store(true)
	err := d.session.Start(func() { _ = d.Close() })
	if err != nil {
		d.Close()
		return err
	}
	if !d.live.Load() {
		return macnet.ErrLost
	}
	return nil
}

func (d *managedDevice) Close() error {
	d.once.Do(func() {
		d.live.Store(false)
		d.err = errors.Join(d.session.Close(), d.NativeTun.Close())
	})
	return d.err
}

// These adapters are opt-in. No shell, bridge, neighbor, Wi-Fi, account,
// notification or default-interface operation is delegated to the service.
func (macPlatform) UsePlatformAutoDetectInterfaceControl() bool { return false }
func (macPlatform) AutoDetectInterfaceControl(int) error        { return os.ErrInvalid }
func (macPlatform) UsePlatformDefaultInterfaceMonitor() bool    { return false }
func (macPlatform) CreateDefaultInterfaceMonitor(logger.Logger) tun.DefaultInterfaceMonitor {
	return nil
}
func (macPlatform) UsePlatformNetworkInterfaces() bool                     { return false }
func (macPlatform) NetworkInterfaces() ([]adapter.NetworkInterface, error) { return nil, os.ErrInvalid }
func (macPlatform) UnderNetworkExtension() bool                            { return false }
func (macPlatform) NetworkExtensionIncludeAllNetworks() bool               { return false }
func (macPlatform) ClearDNSCache()                                         {}
func (macPlatform) RequestPermissionForWIFIState() error                   { return os.ErrInvalid }
func (macPlatform) ReadWIFIState(context.Context) adapter.WIFIState        { return adapter.WIFIState{} }
func (macPlatform) UsePlatformConnectionOwnerFinder() bool                 { return false }
func (macPlatform) FindConnectionOwner(*adapter.FindConnectionOwnerRequest) (*adapter.ConnectionOwner, error) {
	return nil, os.ErrInvalid
}
func (macPlatform) UsePlatformWIFIMonitor() bool                              { return false }
func (macPlatform) UsePlatformNotification() bool                             { return false }
func (macPlatform) SendNotification(*adapter.Notification) error              { return os.ErrInvalid }
func (macPlatform) CancelNotification(string, int32) error                    { return os.ErrInvalid }
func (macPlatform) MyInterfaceAddress() []netip.Addr                          { return nil }
func (macPlatform) UsePlatformNeighborResolver() bool                         { return false }
func (macPlatform) StartNeighborMonitor(adapter.NeighborUpdateListener) error { return os.ErrInvalid }
func (macPlatform) CloseNeighborMonitor(adapter.NeighborUpdateListener) error { return nil }
func (macPlatform) UsePlatformShell() bool                                    { return false }
func (macPlatform) CheckPlatformShell() error                                 { return os.ErrInvalid }
func (macPlatform) OpenShellSession(*adapter.PlatformUser, string, []string, string, int32, int32) (adapter.ShellSession, error) {
	return nil, os.ErrInvalid
}
func (macPlatform) LookupUser(string) (*adapter.PlatformUser, error) { return nil, os.ErrInvalid }
func (macPlatform) LookupSFTPServer() (string, error)                { return "", os.ErrInvalid }
func (macPlatform) ReadSystemSSHHostKey() ([]byte, error)            { return nil, os.ErrInvalid }
func (macPlatform) TailscaleHostname() string                        { return "" }
func (macPlatform) UsePlatformBridge() bool                          { return false }
func (macPlatform) CreateBridge(adapter.BridgeOptions) (adapter.BridgeSession, error) {
	return nil, os.ErrInvalid
}
