package amneziawg

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	awg "github.com/metacubex/amneziawg-go/device"
	"github.com/metacubex/wireguard-go/device"
	"github.com/metacubex/wireguard-go/tun"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/wireguard"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type Options struct {
	option.WireGuardEndpointOptions
	Amnezia map[string]string `json:"amnezia"`
}

func Register(registry *endpoint.Registry) {
	endpoint.Register[Options](registry, "amneziawg", newEndpoint)
}

type client struct {
	endpoint.Adapter
	logger  log.ContextLogger
	dns     adapter.DNSRouter
	stack   wireguard.Device
	bind    *clientBind
	config  string
	mu      sync.Mutex
	bindMu  sync.Mutex
	started atomic.Bool
	device  *awg.Device
}

func newEndpoint(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Endpoint, error) {
	if options.System || options.ListenPort != 0 || len(options.Peers) != 1 || len(options.Address) == 0 {
		return nil, E.New("AmneziaWG requires one peer and a userspace interface address")
	}
	peer := options.Peers[0]
	server := M.ParseSocksaddrHostPort(peer.Address, peer.Port)
	if !server.IsValid() || server.Port == 0 || len(peer.AllowedIPs) == 0 || len(peer.Reserved) > 0 {
		return nil, E.New("invalid AmneziaWG peer or conflicting reserved bytes")
	}
	config, err := deviceConfig(options, peer)
	if err != nil {
		return nil, err
	}
	d, err := dialer.New(ctx, options.DialerOptions, server.IsDomain())
	if err != nil {
		return nil, err
	}
	if options.MTU == 0 {
		options.MTU = 1280
	}
	stack, err := wireguard.NewDevice(wireguard.DeviceOptions{
		Context:        ctx,
		Logger:         logger,
		MTU:            options.MTU,
		Address:        options.Address,
		AllowedAddress: peer.AllowedIPs,
	})
	if err != nil {
		return nil, err
	}
	return &client{
		Adapter: endpoint.NewAdapterWithDialerOptions("amneziawg", tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		logger:  logger,
		dns:     service.FromContext[adapter.DNSRouter](ctx),
		bind:    &clientBind{ctx: ctx, dialer: d, server: server},
		stack:   stack,
		config:  config,
	}, nil
}

const (
	maxAWGCount              = 128
	maxAWGPaddingOrJunkBytes = 8192
	maxAWGHandshakeJunkBytes = 256 * 1024
)

func deviceConfig(o Options, peer option.WireGuardPeer) (string, error) {
	var ipc strings.Builder
	writeKey := func(name, raw string) error {
		key, err := base64.StdEncoding.DecodeString(raw)
		if err != nil || len(key) != 32 {
			return E.New("invalid AmneziaWG ", name)
		}
		fmt.Fprintf(&ipc, "%s=%s\n", name, hex.EncodeToString(key))
		return nil
	}
	if err := writeKey("private_key", o.PrivateKey); err != nil {
		return "", err
	}
	if len(o.Amnezia) == 0 {
		return "", E.New("missing AmneziaWG options")
	}
	normalized := make(map[string]string, len(o.Amnezia))
	keys := make([]string, 0, len(o.Amnezia))
	var jc, jmin, jmax uint64
	for rawKey, value := range o.Amnezia {
		key := strings.ToLower(strings.TrimSpace(rawKey))
		if _, dup := normalized[key]; dup {
			return "", E.New("duplicate AmneziaWG option: ", key)
		}
		if strings.ContainsAny(value, "\r\n\x00") || len(value) > 4096 || value == "" {
			return "", E.New("invalid AmneziaWG option value")
		}
		switch key {
		case "jc", "jmin", "jmax", "s1", "s2", "s3", "s4":
			n, err := strconv.ParseUint(value, 10, 16)
			if err != nil || n > maxAWGPaddingOrJunkBytes || (key == "jc" && n > maxAWGCount) {
				return "", E.New("invalid AmneziaWG ", key)
			}
			switch key {
			case "jc":
				jc = n
			case "jmin":
				jmin = n
			case "jmax":
				jmax = n
			}
		case "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5":
		default:
			return "", E.New("unsupported AmneziaWG option: ", key)
		}
		normalized[key] = value
		keys = append(keys, key)
	}
	// amneziawg-go computes uint32(jmax - jmin) without checking order and allocates
	// all jc junk buffers upfront during handshake. Guard both underflow and memory budget.
	if jmin > jmax {
		return "", E.New("invalid AmneziaWG jmin exceeds jmax")
	}
	if jc*jmax > maxAWGHandshakeJunkBytes {
		return "", E.New("AmneziaWG junk packet budget exceeded")
	}
	slices.Sort(keys)
	for _, key := range keys {
		fmt.Fprintf(&ipc, "%s=%s\n", key, normalized[key])
	}
	if err := writeKey("public_key", peer.PublicKey); err != nil {
		return "", err
	}
	if peer.PreSharedKey != "" {
		if err := writeKey("preshared_key", peer.PreSharedKey); err != nil {
			return "", err
		}
	}
	for _, prefix := range peer.AllowedIPs {
		fmt.Fprintf(&ipc, "allowed_ip=%s\n", prefix)
	}
	fmt.Fprintf(&ipc, "persistent_keepalive_interval=%d\nendpoint=peer\n", peer.PersistentKeepaliveInterval)
	return ipc.String(), nil
}

// The userspace stack has no OS link events. The endpoint lifecycle drives Up and Close.
type stackDevice struct {
	wireguard.Device
	events chan tun.Event
}

func (d *stackDevice) Events() <-chan tun.Event { return d.events }
func (d *stackDevice) Close() error {
	close(d.events)
	return d.Device.Close()
}

func (c *client) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		scope.Add(func() error {
			c.bindMu.Lock()
			c.started.Store(false)
			c.bindMu.Unlock()
			c.mu.Lock()
			dev := c.device
			c.device = nil
			c.mu.Unlock()
			if dev == nil {
				return c.stack.Close()
			}
			dev.Close()
			return nil
		})
	case adapter.StartStatePostStart:
		c.mu.Lock()
		t := &stackDevice{Device: c.stack, events: make(chan tun.Event)}
		dev := awg.NewDevice(t, c.bind, device.NewLogger(device.LogLevelSilent, ""), 2)
		if err := dev.IpcSet(c.config); err != nil {
			c.mu.Unlock()
			dev.Close()
			return E.Cause(err, "configure AmneziaWG")
		}
		if err := dev.Up(); err != nil {
			c.mu.Unlock()
			dev.Close()
			return err
		}
		c.device = dev
		c.config = ""
		c.started.Store(true)
		c.mu.Unlock()
		return nil
	}
	return nil
}

func (c *client) MultiplexEnabled() bool {
	return true
}

func (c *client) InterfaceUpdated(ctx context.Context) {
	if !c.started.Load() {
		return
	}
	go c.updateBind(ctx)
}

func (c *client) updateBind(ctx context.Context) {
	c.bindMu.Lock()
	defer c.bindMu.Unlock()
	if (ctx != nil && ctx.Err() != nil) || !c.started.Load() {
		return
	}
	c.mu.Lock()
	dev := c.device
	c.mu.Unlock()
	if dev == nil {
		return
	}
	if err := dev.BindUpdate(); err != nil && c.logger != nil {
		c.logger.Error(E.Cause(err, "update AmneziaWG bind"))
	}
}

func (c *client) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	if !c.started.Load() {
		return nil, os.ErrInvalid
	}
	if !dest.IsValid() {
		return nil, E.New("invalid destination")
	}
	if !dest.IsDomain() {
		return c.stack.DialContext(ctx, network, dest)
	}
	ips, err := c.dns.Lookup(ctx, dest.Fqdn, adapter.DNSQueryOptions{})
	if err != nil {
		return nil, err
	}
	return N.DialSerial(ctx, c.stack, network, dest, ips)
}

func (c *client) ListenPacket(ctx context.Context, dest M.Socksaddr) (net.PacketConn, error) {
	if !c.started.Load() {
		return nil, os.ErrInvalid
	}
	if !dest.IsValid() {
		return nil, E.New("invalid destination")
	}
	if !dest.IsDomain() {
		return c.stack.ListenPacket(ctx, dest)
	}
	ips, err := c.dns.Lookup(ctx, dest.Fqdn, adapter.DNSQueryOptions{})
	if err != nil {
		return nil, err
	}
	pc, addr, err := N.ListenSerial(ctx, c.stack, dest, ips)
	if err != nil {
		return nil, err
	}
	return bufio.NewNATPacketConn(bufio.NewPacketConn(pc), M.SocksaddrFrom(addr, dest.Port), dest), nil
}
