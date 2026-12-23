package mieruoutbound

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	mieruclient "github.com/enfein/mieru/v3/apis/client"
	mierucommon "github.com/enfein/mieru/v3/apis/common"
	mierumodel "github.com/enfein/mieru/v3/apis/model"
	mierutp "github.com/enfein/mieru/v3/apis/trafficpattern"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/service"
	"google.golang.org/protobuf/proto"
)

const TypeMieru = "mieru"

// MieruDialerOptions configures an optional front-proxy dialer (matching Mieru protobuf ClientDialer).
type MieruDialerOptions struct {
	Protocol           string `json:"protocol,omitempty"`             // "socks5"
	Host               string `json:"host,omitempty"`
	Port               uint16 `json:"port,omitempty"`
	Socks5UDPAssociate bool   `json:"socks5_udp_associate,omitempty"`
	Username           string `json:"username,omitempty"`
	Password           string `json:"password,omitempty"`
}

// OutboundOptions configures a Mieru proxy outbound compatible with Mihomo/Mita servers.
type OutboundOptions struct {
	option.DialerOptions
	option.ServerOptions
	PortRange      string              `json:"port_range,omitempty"`
	Transport      string              `json:"transport,omitempty"`       // "TCP" | "UDP"
	Username       string              `json:"username,omitempty"`
	Password       string              `json:"password,omitempty"`
	Multiplexing   string              `json:"multiplexing,omitempty"`    // MULTIPLEXING_OFF | LOW | MIDDLE | HIGH
	HandshakeMode  string              `json:"handshake_mode,omitempty"`  // HANDSHAKE_STANDARD | HANDSHAKE_NO_WAIT
	TrafficPattern string              `json:"traffic_pattern,omitempty"` // base64 protobuf
	MTU            int                 `json:"mtu,omitempty"`
	Dialer         *MieruDialerOptions `json:"dialer,omitempty"`
}

// RegisterOutbound registers the "mieru" outbound type on sing-box's outbound registry.
func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[OutboundOptions](registry, TypeMieru, NewOutbound)
}

var (
	_ adapter.Outbound                = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	ctx           context.Context
	logger        logger.ContextLogger
	clientConfig  *mieruclient.ClientConfig
	mu            sync.Mutex
	client        mieruclient.Client
	closed        bool
}

func NewOutbound(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options OutboundOptions) (adapter.Outbound, error) {
	server := strings.TrimSpace(options.Server)
	if server == "" {
		return nil, E.New("mieru: missing server")
	}
	portRange := strings.TrimSpace(options.PortRange)
	if options.ServerPort == 0 && portRange == "" {
		return nil, E.New("mieru: missing server_port or port_range")
	}
	if options.ServerPort != 0 && portRange != "" {
		return nil, E.New("mieru: server_port and port_range cannot both be set")
	}
	if strings.TrimSpace(options.Username) == "" {
		return nil, E.New("mieru: missing username")
	}
	if options.Password == "" {
		return nil, E.New("mieru: missing password")
	}

	protoEnum, err := parseTransportProtocol(options.Transport)
	if err != nil {
		return nil, err
	}
	muxLevel, err := parseMultiplexingLevel(options.Multiplexing)
	if err != nil {
		return nil, err
	}
	hsMode, err := parseHandshakeMode(options.HandshakeMode)
	if err != nil {
		return nil, err
	}

	var trafficPat *mierupb.TrafficPattern
	if tp := strings.TrimSpace(options.TrafficPattern); tp != "" {
		decoded, err := mierutp.Decode(tp)
		if err != nil {
			return nil, E.Cause(err, "mieru: invalid traffic_pattern")
		}
		trafficPat = decoded
	}

	binding := &mierupb.PortBinding{
		Protocol: protoEnum.Enum(),
	}
	if portRange != "" {
		binding.PortRange = proto.String(portRange)
	} else {
		binding.Port = proto.Int32(int32(options.ServerPort))
	}

	endpoint := &mierupb.ServerEndpoint{
		PortBindings: []*mierupb.PortBinding{binding},
	}
	if ip := net.ParseIP(server); ip != nil {
		endpoint.IpAddress = proto.String(server)
	} else {
		endpoint.DomainName = proto.String(server)
	}

	profile := &mierupb.ClientProfile{
		ProfileName: proto.String(tag),
		User: &mierupb.User{
			Name:     proto.String(options.Username),
			Password: proto.String(options.Password),
		},
		Servers:       []*mierupb.ServerEndpoint{endpoint},
		Multiplexing:  &mierupb.MultiplexingConfig{Level: muxLevel.Enum()},
		HandshakeMode: hsMode.Enum(),
	}
	if options.MTU > 0 {
		profile.Mtu = proto.Int32(int32(options.MTU))
	}
	if trafficPat != nil {
		profile.TrafficPattern = trafficPat
	}

	var (
		frontDialerHost string
		remoteIsDomain  = options.ServerIsDomain()
	)
	if d := options.Dialer; d != nil {
		if !strings.EqualFold(strings.TrimSpace(d.Protocol), "socks5") {
			return nil, E.New("mieru: unsupported dialer protocol: ", d.Protocol)
		}
		frontDialerHost = strings.TrimSpace(d.Host)
		if frontDialerHost == "" {
			return nil, E.New("mieru: dialer host is empty")
		}
		if d.Port == 0 {
			return nil, E.New("mieru: dialer port is invalid")
		}
		if (d.Username != "") != (d.Password != "") {
			return nil, E.New("mieru: dialer socks5 username and password must both be set")
		}
		if !M.ParseAddr(frontDialerHost).IsValid() {
			remoteIsDomain = true
		}
	}

	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   remoteIsDomain,
		ResolverOnDetour: true,
	})
	if err != nil {
		return nil, err
	}

	dnsRouter := service.FromContext[adapter.DNSRouter](ctx)
	var queryOpts adapter.DNSQueryOptions
	if rd, ok := outboundDialer.(dialer.ResolveDialer); ok {
		queryOpts = rd.QueryOptions()
	}

	var (
		streamDialer mierucommon.Dialer       = &singDialerAdapter{dialer: outboundDialer}
		packetDialer mierucommon.PacketDialer = &singPacketDialerAdapter{dialer: outboundDialer}
	)
	if d := options.Dialer; d != nil {
		socksAddr := M.ParseSocksaddrHostPort(frontDialerHost, d.Port)
		baseDialer := &socksBindFallbackDialer{Dialer: outboundDialer, proxyServer: socksAddr}
		socksClient := socks.NewClient(baseDialer, socksAddr, socks.Version5, d.Username, d.Password)
		socksClient.SetHandshakeTimeout(C.TCPTimeout)
		streamDialer = &singDialerAdapter{dialer: socksClient}
		if d.Socks5UDPAssociate {
			packetDialer = &singPacketDialerAdapter{dialer: socksClient}
		} else {
			// Never silently fall back to direct UDP when a front-proxy dialer is configured.
			packetDialer = &disabledPacketDialerAdapter{reason: "mieru: dialer socks5_udp_associate is disabled"}
		}
	}

	clientCfg := &mieruclient.ClientConfig{
		Profile:      profile,
		Dialer:       streamDialer,
		PacketDialer: packetDialer,
		Resolver:     &singResolverAdapter{dnsRouter: dnsRouter, queryOpts: queryOpts},
		DNSConfig:    &mierucommon.ClientDNSConfig{BypassDialerDNS: true},
	}

	// Validate profile upfront so CheckConfig rejects invalid configs immediately.
	probe := mieruclient.NewClient()
	if err := probe.Store(clientCfg); err != nil {
		return nil, E.Cause(err, "mieru: invalid config")
	}

	return &Outbound{
		Adapter:      outbound.NewAdapterWithDialerOptions(TypeMieru, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		ctx:          ctx,
		logger:       logger,
		clientConfig: clientCfg,
	}, nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	scope.Add(h.Close)
	return nil
}

func (h *Outbound) Close() error {
	h.mu.Lock()
	h.closed = true
	c := h.client
	h.client = nil
	h.mu.Unlock()
	if c != nil {
		return c.Stop()
	}
	return nil
}

func (h *Outbound) InterfaceUpdated(_ context.Context) {
	h.mu.Lock()
	c := h.client
	h.client = nil
	h.mu.Unlock()
	if c != nil {
		_ = c.Stop()
	}
}

func (h *Outbound) ensureRunning() (mieruclient.Client, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, net.ErrClosed
	}
	if h.client != nil && h.client.IsRunning() {
		return h.client, nil
	}
	c := mieruclient.NewClient()
	if err := c.Store(h.clientConfig); err != nil {
		return nil, err
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	h.client = c
	return c, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		c, err := h.ensureRunning()
		if err != nil {
			return nil, err
		}
		return c.DialContext(ctx, socksaddrToMieruAddr("tcp", destination))
	case N.NetworkUDP:
		pc, err := h.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return &connectedPacketConn{PacketConn: pc, dst: destination}, nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	c, err := h.ensureRunning()
	if err != nil {
		return nil, err
	}
	rawConn, err := c.DialContext(ctx, socksaddrToMieruAddr("udp", destination))
	if err != nil {
		return nil, err
	}
	pkt := mierucommon.NewUDPAssociateWrapper(
		mierucommon.NewPacketOverStreamTunnel(rawConn),
		mierucommon.UDPAssociateReadFromFQDN{},
	)
	return &threadSafePacketConn{PacketConn: pkt}, nil
}

func socksaddrToMieruAddr(network string, dst M.Socksaddr) mierumodel.NetAddrSpec {
	spec := mierumodel.NetAddrSpec{
		Net: network,
		AddrSpec: mierumodel.AddrSpec{
			Port: int(dst.Port),
		},
	}
	if dst.IsFqdn() {
		spec.FQDN = dst.Fqdn
	} else if dst.Addr.IsValid() {
		spec.IP = net.IP(dst.Addr.AsSlice())
	}
	return spec
}

type threadSafePacketConn struct {
	net.PacketConn
	readMu  sync.Mutex
	writeMu sync.Mutex
}

func (c *threadSafePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err != nil {
		return 0, nil, err
	}
	if spec, ok := addr.(mierumodel.NetAddrSpec); ok {
		if spec.FQDN != "" {
			return n, M.Socksaddr{Fqdn: spec.FQDN, Port: uint16(spec.Port)}, nil
		}
		if ip, ok := netip.AddrFromSlice(spec.IP); ok {
			return n, &net.UDPAddr{IP: ip.Unmap().AsSlice(), Port: spec.Port}, nil
		}
	}
	return n, addr, nil
}

func (c *threadSafePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	dst := M.SocksaddrFromNet(addr)
	if dst.IsValid() {
		return c.PacketConn.WriteTo(p, socksaddrToMieruAddr("udp", dst))
	}
	return c.PacketConn.WriteTo(p, addr)
}

type connectedPacketConn struct {
	net.PacketConn
	dst M.Socksaddr
}

func (c *connectedPacketConn) Read(p []byte) (int, error) {
	n, _, err := c.PacketConn.ReadFrom(p)
	return n, err
}

func (c *connectedPacketConn) Write(p []byte) (int, error) {
	return c.PacketConn.WriteTo(p, c.dst.UDPAddr())
}

func (c *connectedPacketConn) RemoteAddr() net.Addr {
	return c.dst.UDPAddr()
}

type singDialerAdapter struct {
	dialer N.Dialer
}

func (d *singDialerAdapter) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	dst := M.ParseSocksaddr(address)
	if !dst.IsValid() {
		return nil, fmt.Errorf("mieru: invalid dial address %q", address)
	}
	netName := N.NetworkTCP
	if strings.HasPrefix(network, "udp") {
		netName = N.NetworkUDP
	}
	return d.dialer.DialContext(ctx, netName, dst)
}

type singPacketDialerAdapter struct {
	dialer N.Dialer
}

func (d *singPacketDialerAdapter) ListenPacket(ctx context.Context, _, _, raddr string) (net.PacketConn, error) {
	dst := M.ParseSocksaddr(raddr)
	if !dst.IsValid() {
		return nil, fmt.Errorf("mieru: invalid packet address %q", raddr)
	}
	return d.dialer.ListenPacket(ctx, dst)
}

type disabledPacketDialerAdapter struct {
	reason string
}

func (d *disabledPacketDialerAdapter) ListenPacket(_ context.Context, _, _, _ string) (net.PacketConn, error) {
	return nil, E.New(d.reason)
}

type socksBindFallbackDialer struct {
	N.Dialer
	proxyServer M.Socksaddr
}

func (d *socksBindFallbackDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) == N.NetworkUDP && destination.IsIP() && destination.Addr.IsUnspecified() {
		fallback := d.proxyServer
		fallback.Port = destination.Port
		destination = fallback
	}
	return d.Dialer.DialContext(ctx, network, destination)
}

type singResolverAdapter struct {
	dnsRouter adapter.DNSRouter
	queryOpts adapter.DNSQueryOptions
}

func (r *singResolverAdapter) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []net.IP{net.IP(ip.Unmap().AsSlice())}, nil
	}
	if r.dnsRouter != nil {
		addrs, err := r.dnsRouter.Lookup(ctx, host, r.queryOpts)
		if err != nil {
			return nil, err
		}
		out := make([]net.IP, 0, len(addrs))
		for _, a := range addrs {
			a = a.Unmap()
			if network == "ip4" && !a.Is4() {
				continue
			}
			if network == "ip6" && !a.Is6() {
				continue
			}
			out = append(out, net.IP(a.AsSlice()))
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("mieru: no %s IP found for %s", network, host)
		}
		return out, nil
	}
	ipAddrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(ipAddrs))
	for _, ia := range ipAddrs {
		if network == "ip4" && ia.IP.To4() == nil {
			continue
		}
		if network == "ip6" && ia.IP.To4() != nil {
			continue
		}
		out = append(out, ia.IP)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("mieru: no IP found for %s", host)
	}
	return out, nil
}

func parseTransportProtocol(raw string) (mierupb.TransportProtocol, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "TCP":
		return mierupb.TransportProtocol_TCP, nil
	case "UDP":
		return mierupb.TransportProtocol_UDP, nil
	default:
		return mierupb.TransportProtocol_UNKNOWN_TRANSPORT_PROTOCOL, E.New("mieru: unsupported transport: ", raw)
	}
}

func parseMultiplexingLevel(raw string) (mierupb.MultiplexingLevel, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "MULTIPLEXING_DEFAULT", "DEFAULT":
		return mierupb.MultiplexingLevel_MULTIPLEXING_LOW, nil
	case "MULTIPLEXING_OFF", "OFF":
		return mierupb.MultiplexingLevel_MULTIPLEXING_OFF, nil
	case "MULTIPLEXING_LOW", "LOW":
		return mierupb.MultiplexingLevel_MULTIPLEXING_LOW, nil
	case "MULTIPLEXING_MIDDLE", "MIDDLE", "MEDIUM":
		return mierupb.MultiplexingLevel_MULTIPLEXING_MIDDLE, nil
	case "MULTIPLEXING_HIGH", "HIGH":
		return mierupb.MultiplexingLevel_MULTIPLEXING_HIGH, nil
	default:
		return mierupb.MultiplexingLevel_MULTIPLEXING_DEFAULT, E.New("mieru: unsupported multiplexing: ", raw)
	}
}

func parseHandshakeMode(raw string) (mierupb.HandshakeMode, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "HANDSHAKE_DEFAULT", "DEFAULT", "HANDSHAKE_STANDARD", "STANDARD":
		return mierupb.HandshakeMode_HANDSHAKE_STANDARD, nil
	case "HANDSHAKE_NO_WAIT", "NO_WAIT":
		return mierupb.HandshakeMode_HANDSHAKE_NO_WAIT, nil
	default:
		return mierupb.HandshakeMode_HANDSHAKE_DEFAULT, E.New("mieru: unsupported handshake_mode: ", raw)
	}
}

// ParsePortBinding parses either a single port or a "start-end" range.
func ParsePortBinding(raw string) (uint16, string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, "", E.New("empty port")
	}
	if strings.Contains(s, "-") {
		parts := strings.Split(s, "-")
		if len(parts) != 2 {
			return 0, "", E.New("invalid port range: ", s)
		}
		lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
			return 0, "", E.New("invalid port range: ", s)
		}
		return 0, fmt.Sprintf("%d-%d", lo, hi), nil
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, "", E.New("invalid port: ", s)
	}
	return uint16(p), "", nil
}
