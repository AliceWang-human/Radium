package xhttp

import (
	"context"
	"encoding/json"
	"net"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/mux"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/vless"
	"github.com/sagernet/sing-box/protocol/vmess"
	trojantransport "github.com/sagernet/sing-box/transport/trojan"
	"github.com/sagernet/sing-box/transport/v2ray"
	singvmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing-vmess/packetaddr"
	singvless "github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
)

// RegisterOutbounds augments VLESS, VMess, and Trojan outbound registrations with native XHTTP transport support.
// Standard transports stay on the upstream constructors unless VLESS Encryption is requested.
func RegisterOutbounds(registry *outbound.Registry) {
	outbound.Register[ExtendedVLESSOptions](registry, C.TypeVLESS, NewVLESSOutbound)
	outbound.Register[ExtendedVMessOptions](registry, C.TypeVMess, NewVMessOutbound)
	outbound.Register[ExtendedTrojanOptions](registry, C.TypeTrojan, NewTrojanOutbound)
}

type ExtendedTransportOptions struct {
	Standard *option.V2RayTransportOptions
	XHTTP    *Options
}

func (o *ExtendedTransportOptions) UnmarshalJSON(data []byte) error {
	var peek struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(data, &peek); err != nil {
		return err
	}
	t := strings.ToLower(strings.TrimSpace(peek.Type))
	if t == TransportTypeXHTTP || t == TransportTypeSplitHTTP {
		var xopts Options
		if err := singjson.Unmarshal(data, &xopts); err != nil {
			return err
		}
		xopts.Type = TransportTypeXHTTP
		if err := xopts.ApplyExtra(); err != nil {
			return E.Cause(err, "invalid XHTTP extra")
		}
		o.XHTTP = &xopts
		return nil
	}
	var std option.V2RayTransportOptions
	if err := std.UnmarshalJSON(data); err != nil {
		return err
	}
	o.Standard = &std
	return nil
}

func (o ExtendedTransportOptions) MarshalJSON() ([]byte, error) {
	if o.XHTTP != nil {
		return json.Marshal(o.XHTTP)
	}
	if o.Standard != nil {
		return o.Standard.MarshalJSON()
	}
	return []byte("null"), nil
}

// ---- VLESS ----

type ExtendedVLESSOptions struct {
	option.VLESSOutboundOptions
	Encryption string                    `json:"encryption,omitempty"`
	Transport  *ExtendedTransportOptions `json:"transport,omitempty"`
}

func NewVLESSOutbound(
	ctx context.Context,
	router adapter.Router,
	logger log.ContextLogger,
	tag string,
	options ExtendedVLESSOptions,
) (adapter.Outbound, error) {
	enc, err := newVLESSEncryption(options.Encryption)
	if err != nil {
		return nil, err
	}
	isXHTTP := options.Transport != nil && options.Transport.XHTTP != nil
	if !isXHTTP && enc == nil {
		std := options.VLESSOutboundOptions
		if options.Transport != nil {
			std.Transport = options.Transport.Standard
		}
		return vless.NewOutbound(ctx, router, logger, tag, std)
	}

	if enc != nil && !isXHTTP && options.Flow != "" {
		return nil, E.New("VLESS Encryption cannot use XTLS Vision with this transport")
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain() || options.Transport.downloadIsDomain())
	if err != nil {
		return nil, err
	}
	var tlsConfig tls.Config
	hasReality := options.TLS != nil && options.TLS.Reality != nil && options.TLS.Reality.Enabled
	if options.TLS != nil {
		tlsConfig, err = tls.NewClientWithOptions(tls.ClientOptions{
			Context:        ctx,
			Logger:         logger,
			ServerAddress:  options.Server,
			Options:        common.PtrValueOrDefault(options.TLS),
			DomainResolver: options.DomainResolver,
		})
		if err != nil {
			return nil, err
		}
	}
	serverAddr := options.ServerOptions.Build()
	var tr adapter.V2RayClientTransport
	switch {
	case isXHTTP:
		tr, err = newTransportClient(ctx, logger, outboundDialer, serverAddr, *options.Transport.XHTTP, tlsConfig, hasReality)
	case options.Transport != nil && options.Transport.Standard != nil:
		tr, err = v2ray.NewClientTransport(ctx, outboundDialer, serverAddr, *options.Transport.Standard, tlsConfig)
	default:
		tr = &tcpTransport{dialer: outboundDialer, server: serverAddr, tlsConfig: tlsConfig}
	}
	if err != nil {
		return nil, E.Cause(err, "create VLESS transport")
	}

	out := &vlessOutbound{
		Adapter:   outbound.NewAdapterWithDialerOptions(C.TypeVLESS, tag, options.Network.Build(), options.DialerOptions),
		logger:    logger,
		transport: &vlessTransport{V2RayClientTransport: tr, encryption: enc},
	}
	if options.PacketEncoding == nil {
		out.xudp = true
	} else {
		switch *options.PacketEncoding {
		case "":
		case "packetaddr":
			out.packetAddr = true
		case "xudp":
			out.xudp = true
		default:
			return nil, E.New("unknown packet encoding: ", *options.PacketEncoding)
		}
	}
	// XTLS vision flow applies only to raw TCP+TLS/REALITY, never over XHTTP.
	out.client, err = singvless.NewClient(options.UUID, "", logger)
	if err != nil {
		return nil, err
	}
	out.multiplexDialer, err = mux.NewClientWithOptions((*vlessDialer)(out), logger, common.PtrValueOrDefault(options.Multiplex))
	if err != nil {
		return nil, err
	}
	return out, nil
}

type vlessOutbound struct {
	outbound.Adapter
	logger          logger.ContextLogger
	client          *singvless.Client
	transport       *vlessTransport
	multiplexDialer *mux.Client
	packetAddr      bool
	xudp            bool
}

var (
	_ adapter.OutboundWithMultiplex   = (*vlessOutbound)(nil)
	_ adapter.InterfaceUpdateListener = (*vlessOutbound)(nil)
	_ adapter.IdleConnectionKeeper    = (*vlessOutbound)(nil)
)

func (h *vlessOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if h.multiplexDialer != nil {
		return h.multiplexDialer.DialContext(ctx, network, destination)
	}
	return (*vlessDialer)(h).DialContext(ctx, network, destination)
}

func (h *vlessOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if h.multiplexDialer != nil {
		return h.multiplexDialer.ListenPacket(ctx, destination)
	}
	return (*vlessDialer)(h).ListenPacket(ctx, destination)
}

func (h *vlessOutbound) MultiplexEnabled() bool {
	return h.multiplexDialer != nil || h.transport.MultiplexEnabled()
}

func (h *vlessOutbound) InterfaceUpdated(_ context.Context) {
	h.transport.Reset()
	if h.multiplexDialer != nil {
		h.multiplexDialer.Reset()
	}
}

func (h *vlessOutbound) SetKeepIdleConnections(keep bool) {
	h.transport.SetKeepIdleConnections(keep)
	if h.multiplexDialer != nil {
		h.multiplexDialer.SetKeepIdleConnections(keep)
	}
}

func (h *vlessOutbound) CloseIdleConnections() {
	h.transport.CloseIdleConnections()
	if h.multiplexDialer != nil {
		h.multiplexDialer.CloseIdleConnections()
	}
}

func (h *vlessOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(h.transport.Close)
	if h.multiplexDialer != nil {
		scope.Add(h.multiplexDialer.Close)
	}
	return nil
}

type vlessDialer vlessOutbound

func (h *vlessDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	conn, err := h.transport.DialContext(ctx)
	if err != nil {
		return nil, err
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		return h.client.DialEarlyConn(conn, destination)
	case N.NetworkUDP:
		if h.xudp {
			return h.client.DialEarlyXUDPPacketConn(conn, destination)
		}
		if h.packetAddr {
			if destination.IsDomain() {
				_ = conn.Close()
				return nil, E.New("packetaddr: domain destination is not supported")
			}
			packetConn, err := h.client.DialEarlyPacketConn(conn, M.Socksaddr{Fqdn: packetaddr.SeqPacketMagicAddress})
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			return bufio.NewBindPacketConn(packetaddr.NewConn(packetConn, destination), destination), nil
		}
		return h.client.DialEarlyPacketConn(conn, destination)
	default:
		_ = conn.Close()
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *vlessDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	conn, err := h.transport.DialContext(ctx)
	if err != nil {
		return nil, err
	}
	if h.xudp {
		return h.client.DialEarlyXUDPPacketConn(conn, destination)
	}
	if h.packetAddr {
		if destination.IsDomain() {
			_ = conn.Close()
			return nil, E.New("packetaddr: domain destination is not supported")
		}
		packetConn, err := h.client.DialEarlyPacketConn(conn, M.Socksaddr{Fqdn: packetaddr.SeqPacketMagicAddress})
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		return packetaddr.NewConn(packetConn, destination), nil
	}
	return h.client.DialEarlyPacketConn(conn, destination)
}

// ---- VMess ----

type ExtendedVMessOptions struct {
	option.VMessOutboundOptions
	Transport *ExtendedTransportOptions `json:"transport,omitempty"`
}

func NewVMessOutbound(
	ctx context.Context,
	router adapter.Router,
	logger log.ContextLogger,
	tag string,
	options ExtendedVMessOptions,
) (adapter.Outbound, error) {
	if options.Transport == nil || options.Transport.XHTTP == nil {
		std := options.VMessOutboundOptions
		if options.Transport != nil {
			std.Transport = options.Transport.Standard
		}
		return vmess.NewOutbound(ctx, router, logger, tag, std)
	}

	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain() || options.Transport.downloadIsDomain())
	if err != nil {
		return nil, err
	}
	var tlsConfig tls.Config
	hasReality := options.TLS != nil && options.TLS.Reality != nil && options.TLS.Reality.Enabled
	if options.TLS != nil {
		tlsConfig, err = tls.NewClientWithOptions(tls.ClientOptions{
			Context:        ctx,
			Logger:         logger,
			ServerAddress:  options.Server,
			Options:        common.PtrValueOrDefault(options.TLS),
			DomainResolver: options.DomainResolver,
		})
		if err != nil {
			return nil, err
		}
	}
	tr, err := newTransportClient(ctx, logger, outboundDialer, options.ServerOptions.Build(), *options.Transport.XHTTP, tlsConfig, hasReality)
	if err != nil {
		return nil, E.Cause(err, "create client transport: xhttp")
	}

	var clientOpts []singvmess.ClientOption
	if timeFunc := ntp.TimeFuncFromContext(ctx); timeFunc != nil {
		clientOpts = append(clientOpts, singvmess.ClientWithTimeFunc(timeFunc))
	}
	if options.GlobalPadding {
		clientOpts = append(clientOpts, singvmess.ClientWithGlobalPadding())
	}
	if options.AuthenticatedLength {
		clientOpts = append(clientOpts, singvmess.ClientWithAuthenticatedLength())
	}
	security := options.Security
	if security == "" {
		security = "auto"
	}
	// Keep "auto" as AEAD (aes-128-gcm / chacha20-poly1305) rather than downgrading to "zero"/"none"
	// under TLS: XHTTP servers run Xray-core, which rejects VMess SecurityType_NONE ("zero") with
	// "proxy/vmess/encoding: unknown security type: UNKNOWN".
	vmClient, err := singvmess.NewClient(options.UUID, security, options.AlterId, clientOpts...)
	if err != nil {
		return nil, err
	}
	out := &vmessXHTTPOutbound{
		Adapter:   outbound.NewAdapterWithDialerOptions(C.TypeVMess, tag, options.Network.Build(), options.DialerOptions),
		logger:    logger,
		client:    vmClient,
		transport: tr,
	}
	switch options.PacketEncoding {
	case "":
	case "packetaddr":
		out.packetAddr = true
	case "xudp":
		out.xudp = true
	default:
		return nil, E.New("unknown packet encoding: ", options.PacketEncoding)
	}
	out.multiplexDialer, err = mux.NewClientWithOptions((*vmessXHTTPDialer)(out), logger, common.PtrValueOrDefault(options.Multiplex))
	if err != nil {
		return nil, err
	}
	return out, nil
}

type vmessXHTTPOutbound struct {
	outbound.Adapter
	logger          logger.ContextLogger
	client          *singvmess.Client
	transport       *Client
	multiplexDialer *mux.Client
	packetAddr      bool
	xudp            bool
}

func (h *vmessXHTTPOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if h.multiplexDialer != nil {
		return h.multiplexDialer.DialContext(ctx, network, destination)
	}
	return (*vmessXHTTPDialer)(h).DialContext(ctx, network, destination)
}

func (h *vmessXHTTPOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if h.multiplexDialer != nil {
		return h.multiplexDialer.ListenPacket(ctx, destination)
	}
	return (*vmessXHTTPDialer)(h).ListenPacket(ctx, destination)
}

func (h *vmessXHTTPOutbound) MultiplexEnabled() bool {
	return h.multiplexDialer != nil || h.transport.MultiplexEnabled()
}

func (h *vmessXHTTPOutbound) InterfaceUpdated(_ context.Context) {
	h.transport.Reset()
	if h.multiplexDialer != nil {
		h.multiplexDialer.Reset()
	}
}

func (h *vmessXHTTPOutbound) SetKeepIdleConnections(keep bool) {
	h.transport.SetKeepIdleConnections(keep)
	if h.multiplexDialer != nil {
		h.multiplexDialer.SetKeepIdleConnections(keep)
	}
}

func (h *vmessXHTTPOutbound) CloseIdleConnections() {
	h.transport.CloseIdleConnections()
	if h.multiplexDialer != nil {
		h.multiplexDialer.CloseIdleConnections()
	}
}

func (h *vmessXHTTPOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(h.transport.Close)
	if h.multiplexDialer != nil {
		scope.Add(h.multiplexDialer.Close)
	}
	return nil
}

type vmessXHTTPDialer vmessXHTTPOutbound

func (h *vmessXHTTPDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) == N.NetworkUDP {
		packet, err := h.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(packet, destination), nil
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	conn, err := h.transport.DialContext(ctx)
	if err != nil {
		return nil, err
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		return h.client.DialEarlyConn(conn, destination), nil
	default:
		_ = conn.Close()
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *vmessXHTTPDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if h.packetAddr && destination.IsDomain() {
		return nil, E.New("packetaddr: domain destination is not supported")
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	conn, err := h.transport.DialContext(ctx)
	if err != nil {
		return nil, err
	}
	if h.packetAddr {
		return packetaddr.NewConn(h.client.DialEarlyPacketConn(conn, M.Socksaddr{Fqdn: packetaddr.SeqPacketMagicAddress}), destination), nil
	}
	if h.xudp {
		return h.client.DialEarlyXUDPPacketConn(conn, destination), nil
	}
	return h.client.DialEarlyPacketConn(conn, destination), nil
}

// ---- Trojan ----

type ExtendedTrojanOptions struct {
	option.TrojanOutboundOptions
	Transport *ExtendedTransportOptions `json:"transport,omitempty"`
}

func NewTrojanOutbound(
	ctx context.Context,
	router adapter.Router,
	logger log.ContextLogger,
	tag string,
	options ExtendedTrojanOptions,
) (adapter.Outbound, error) {
	if options.Transport == nil || options.Transport.XHTTP == nil {
		std := options.TrojanOutboundOptions
		if options.Transport != nil {
			std.Transport = options.Transport.Standard
		}
		return trojan.NewOutbound(ctx, router, logger, tag, std)
	}

	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain() || options.Transport.downloadIsDomain())
	if err != nil {
		return nil, err
	}
	var tlsConfig tls.Config
	hasReality := options.TLS != nil && options.TLS.Reality != nil && options.TLS.Reality.Enabled
	if options.TLS != nil {
		tlsConfig, err = tls.NewClientWithOptions(tls.ClientOptions{
			Context:        ctx,
			Logger:         logger,
			ServerAddress:  options.Server,
			Options:        common.PtrValueOrDefault(options.TLS),
			DomainResolver: options.DomainResolver,
		})
		if err != nil {
			return nil, err
		}
	}
	tr, err := newTransportClient(ctx, logger, outboundDialer, options.ServerOptions.Build(), *options.Transport.XHTTP, tlsConfig, hasReality)
	if err != nil {
		return nil, E.Cause(err, "create client transport: xhttp")
	}
	out := &trojanXHTTPOutbound{
		Adapter:   outbound.NewAdapterWithDialerOptions(C.TypeTrojan, tag, options.Network.Build(), options.DialerOptions),
		logger:    logger,
		key:       trojantransport.Key(options.Password),
		transport: tr,
	}
	out.multiplexDialer, err = mux.NewClientWithOptions((*trojanXHTTPDialer)(out), logger, common.PtrValueOrDefault(options.Multiplex))
	if err != nil {
		return nil, err
	}
	return out, nil
}

type trojanXHTTPOutbound struct {
	outbound.Adapter
	logger          logger.ContextLogger
	key             [56]byte
	transport       *Client
	multiplexDialer *mux.Client
}

func (h *trojanXHTTPOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if h.multiplexDialer != nil {
		return h.multiplexDialer.DialContext(ctx, network, destination)
	}
	return (*trojanXHTTPDialer)(h).DialContext(ctx, network, destination)
}

func (h *trojanXHTTPOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if h.multiplexDialer != nil {
		return h.multiplexDialer.ListenPacket(ctx, destination)
	}
	return (*trojanXHTTPDialer)(h).ListenPacket(ctx, destination)
}

func (h *trojanXHTTPOutbound) MultiplexEnabled() bool {
	return h.multiplexDialer != nil || h.transport.MultiplexEnabled()
}

func (h *trojanXHTTPOutbound) InterfaceUpdated(_ context.Context) {
	h.transport.Reset()
	if h.multiplexDialer != nil {
		h.multiplexDialer.Reset()
	}
}

func (h *trojanXHTTPOutbound) SetKeepIdleConnections(keep bool) {
	h.transport.SetKeepIdleConnections(keep)
	if h.multiplexDialer != nil {
		h.multiplexDialer.SetKeepIdleConnections(keep)
	}
}

func (h *trojanXHTTPOutbound) CloseIdleConnections() {
	h.transport.CloseIdleConnections()
	if h.multiplexDialer != nil {
		h.multiplexDialer.CloseIdleConnections()
	}
}

func (h *trojanXHTTPOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(h.transport.Close)
	if h.multiplexDialer != nil {
		scope.Add(h.multiplexDialer.Close)
	}
	return nil
}

type trojanXHTTPDialer trojanXHTTPOutbound

func (h *trojanXHTTPDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	conn, err := h.transport.DialContext(ctx)
	if err != nil {
		return nil, err
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		return trojantransport.NewClientConn(conn, h.key, destination), nil
	case N.NetworkUDP:
		return bufio.NewBindPacketConn(trojantransport.NewClientPacketConn(conn, h.key), destination), nil
	default:
		_ = conn.Close()
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *trojanXHTTPDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := h.DialContext(ctx, N.NetworkUDP, destination)
	if err != nil {
		return nil, err
	}
	return conn.(net.PacketConn), nil
}
