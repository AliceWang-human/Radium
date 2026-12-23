//go:build with_quic && with_gvisor

package masqueoutbound

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv6"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/waiter"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/quic-go/quicvarint"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	congestion_meta1 "github.com/sagernet/sing-quic/congestion_meta1"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
	tun "github.com/sagernet/sing-tun"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const (
	TypeMasque = "masque"

	DefaultCloudflareSNI = "consumer-masque.cloudflareclient.com"
	DefaultCloudflareURI = "https://cloudflareaccess.com"
	DefaultMTU           = 1280

	capsuleTypeDatagram http3.CapsuleType = 0x00
)

// OutboundOptions configures an RFC 9484 CONNECT-IP over HTTP/3 MASQUE outbound
// (compatible with Cloudflare WARP MASQUE and custom RFC 9484 CONNECT-IP servers).
type OutboundOptions struct {
	option.DialerOptions
	option.ServerOptions
	PrivateKey        string                           `json:"private_key,omitempty"`
	PublicKey         string                           `json:"public_key,omitempty"`
	LocalAddress      badoption.Listable[netip.Prefix] `json:"local_address,omitempty"`
	URI               string                           `json:"uri,omitempty"`
	MTU               uint32                           `json:"mtu,omitempty"`
	CongestionControl string                           `json:"congestion_control,omitempty"`
	Network           option.NetworkList               `json:"network,omitempty"`
	option.OutboundTLSOptionsContainer
}

// RegisterOutbound registers the "masque" outbound type on sing-box's outbound registry.
func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[OutboundOptions](registry, TypeMasque, NewOutbound)
}

var (
	_ adapter.Outbound                = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	ctx               context.Context
	logger            logger.ContextLogger
	dialer            N.Dialer
	dnsRouter         adapter.DNSRouter
	queryOpts         adapter.DNSQueryOptions
	serverAddr        M.Socksaddr
	tlsConfig         *tls.Config
	connectURI        string
	mtu               uint32
	localAddresses    []netip.Prefix
	congestionControl string

	mu      sync.Mutex
	tunnel  *masqueTunnel
	closed  bool
}

func NewOutbound(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options OutboundOptions) (adapter.Outbound, error) {
	if strings.TrimSpace(options.Server) == "" {
		return nil, E.New("masque: missing server")
	}
	if options.ServerPort == 0 {
		options.ServerPort = 2408
	}

	localAddrs := []netip.Prefix(options.LocalAddress)
	if len(localAddrs) == 0 {
		localAddrs = []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")}
	}
	mtu := options.MTU
	if mtu == 0 {
		mtu = DefaultMTU
	}

	connectURI := strings.TrimSpace(options.URI)
	if connectURI == "" {
		connectURI = DefaultCloudflareURI
	}
	if _, err := url.Parse(connectURI); err != nil {
		return nil, E.Cause(err, "masque: invalid uri")
	}

	var sni string
	var insecure bool
	if options.TLS != nil {
		sni = strings.TrimSpace(options.TLS.ServerName)
		insecure = options.TLS.Insecure
	}
	if sni == "" {
		if options.PublicKey != "" && M.ParseAddr(options.Server).IsValid() {
			sni = DefaultCloudflareSNI
		} else {
			sni = options.Server
		}
	}

	tlsCfg, err := buildMasqueTLSConfig(options.PrivateKey, options.PublicKey, sni, insecure, options.TLS)
	if err != nil {
		return nil, err
	}

	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context:          ctx,
		Options:          options.DialerOptions,
		RemoteIsDomain:   options.ServerIsDomain(),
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

	networks := options.Network.Build()
	if len(networks) == 0 {
		networks = []string{N.NetworkTCP, N.NetworkUDP}
	}

	return &Outbound{
		Adapter:           outbound.NewAdapterWithDialerOptions(TypeMasque, tag, networks, options.DialerOptions),
		ctx:               ctx,
		logger:            logger,
		dialer:            outboundDialer,
		dnsRouter:         dnsRouter,
		queryOpts:         queryOpts,
		serverAddr:        options.ServerOptions.Build(),
		tlsConfig:         tlsCfg,
		connectURI:        connectURI,
		mtu:               mtu,
		localAddresses:    localAddrs,
		congestionControl: options.CongestionControl,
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
	t := h.tunnel
	h.tunnel = nil
	h.mu.Unlock()
	if t != nil {
		t.close()
	}
	return nil
}

func (h *Outbound) InterfaceUpdated(_ context.Context) {
	h.mu.Lock()
	t := h.tunnel
	h.tunnel = nil
	h.mu.Unlock()
	if t != nil {
		t.close()
	}
}

func (h *Outbound) ensureTunnel(ctx context.Context) (*masqueTunnel, error) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, net.ErrClosed
	}
	if h.tunnel != nil && h.tunnel.active() {
		t := h.tunnel
		h.mu.Unlock()
		return t, nil
	}
	old := h.tunnel
	h.tunnel = nil
	h.mu.Unlock()
	if old != nil {
		old.close()
	}

	t, err := h.dialTunnel(ctx)
	if err != nil {
		return nil, err
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		t.close()
		return nil, net.ErrClosed
	}
	if h.tunnel != nil && h.tunnel.active() {
		existing := h.tunnel
		h.mu.Unlock()
		t.close()
		return existing, nil
	}
	h.tunnel = t
	h.mu.Unlock()
	return t, nil
}

func (h *Outbound) dialTunnel(ctx context.Context) (*masqueTunnel, error) {
	rawConn, err := h.dialer.DialContext(adapter.ContextForMultiplexSession(ctx), N.NetworkUDP, h.serverAddr)
	if err != nil {
		return nil, E.Cause(err, "masque: dial UDP")
	}

	qCfg := &quic.Config{
		EnableDatagrams:         true,
		InitialPacketSize:       1242,
		KeepAlivePeriod:         15 * time.Second,
		MaxIdleTimeout:          60 * time.Second,
		HandshakeIdleTimeout:    10 * time.Second,
		DisablePathMTUDiscovery: false,
	}
	quicConn, err := quic.DialConn(ctx, rawConn, h.tlsConfig.Clone(), qCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, E.Cause(err, "masque: QUIC handshake")
	}
	applyCongestionControl(quicConn, h.congestionControl)

	h3Tr := &http3.Transport{
		EnableDatagrams: true,
		AdditionalSettings: map[uint64]uint64{
			0x276: 1, // SETTINGS_H3_DATAGRAM_00 for Cloudflare WARP compatibility
		},
		DisableCompression: true,
	}
	h3Client := h3Tr.NewClientConn(quicConn)

	select {
	case <-h3Client.ReceivedSettings():
	case <-ctx.Done():
		_ = quicConn.CloseWithError(0, "cancelled")
		_ = rawConn.Close()
		return nil, ctx.Err()
	case <-quicConn.Context().Done():
		_ = rawConn.Close()
		return nil, context.Cause(quicConn.Context())
	}

	reqStream, err := h3Client.OpenRequestStream(ctx)
	if err != nil {
		_ = quicConn.CloseWithError(0, "open stream failed")
		_ = rawConn.Close()
		return nil, E.Cause(err, "masque: open HTTP/3 request stream")
	}

	parsedURI, err := url.Parse(h.connectURI)
	if err != nil {
		_ = reqStream.Close()
		_ = quicConn.CloseWithError(0, "bad uri")
		_ = rawConn.Close()
		return nil, err
	}
	if parsedURI.Path == "" {
		parsedURI.Path = "/"
	}
	req := &http.Request{
		Method: http.MethodConnect,
		Proto:  "connect-ip",
		URL:    parsedURI,
		Host:   parsedURI.Host,
		Header: http.Header{
			http3.CapsuleProtocolHeader: []string{"?1"},
		},
	}
	if err := reqStream.SendRequestHeader(req); err != nil {
		_ = reqStream.Close()
		_ = quicConn.CloseWithError(0, "send CONNECT-IP failed")
		_ = rawConn.Close()
		return nil, E.Cause(err, "masque: send CONNECT-IP header")
	}
	resp, err := reqStream.ReadResponse()
	if err != nil {
		_ = reqStream.Close()
		_ = quicConn.CloseWithError(0, "read CONNECT-IP response failed")
		_ = rawConn.Close()
		return nil, E.Cause(err, "masque: read CONNECT-IP response")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_ = reqStream.Close()
		_ = quicConn.CloseWithError(0, "connect-ip rejected")
		_ = rawConn.Close()
		return nil, fmt.Errorf("masque: CONNECT-IP rejected with HTTP %d", resp.StatusCode)
	}

	useDatagrams := quicConn.ConnectionState().SupportsDatagrams.Remote && h3Client.Settings().EnableDatagrams
	t, err := newMasqueTunnel(h.mtu, h.localAddresses, rawConn, quicConn, reqStream, useDatagrams)
	if err != nil {
		_ = reqStream.Close()
		_ = quicConn.CloseWithError(0, "netstack init failed")
		_ = rawConn.Close()
		return nil, err
	}
	return t, nil
}

func (h *Outbound) resolveDest(ctx context.Context, dst M.Socksaddr, t *masqueTunnel) (M.Socksaddr, error) {
	if dst.IsIP() {
		return dst, nil
	}
	var (
		addrs []netip.Addr
		err   error
	)
	if h.dnsRouter != nil {
		addrs, err = h.dnsRouter.Lookup(ctx, dst.Fqdn, h.queryOpts)
		if err != nil {
			return M.Socksaddr{}, E.Cause(err, "masque: resolve ", dst.Fqdn)
		}
		if len(addrs) == 0 {
			return M.Socksaddr{}, E.Cause(errors.New("no IP records"), "masque: resolve ", dst.Fqdn)
		}
	} else {
		addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", dst.Fqdn)
		if err != nil || len(addrs) == 0 {
			if err == nil {
				err = errors.New("no IP records")
			}
			return M.Socksaddr{}, E.Cause(err, "masque: resolve ", dst.Fqdn)
		}
	}
	for _, a := range addrs {
		a = a.Unmap()
		if a.Is4() && t.inet4Addr.IsValid() {
			return M.Socksaddr{Addr: a, Port: dst.Port}, nil
		}
		if a.Is6() && t.inet6Addr.IsValid() {
			return M.Socksaddr{Addr: a, Port: dst.Port}, nil
		}
	}
	return M.Socksaddr{Addr: addrs[0].Unmap(), Port: dst.Port}, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	h.logger.InfoContext(ctx, "outbound connection to ", destination)
	t, err := h.ensureTunnel(ctx)
	if err != nil {
		return nil, err
	}
	resolved, err := h.resolveDest(ctx, destination, t)
	if err != nil {
		return nil, err
	}
	return t.dial(ctx, network, resolved)
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	t, err := h.ensureTunnel(ctx)
	if err != nil {
		return nil, err
	}
	isV6 := destination.IsIPv6()
	if !destination.IsIP() {
		isV6 = !t.inet4Addr.IsValid() && t.inet6Addr.IsValid()
	}
	return t.listenPacket(isV6)
}

// masqueTunnel couples a gVisor userspace IP stack to an HTTP/3 CONNECT-IP stream.
type masqueTunnel struct {
	mtu          uint32
	ipStack      *stack.Stack
	dispatcherMu sync.RWMutex
	dispatcher   stack.NetworkDispatcher
	inet4Addr    netip.Addr
	inet6Addr    netip.Addr
	rawConn      net.Conn
	quicConn     *quic.Conn
	reqStream    *http3.RequestStream
	useDatagrams bool
	writeMu      sync.Mutex
	closed       chan struct{}
	closeOnce    sync.Once
}

func newMasqueTunnel(
	mtu uint32,
	addrs []netip.Prefix,
	rawConn net.Conn,
	quicConn *quic.Conn,
	reqStream *http3.RequestStream,
	useDatagrams bool,
) (*masqueTunnel, error) {
	t := &masqueTunnel{
		mtu:          mtu,
		rawConn:      rawConn,
		quicConn:     quicConn,
		reqStream:    reqStream,
		useDatagrams: useDatagrams,
		closed:       make(chan struct{}),
	}
	ipStack, err := tun.NewGVisorStackWithOptions((*masqueLinkEndpoint)(t), stack.NICOptions{}, true)
	if err != nil {
		return nil, err
	}
	for _, prefix := range addrs {
		addr := prefix.Addr().Unmap()
		protoAddr := tcpip.ProtocolAddress{
			AddressWithPrefix: tcpip.AddressWithPrefix{
				Address:   tun.AddressFromAddr(addr),
				PrefixLen: prefix.Bits(),
			},
		}
		if addr.Is4() {
			t.inet4Addr = addr
			protoAddr.Protocol = ipv4.ProtocolNumber
		} else {
			t.inet6Addr = addr
			protoAddr.Protocol = ipv6.ProtocolNumber
		}
		if gErr := ipStack.AddProtocolAddress(tun.DefaultNIC, protoAddr, stack.AddressProperties{}); gErr != nil {
			ipStack.Close()
			return nil, E.New("masque: add local address ", prefix, ": ", gErr.String())
		}
	}
	t.ipStack = ipStack

	if useDatagrams {
		go t.readDatagramLoop()
	}
	go t.readCapsuleLoop()
	go func() {
		<-quicConn.Context().Done()
		t.close()
	}()
	return t, nil
}

func (t *masqueTunnel) active() bool {
	select {
	case <-t.closed:
		return false
	case <-t.quicConn.Context().Done():
		return false
	default:
		return true
	}
}

func (t *masqueTunnel) close() {
	t.closeOnce.Do(func() {
		close(t.closed)
		if t.ipStack != nil {
			t.ipStack.Close()
		}
		_ = t.reqStream.Close()
		_ = t.quicConn.CloseWithError(0, "closed")
		_ = t.rawConn.Close()
	})
}

func (t *masqueTunnel) readDatagramLoop() {
	for {
		b, err := t.reqStream.ReceiveDatagram(t.quicConn.Context())
		if err != nil {
			return
		}
		t.handleIncomingPayload(b)
	}
}

func (t *masqueTunnel) readCapsuleLoop() {
	defer t.close()
	parser := http3.NewCapsuleParser(t.reqStream)
	for {
		ct, r, err := parser.Next()
		if err != nil {
			return
		}
		data, err := io.ReadAll(io.LimitReader(r, 65536))
		if err != nil {
			return
		}
		if ct == capsuleTypeDatagram {
			t.handleIncomingPayload(data)
		}
	}
}

func (t *masqueTunnel) handleIncomingPayload(raw []byte) {
	if len(raw) < 2 {
		return
	}
	// Strip RFC 9484 Context ID varint (must be 0 for IP payloads).
	ctxID, n, err := quicvarint.Parse(raw)
	if err != nil || ctxID != 0 || n >= len(raw) {
		return
	}
	pkt := raw[n:]
	if len(pkt) < 1 {
		return
	}
	var netProto tcpip.NetworkProtocolNumber
	switch pkt[0] >> 4 {
	case 4:
		netProto = header.IPv4ProtocolNumber
	case 6:
		netProto = header.IPv6ProtocolNumber
	default:
		return
	}
	t.dispatcherMu.RLock()
	disp := t.dispatcher
	t.dispatcherMu.RUnlock()
	if disp == nil {
		return
	}
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(pkt),
	})
	disp.DeliverNetworkPacket(netProto, pb)
	pb.DecRef()
}

func (t *masqueTunnel) sendIPPacket(pkt []byte) error {
	if len(pkt) == 0 {
		return nil
	}
	// Context ID 0 (1 byte 0x00) + raw IP packet.
	payload := make([]byte, 1+len(pkt))
	payload[0] = 0x00
	copy(payload[1:], pkt)

	if t.useDatagrams {
		if err := t.reqStream.SendDatagram(payload); err == nil {
			return nil
		}
	}
	var capBuf bytes.Buffer
	if err := http3.WriteCapsule(&capBuf, capsuleTypeDatagram, payload); err != nil {
		return err
	}
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	_, err := t.reqStream.Write(capBuf.Bytes())
	return err
}

func (t *masqueTunnel) dial(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	addr := tcpip.FullAddress{
		NIC:  tun.DefaultNIC,
		Port: dst.Port,
		Addr: tun.AddressFromAddr(dst.Addr.Unmap()),
	}
	bind := tcpip.FullAddress{NIC: tun.DefaultNIC}
	var netProto tcpip.NetworkProtocolNumber
	if dst.IsIPv4() {
		if !t.inet4Addr.IsValid() {
			return nil, E.New("masque: missing IPv4 local_address")
		}
		netProto = header.IPv4ProtocolNumber
		bind.Addr = tun.AddressFromAddr(t.inet4Addr)
	} else {
		if !t.inet6Addr.IsValid() {
			return nil, E.New("masque: missing IPv6 local_address")
		}
		netProto = header.IPv6ProtocolNumber
		bind.Addr = tun.AddressFromAddr(t.inet6Addr)
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		return dialTCPWithBind(ctx, t.ipStack, bind, addr, netProto)
	case N.NetworkUDP:
		return gonet.DialUDP(t.ipStack, &bind, &addr, netProto)
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (t *masqueTunnel) listenPacket(ipv6Mode bool) (net.PacketConn, error) {
	bind := tcpip.FullAddress{NIC: tun.DefaultNIC}
	var netProto tcpip.NetworkProtocolNumber
	if ipv6Mode && t.inet6Addr.IsValid() {
		netProto = header.IPv6ProtocolNumber
		bind.Addr = tun.AddressFromAddr(t.inet6Addr)
	} else if t.inet4Addr.IsValid() {
		netProto = header.IPv4ProtocolNumber
		bind.Addr = tun.AddressFromAddr(t.inet4Addr)
	} else {
		return nil, E.New("masque: missing local_address")
	}
	return gonet.DialUDP(t.ipStack, &bind, nil, netProto)
}

// masqueLinkEndpoint implements gVisor's stack.LinkEndpoint.
type masqueLinkEndpoint masqueTunnel

var _ stack.LinkEndpoint = (*masqueLinkEndpoint)(nil)

func (e *masqueLinkEndpoint) MTU() uint32                                     { return e.mtu }
func (e *masqueLinkEndpoint) SetMTU(mtu uint32)                               { e.mtu = mtu }
func (e *masqueLinkEndpoint) MaxHeaderLength() uint16                         { return 0 }
func (e *masqueLinkEndpoint) LinkAddress() tcpip.LinkAddress                  { return "" }
func (e *masqueLinkEndpoint) SetLinkAddress(tcpip.LinkAddress)                {}
func (e *masqueLinkEndpoint) Capabilities() stack.LinkEndpointCapabilities    { return stack.CapabilityNone }
func (e *masqueLinkEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.dispatcherMu.Lock()
	e.dispatcher = dispatcher
	e.dispatcherMu.Unlock()
}
func (e *masqueLinkEndpoint) IsAttached() bool {
	e.dispatcherMu.RLock()
	attached := e.dispatcher != nil
	e.dispatcherMu.RUnlock()
	return attached
}
func (e *masqueLinkEndpoint) Wait()                                           {}
func (e *masqueLinkEndpoint) ARPHardwareType() header.ARPHardwareType         { return header.ARPHardwareNone }
func (e *masqueLinkEndpoint) AddHeader(*stack.PacketBuffer)                   {}
func (e *masqueLinkEndpoint) ParseHeader(*stack.PacketBuffer) bool            { return true }
func (e *masqueLinkEndpoint) Close()                                          {}
func (e *masqueLinkEndpoint) SetOnCloseAction(func())                         {}

func (e *masqueLinkEndpoint) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	sent := 0
	for _, pb := range list.AsSlice() {
		view := pb.ToView()
		data := view.AsSlice()
		if err := (*masqueTunnel)(e).sendIPPacket(data); err == nil {
			sent++
		}
		view.Release()
	}
	return sent, nil
}

func dialTCPWithBind(ctx context.Context, s *stack.Stack, localAddr, remoteAddr tcpip.FullAddress, network tcpip.NetworkProtocolNumber) (*gonet.TCPConn, error) {
	var wq waiter.Queue
	ep, err := s.NewEndpoint(tcp.ProtocolNumber, network, &wq)
	if err != nil {
		return nil, errors.New(err.String())
	}
	waitEntry, notifyCh := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&waitEntry)
	defer wq.EventUnregister(&waitEntry)

	select {
	case <-ctx.Done():
		ep.Close()
		return nil, ctx.Err()
	default:
	}

	if localAddr != (tcpip.FullAddress{}) {
		if err = ep.Bind(localAddr); err != nil {
			ep.Close()
			return nil, fmt.Errorf("masque: bind %v: %s", localAddr, err)
		}
	}
	err = ep.Connect(remoteAddr)
	if _, ok := err.(*tcpip.ErrConnectStarted); ok {
		select {
		case <-ctx.Done():
			ep.Close()
			return nil, ctx.Err()
		case <-notifyCh:
		}
		err = ep.LastError()
	}
	if err != nil {
		ep.Close()
		return nil, errors.New(err.String())
	}
	ep.SocketOptions().SetKeepAlive(true)
	return gonet.NewTCPConn(&wq, ep), nil
}

func buildMasqueTLSConfig(privateKeyRaw, publicKeyRaw, sni string, insecure bool, tlsOpts *option.OutboundTLSOptions) (*tls.Config, error) {
	cfg := &tls.Config{
		ServerName: sni,
		NextProtos: []string{http3.NextProtoH3},
		MinVersion: tls.VersionTLS13,
	}

	if strings.TrimSpace(privateKeyRaw) != "" {
		priv, err := parsePrivateKey(privateKeyRaw)
		if err != nil {
			return nil, E.Cause(err, "masque: parse private_key")
		}
		certDER, err := generateSelfSignedClientCert(priv)
		if err != nil {
			return nil, E.Cause(err, "masque: generate client cert")
		}
		cfg.Certificates = []tls.Certificate{{
			Certificate: [][]byte{certDER},
			PrivateKey:  priv,
		}}
	}

	if strings.TrimSpace(publicKeyRaw) != "" {
		peerPub, err := parsePublicKey(publicKeyRaw)
		if err != nil {
			return nil, E.Cause(err, "masque: parse public_key")
		}
		cfg.InsecureSkipVerify = true
		if !insecure {
			cfg.VerifyConnection = func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return E.New("masque: server sent no certificate")
				}
				// TLS 1.3 CertificateVerify binds key possession ONLY to the leaf certificate
				// (PeerCertificates[0]); scanning PeerCertificates[1:] would allow a MITM to
				// append any public certificate with the pinned key behind a self-signed leaf.
				leaf := cs.PeerCertificates[0]
				if eq, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); ok && eq.Equal(peerPub) {
					return nil
				}
				return E.New("masque: server leaf public key does not match pinned public_key")
			}
		}
	} else {
		cfg.InsecureSkipVerify = insecure
		if tlsOpts != nil && len(tlsOpts.Certificate) > 0 {
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM([]byte(strings.Join(tlsOpts.Certificate, "\n"))) {
				return nil, E.New("masque: invalid TLS certificate PEM")
			}
			cfg.RootCAs = pool
		}
	}

	return cfg, nil
}

func parsePrivateKey(raw string) (*ecdsa.PrivateKey, error) {
	s := strings.TrimSpace(raw)
	var der []byte
	if block, _ := pem.Decode([]byte(s)); block != nil {
		der = block.Bytes
	} else {
		var err error
		der, err = decodeBase64Any(s)
		if err != nil {
			return nil, err
		}
	}
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if ec, ok := key.(*ecdsa.PrivateKey); ok {
			return ec, nil
		}
		return nil, E.New("private_key is not ECDSA")
	}
	if ec, err := x509.ParseECPrivateKey(der); err == nil {
		return ec, nil
	}
	if len(der) == 32 {
		// Raw P-256 scalar fallback
		curve := elliptic.P256()
		d := new(big.Int).SetBytes(der)
		x, y := curve.ScalarBaseMult(der)
		return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y}, D: d}, nil
	}
	return nil, E.New("unsupported ECDSA private key format")
}

func parsePublicKey(raw string) (crypto.PublicKey, error) {
	s := strings.TrimSpace(raw)
	var der []byte
	if block, _ := pem.Decode([]byte(s)); block != nil {
		der = block.Bytes
	} else {
		var err error
		der, err = decodeBase64Any(s)
		if err != nil {
			return nil, err
		}
	}
	if pub, err := x509.ParsePKIXPublicKey(der); err == nil {
		return pub, nil
	}
	if cert, err := x509.ParseCertificate(der); err == nil {
		return cert.PublicKey, nil
	}
	return nil, E.New("unsupported peer public key format")
}

func generateSelfSignedClientCert(priv *ecdsa.PrivateKey) ([]byte, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
}

func decodeBase64Any(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) > 0 {
			return b, nil
		}
	}
	return nil, E.New("invalid base64 key")
}

func applyCongestionControl(conn *quic.Conn, cc string) {
	initialPacketSize := conn.InitialPacketSize()
	switch strings.ToLower(strings.TrimSpace(cc)) {
	case "bbr", "":
		conn.SetCongestionControl(congestion_meta2.NewBbrSenderWithProfile(initialPacketSize, congestion_meta2.ProfileStandard))
	case "cubic":
		conn.SetCongestionControl(congestion_meta1.NewCubicSender(
			congestion_meta1.DefaultClock{TimeFunc: time.Now},
			initialPacketSize,
			false,
		))
	case "new_reno", "reno":
		conn.SetCongestionControl(congestion_meta1.NewCubicSender(
			congestion_meta1.DefaultClock{TimeFunc: time.Now},
			initialPacketSize,
			true,
		))
	}
}

// unused guard for bytes import if needed
var _ = bytes.Equal
