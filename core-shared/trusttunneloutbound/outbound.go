package trusttunneloutbound

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/hacrubin/hacbox/core-shared/internal/conntrack"
	"github.com/hacrubin/hacbox/core-shared/internal/destination"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	sTLS "github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/baderror"
	"github.com/sagernet/sing/common/bufio/deadline"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"golang.org/x/net/http2"
)

const (
	TypeTrustTunnel = "trusttunnel"

	udpMagicAddress = "_udp2"
	appNameHeader   = "HacBox"
)

// OutboundOptions configures an AdGuard TrustTunnel v1.0 outbound (HTTP/2 or HTTP/3).
type OutboundOptions struct {
	option.DialerOptions
	option.ServerOptions
	Username          string `json:"username,omitempty"`
	Password          string `json:"password,omitempty"`
	QUIC              bool   `json:"quic,omitempty"`
	CongestionControl string `json:"congestion_control,omitempty"`
	HealthCheck       bool   `json:"health_check,omitempty"`
	option.OutboundTLSOptionsContainer
}

// RegisterOutbound registers the "trusttunnel" outbound type on sing-box's outbound registry.
func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[OutboundOptions](registry, TypeTrustTunnel, NewOutbound)
}

var (
	_ adapter.OutboundWithMultiplex   = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper    = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	ctx         context.Context
	logger      logger.ContextLogger
	dnsRouter   adapter.DNSRouter
	serverAddr  M.Socksaddr
	serverHost  string
	authHeader  string
	transport   http.RoundTripper
	closeIdleFn func()
	closeAllFn  func() error
	streamMu    sync.Mutex
	streams     int
	closeIdle   bool
}

func NewOutbound(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options OutboundOptions) (adapter.Outbound, error) {
	if strings.TrimSpace(options.Server) == "" {
		return nil, E.New("trusttunnel: missing server")
	}
	if options.ServerPort == 0 {
		options.ServerPort = 443
	}
	tlsOpts := options.TLS
	if tlsOpts == nil {
		tlsOpts = &option.OutboundTLSOptions{Enabled: true}
	} else {
		cp := *tlsOpts
		cp.Enabled = true
		tlsOpts = &cp
	}
	if options.QUIC {
		// QUIC (quic-go via sing-quic) requires a standard *tls.Config; sing-box's UTLSClientConfig.STDConfig()
		// returns "unsupported usage for uTLS". Strip uTLS here so QUIC/HTTP3 works even when imported configs
		// (such as TrustTunnel deep links with 0x09=http3 + 0x10=tls_profile) include a uTLS fingerprint.
		tlsOpts.UTLS = nil
		if len(tlsOpts.ALPN) == 0 {
			tlsOpts.ALPN = []string{"h3"}
		}
	} else {
		if len(tlsOpts.ALPN) == 0 {
			tlsOpts.ALPN = []string{"h2"}
		}
	}

	tlsConfig, err := sTLS.NewClientWithOptions(sTLS.ClientOptions{
		Context:        ctx,
		Logger:         logger,
		ServerAddress:  options.Server,
		Options:        *tlsOpts,
		DomainResolver: options.DomainResolver,
	})
	if err != nil {
		return nil, E.Cause(err, "trusttunnel: configure TLS")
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

	serverAddr := options.ServerOptions.Build()
	serverHost := serverAddr.String()
	var authHeader string
	if options.Username != "" || options.Password != "" {
		authHeader = "Basic " + base64.StdEncoding.EncodeToString([]byte(options.Username+":"+options.Password))
	}

	var (
		tr          http.RoundTripper
		closeIdleFn func()
		closeAllFn  func() error
	)
	if options.QUIC {
		tr, closeIdleFn, closeAllFn, err = buildHTTP3Transport(outboundDialer, serverAddr, tlsConfig, options.CongestionControl)
		if err != nil {
			return nil, err
		}
	} else {
		tracker := conntrack.New(outboundDialer)
		tlsDialer := sTLS.NewDialer(tracker, tlsConfig)
		h2Tr := &http2.Transport{
			ReadIdleTimeout:    30 * time.Second,
			PingTimeout:        15 * time.Second,
			DisableCompression: true,
			DialTLSContext: func(dialCtx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				return tlsDialer.DialTLSContext(adapter.ContextForMultiplexSession(dialCtx), serverAddr)
			},
		}
		tr = h2Tr
		closeIdleFn = h2Tr.CloseIdleConnections
		closeAllFn = func() error {
			h2Tr.CloseIdleConnections()
			return tracker.Close()
		}
	}

	dnsRouter := service.FromContext[adapter.DNSRouter](ctx)

	return &Outbound{
		Adapter:     outbound.NewAdapterWithDialerOptions(TypeTrustTunnel, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		ctx:         ctx,
		logger:      logger,
		dnsRouter:   dnsRouter,
		serverAddr:  serverAddr,
		serverHost:  serverHost,
		authHeader:  authHeader,
		transport:   tr,
		closeIdleFn: closeIdleFn,
		closeAllFn:  closeAllFn,
	}, nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	scope.Add(func() error {
		if h.closeAllFn != nil {
			return h.closeAllFn()
		}
		return nil
	})
	return nil
}

func (h *Outbound) MultiplexEnabled() bool {
	return true
}

func (h *Outbound) InterfaceUpdated(_ context.Context) {
	if h.closeIdleFn != nil {
		h.closeIdleFn()
	}
}

func (h *Outbound) SetKeepIdleConnections(keep bool) {
	h.streamMu.Lock()
	h.closeIdle = !keep
	h.streamMu.Unlock()
	if !keep {
		h.CloseIdleConnections()
	}
}

func (h *Outbound) CloseIdleConnections() {
	h.streamMu.Lock()
	idle := h.streams == 0
	h.streamMu.Unlock()
	if idle && h.closeIdleFn != nil {
		h.closeIdleFn()
	}
}

func (h *Outbound) acquireStream() {
	h.streamMu.Lock()
	h.streams++
	h.streamMu.Unlock()
}

func (h *Outbound) releaseStream(keepSession bool) {
	h.streamMu.Lock()
	h.streams--
	shouldClose := h.closeIdle && !keepSession && h.streams == 0
	h.streamMu.Unlock()
	if shouldClose && h.closeIdleFn != nil {
		h.closeIdleFn()
	}
}

func (h *Outbound) newConnectRequest(reqCtx context.Context, targetAuthority, userAgent string, body io.ReadCloser) *http.Request {
	req := &http.Request{
		Method: http.MethodConnect,
		URL: &url.URL{
			Scheme: "https",
			Host:   h.serverHost,
		},
		Host:   targetAuthority,
		Header: make(http.Header),
		Body:   body,
	}
	req.Header.Set("User-Agent", userAgent)
	if h.authHeader != "" {
		req.Header.Set("Proxy-Authorization", h.authHeader)
	}
	return req.WithContext(reqCtx)
}

func (h *Outbound) openConnectStream(ctx context.Context, targetAuthority, userAgent string) (*ttStreamConn, error) {
	h.acquireStream()
	keepSession := adapter.KeepSessionFromContext(ctx)

	requestBody, writer := net.Pipe()
	reqCtx, cancel := context.WithCancel(h.ctx)
	stop := context.AfterFunc(ctx, cancel)
	resp, err := h.transport.RoundTrip(h.newConnectRequest(reqCtx, targetAuthority, userAgent, requestBody))
	if !stop() || ctx.Err() != nil {
		err = ctx.Err()
	}
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("trusttunnel: unexpected CONNECT status %d", resp.StatusCode)
	}
	if err != nil {
		cancel()
		_ = writer.Close()
		_ = requestBody.Close()
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		h.releaseStream(keepSession)
		return nil, baderror.WrapH2(err)
	}
	return &ttStreamConn{
		body:   resp.Body,
		reader: deadline.NewReader(responseBody{resp.Body}),
		writer: writer,
		ctx:    reqCtx,
		cancel: cancel,
		remote: M.ParseSocksaddr(targetAuthority),
		onClose: func() {
			h.releaseStream(keepSession)
		},
	}, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		ua := runtime.GOOS + " " + appNameHeader + "/" + C.Version
		return h.openConnectStream(ctx, destination.String(), ua)
	case N.NetworkUDP:
		pc, err := h.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return &ttConnectedPacketConn{PacketConn: pc, dst: destination}, nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	ua := runtime.GOOS + " " + udpMagicAddress
	stream, err := h.openConnectStream(ctx, udpMagicAddress, ua)
	if err != nil {
		return nil, err
	}
	return &ttPacketConn{
		stream:    stream,
		dnsRouter: h.dnsRouter,
	}, nil
}

// HTTP response bodies lack native deadlines. sing's deadline reader owns
// one pending read, including across a timeout followed by a deadline reset.
type responseBody struct{ io.Reader }

func (responseBody) SetReadDeadline(time.Time) error { return os.ErrInvalid }

type ttStreamConn struct {
	ctx       context.Context
	body      io.Closer
	reader    deadline.Reader
	writer    net.Conn
	cancel    context.CancelFunc
	remote    M.Socksaddr
	onClose   func()
	closeOnce sync.Once
	readMu    sync.Mutex
	writeMu   sync.Mutex
}

func (c *ttStreamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	n, err := c.reader.Read(p)
	if err != nil {
		return n, baderror.WrapH2(err)
	}
	return n, nil
}

func (c *ttStreamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	n, err := c.writer.Write(p)
	if err != nil {
		return n, baderror.WrapH2(err)
	}
	return n, nil
}

func (c *ttStreamConn) CloseWrite() error {
	return c.writer.Close()
}

func (c *ttStreamConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		_ = c.writer.Close()
		c.cancel()
		err = c.body.Close()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

func (c *ttStreamConn) LocalAddr() net.Addr  { return M.Socksaddr{} }
func (c *ttStreamConn) RemoteAddr() net.Addr { return c.remote.TCPAddr() }
func (c *ttStreamConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}
func (c *ttStreamConn) SetReadDeadline(t time.Time) error {
	return c.reader.SetReadDeadline(t)
}
func (c *ttStreamConn) SetWriteDeadline(t time.Time) error {
	return c.writer.SetWriteDeadline(t)
}

const udpHeaderSize = 36
const maxDatagramSize = math.MaxUint16

type ttPacketConn struct {
	stream    *ttStreamConn
	frames    *bufio.Reader
	dnsRouter adapter.DNSRouter
	readMu    sync.Mutex
	writeMu   sync.Mutex
}

func (c *ttPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	// Do not consume part of a datagram on a deadline. The next ReadFrom
	// can resume at the same frame, including after a truncated caller buffer.
	if c.frames == nil {
		c.frames = bufio.NewReaderSize(c.stream, 4+udpHeaderSize+maxDatagramSize)
	}
	hdr, err := c.frames.Peek(4)
	if err != nil {
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(hdr)
	if length < udpHeaderSize || length > udpHeaderSize+maxDatagramSize {
		_ = c.Close()
		return 0, nil, E.New("trusttunnel: invalid udp packet length: ", length)
	}
	packet, err := c.frames.Peek(4 + int(length))
	if err != nil {
		return 0, nil, err
	}
	src := parse16BytesIP([16]byte(packet[4:20]))
	port := binary.BigEndian.Uint16(packet[20:22])
	n := copy(p, packet[4+udpHeaderSize:])
	_, _ = c.frames.Discard(len(packet))
	return n, &net.UDPAddr{IP: src.AsSlice(), Port: int(port)}, nil
}

func (c *ttPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if len(p) > maxDatagramSize {
		return 0, E.New("trusttunnel: UDP packet too large")
	}
	dst := M.SocksaddrFromNet(addr)
	if !dst.IsValid() {
		return 0, E.New("trusttunnel: invalid destination address")
	}
	dstIP := dst.Addr
	if !dstIP.IsValid() && dst.IsFqdn() {
		resolved, err := c.resolveIP(dst.Fqdn)
		if err != nil {
			return 0, err
		}
		dstIP = resolved
	}
	if !dstIP.IsValid() {
		return 0, E.New("trusttunnel: UDP requires resolved IP destination")
	}

	appName := appNameHeader
	if len(appName) > math.MaxUint8 {
		appName = appName[:math.MaxUint8]
	}
	bodyLen := uint32(16 + 2 + 16 + 2 + 1 + len(appName) + len(p))
	frame := make([]byte, 4+int(bodyLen))
	binary.BigEndian.PutUint32(frame[0:4], bodyLen)
	// bytes 4..21: source address (16B) + source port (2B) left zeroed
	dst16 := padIPTo16(dstIP.Unmap())
	copy(frame[22:38], dst16[:])
	binary.BigEndian.PutUint16(frame[38:40], dst.Port)
	frame[40] = byte(len(appName))
	copy(frame[41:41+len(appName)], appName)
	copy(frame[41+len(appName):], p)

	if n, err := c.stream.Write(frame); err != nil {
		if n > 0 {
			_ = c.Close()
		}
		return 0, err
	}
	return len(p), nil
}

func (c *ttPacketConn) resolveIP(domain string) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(c.stream.ctx, 5*time.Second)
	defer cancel()
	ips, err := destination.Lookup(ctx, c.dnsRouter, domain)
	if err != nil {
		return netip.Addr{}, err
	}
	return ips[0].Unmap(), nil
}

func (c *ttPacketConn) Close() error                       { return c.stream.Close() }
func (c *ttPacketConn) LocalAddr() net.Addr                { return M.Socksaddr{} }
func (c *ttPacketConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *ttPacketConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *ttPacketConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

type ttConnectedPacketConn struct {
	net.PacketConn
	dst M.Socksaddr
}

func (c *ttConnectedPacketConn) Read(p []byte) (int, error) {
	n, _, err := c.PacketConn.ReadFrom(p)
	return n, err
}

func (c *ttConnectedPacketConn) Write(p []byte) (int, error) {
	return c.PacketConn.WriteTo(p, c.dst.UDPAddr())
}

func (c *ttConnectedPacketConn) RemoteAddr() net.Addr {
	return c.dst.UDPAddr()
}

func parse16BytesIP(b [16]byte) netip.Addr {
	isZero12 := true
	for i := 0; i < 12; i++ {
		if b[i] != 0 {
			isZero12 = false
			break
		}
	}
	if isZero12 && !(b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 1) {
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	return netip.AddrFrom16(b)
}

func padIPTo16(addr netip.Addr) (out [16]byte) {
	if addr.Is6() {
		return addr.As16()
	}
	v4 := addr.As4()
	copy(out[12:16], v4[:])
	return out
}
