package naiveoutbound

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/baderror"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/rw"
	"github.com/sagernet/sing/common/uot"

	"golang.org/x/net/http2"
)

const naivePaddingFrames = 8

// RegisterOutbound registers HacBox's pure-Go NaiveProxy outbound (HTTP/2 + HTTP/3 CONNECT
// with Naive padding framing & optional UoT) under sing-box's standard "naive" outbound type,
// eliminating the heavy Chromium/cronet C++ dependency while preserving wire compatibility
// with Caddy forwardproxy and sing-box naive inbounds.
func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.NaiveOutboundOptions](registry, C.TypeNaive, NewOutbound)
}

var (
	_ adapter.OutboundWithMultiplex   = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper    = (*Outbound)(nil)
)

type connTracker struct {
	mu     sync.Mutex
	closed bool
	conns  map[*trackedConn]struct{}
}

func newConnTracker() *connTracker {
	return &connTracker{conns: make(map[*trackedConn]struct{})}
}

func (t *connTracker) track(raw net.Conn) (net.Conn, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		_ = raw.Close()
		return nil, net.ErrClosed
	}
	tc := &trackedConn{Conn: raw, tracker: t}
	t.conns[tc] = struct{}{}
	t.mu.Unlock()
	return tc, nil
}

func (t *connTracker) closeAll(permanent bool) {
	t.mu.Lock()
	if permanent {
		t.closed = true
	}
	conns := make([]*trackedConn, 0, len(t.conns))
	for c := range t.conns {
		conns = append(conns, c)
	}
	clear(t.conns)
	t.mu.Unlock()
	for _, c := range conns {
		_ = c.Conn.Close()
	}
}

type trackedConn struct {
	net.Conn
	tracker   *connTracker
	closeOnce sync.Once
}

func (c *trackedConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.tracker.mu.Lock()
		delete(c.tracker.conns, c)
		c.tracker.mu.Unlock()
		err = c.Conn.Close()
	})
	return err
}

func (c *trackedConn) Upstream() any {
	return c.Conn
}

type trackingDialer struct {
	N.Dialer
	tracker *connTracker
}

func (d *trackingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	return d.tracker.track(conn)
}

type naiveTransport struct {
	rt            http.RoundTripper
	closeIdle     func()
	closeAll      func() error
	mu            sync.Mutex
	activeStreams int
	retired       bool
}

func (t *naiveTransport) acquire() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.retired {
		return false
	}
	t.activeStreams++
	return true
}

func (t *naiveTransport) release(closeIdle bool) {
	t.mu.Lock()
	if t.activeStreams > 0 {
		t.activeStreams--
	}
	shouldRetireClose := t.retired && t.activeStreams == 0
	shouldIdleClose := !t.retired && t.activeStreams == 0 && closeIdle
	if shouldIdleClose && t.closeIdle != nil {
		t.closeIdle()
	}
	t.mu.Unlock()
	if shouldRetireClose && t.closeAll != nil {
		_ = t.closeAll()
	}
}

func (t *naiveTransport) closeIdleIfUnused() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.retired && t.activeStreams == 0 && t.closeIdle != nil {
		t.closeIdle()
	}
}

func (t *naiveTransport) retire() error {
	t.mu.Lock()
	t.retired = true
	t.mu.Unlock()
	if t.closeAll != nil {
		return t.closeAll()
	}
	return nil
}

type Outbound struct {
	outbound.Adapter
	ctx          context.Context
	logger       logger.ContextLogger
	serverAddr   M.Socksaddr
	authHeader   string
	extraHeaders http.Header
	newTransport func() (*naiveTransport, error)
	tr           atomic.Pointer[naiveTransport]
	trMu         sync.Mutex
	closed       bool
	uotClient    *uot.Client
	closeIdle    atomic.Bool
}

func NewOutbound(
	ctx context.Context,
	_ adapter.Router,
	logger log.ContextLogger,
	tag string,
	options option.NaiveOutboundOptions,
) (adapter.Outbound, error) {
	if options.TLS == nil || !options.TLS.Enabled {
		return nil, C.ErrTLSRequired
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	serverAddr := options.ServerOptions.Build()
	tlsOpts := common.PtrValueOrDefault(options.TLS)
	if options.QUIC {
		if len(tlsOpts.ALPN) == 0 {
			tlsOpts.ALPN = []string{"h3"}
		}
	} else if len(tlsOpts.ALPN) == 0 {
		tlsOpts.ALPN = []string{http2.NextProtoTLS}
	}
	tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
		Context:        ctx,
		Logger:         logger,
		ServerAddress:  options.Server,
		Options:        tlsOpts,
		DomainResolver: options.DomainResolver,
	})
	if err != nil {
		return nil, err
	}

	var newTransport func() (*naiveTransport, error)
	if options.QUIC {
		newTransport = func() (*naiveTransport, error) {
			rt, idleFn, closeFn := buildHTTP3Transport(outboundDialer, serverAddr, tlsConfig)
			if rt == nil {
				return nil, E.New("naive QUIC requires with_quic build tag")
			}
			return &naiveTransport{rt: rt, closeIdle: idleFn, closeAll: closeFn}, nil
		}
	} else {
		newTransport = func() (*naiveTransport, error) {
			tracker := newConnTracker()
			tlsDialer := tls.NewDialer(&trackingDialer{Dialer: outboundDialer, tracker: tracker}, tlsConfig)
			h2 := &http2.Transport{
				ReadIdleTimeout:    30 * time.Second,
				PingTimeout:        15 * time.Second,
				DisableCompression: true,
				DialTLSContext: func(dialCtx context.Context, _, _ string, _ *tls.STDConfig) (net.Conn, error) {
					return tlsDialer.DialTLSContext(adapter.ContextForMultiplexSession(dialCtx), serverAddr)
				},
			}
			return &naiveTransport{
				rt: h2,
				closeIdle: func() {
					h2.CloseIdleConnections()
					tracker.closeAll(false)
				},
				closeAll: func() error {
					h2.CloseIdleConnections()
					tracker.closeAll(true)
					return nil
				},
			}, nil
		}
	}
	initTr, err := newTransport()
	if err != nil {
		return nil, err
	}

	authHeader := ""
	if options.Username != "" || options.Password != "" {
		raw := options.Username + ":" + options.Password
		authHeader = "Basic " + base64.StdEncoding.EncodeToString([]byte(raw))
	}

	uotOpts := common.PtrValueOrDefault(options.UDPOverTCP)
	networks := []string{N.NetworkTCP}
	if uotOpts.Enabled {
		networks = []string{N.NetworkTCP, N.NetworkUDP}
	}

	out := &Outbound{
		Adapter:      outbound.NewAdapterWithDialerOptions(C.TypeNaive, tag, networks, options.DialerOptions),
		ctx:          ctx,
		logger:       logger,
		serverAddr:   serverAddr,
		authHeader:   authHeader,
		extraHeaders: options.ExtraHeaders.Build(),
		newTransport: newTransport,
	}
	out.tr.Store(initTr)
	if uotOpts.Enabled {
		out.uotClient = &uot.Client{
			Dialer:  (*naiveDialer)(out),
			Version: uotOpts.Version,
		}
	}
	return out, nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(h.Close)
	return nil
}

func (h *Outbound) Close() error {
	h.trMu.Lock()
	h.closed = true
	old := h.tr.Swap(nil)
	h.trMu.Unlock()
	if old != nil {
		return old.retire()
	}
	return nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.dialStream(ctx, destination)
	case N.NetworkUDP:
		if h.uotClient == nil {
			return nil, E.New("UDP is not supported unless udp_over_tcp is enabled")
		}
		h.logger.InfoContext(ctx, "outbound UoT packet connection to ", destination)
		return h.uotClient.DialContext(ctx, network, destination)
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if h.uotClient == nil {
		return nil, E.New("UDP is not supported unless udp_over_tcp is enabled")
	}
	h.logger.InfoContext(ctx, "outbound UoT packet connection to ", destination)
	return h.uotClient.ListenPacket(ctx, destination)
}

func (h *Outbound) MultiplexEnabled() bool {
	return true
}

func (h *Outbound) InterfaceUpdated(_ context.Context) {
	h.trMu.Lock()
	if h.closed || h.newTransport == nil {
		h.trMu.Unlock()
		return
	}
	next, err := h.newTransport()
	if err != nil || next == nil {
		h.trMu.Unlock()
		h.CloseIdleConnections()
		return
	}
	old := h.tr.Swap(next)
	h.trMu.Unlock()
	if old != nil {
		_ = old.retire()
	}
}

func (h *Outbound) SetKeepIdleConnections(keep bool) {
	h.closeIdle.Store(!keep)
	if !keep {
		h.CloseIdleConnections()
	}
}

func (h *Outbound) CloseIdleConnections() {
	if cur := h.tr.Load(); cur != nil {
		cur.closeIdleIfUnused()
	}
}

func (h *Outbound) acquireTransport() (*naiveTransport, error) {
	for range 4 {
		cur := h.tr.Load()
		if cur == nil || cur.rt == nil {
			return nil, net.ErrClosed
		}
		if cur.acquire() {
			return cur, nil
		}
	}
	return nil, net.ErrClosed
}

func (h *Outbound) dialStream(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	pipeReader, pipeWriter := io.Pipe()
	streamCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stopHandshakeCancel := context.AfterFunc(ctx, cancel)

	target := destination.String()
	hdr := make(http.Header, len(h.extraHeaders)+3)
	for k, vals := range h.extraHeaders {
		for _, v := range vals {
			hdr.Add(k, v)
		}
	}
	if h.authHeader != "" {
		hdr.Set("Proxy-Authorization", h.authHeader)
	}
	hdr.Set("Padding", generatePaddingHeader())
	if hdr.Get("User-Agent") == "" {
		hdr.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	}

	req := (&http.Request{
		Method: http.MethodConnect,
		URL: &url.URL{
			Scheme: "https",
			Opaque: target,
			Host:   target,
		},
		Host:   target,
		Header: hdr,
		Body:   pipeReader,
	}).WithContext(streamCtx)

	tr, err := h.acquireTransport()
	if err != nil {
		_ = pipeWriter.Close()
		cancel()
		return nil, err
	}
	keepSession := adapter.KeepSessionFromContext(ctx)
	resp, err := tr.rt.RoundTrip(req)
	if !stopHandshakeCancel() {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		_ = pipeWriter.Close()
		cancel()
		tr.release(h.closeIdle.Load() && !keepSession)
		return nil, ctx.Err()
	}
	if err != nil {
		_ = pipeWriter.Close()
		cancel()
		tr.release(h.closeIdle.Load() && !keepSession)
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		_ = pipeWriter.Close()
		cancel()
		tr.release(h.closeIdle.Load() && !keepSession)
		return nil, E.New("naive CONNECT rejected: ", resp.Status)
	}

	usePadding := resp.Header.Get("Padding") != ""
	return &naiveStreamConn{
		outbound:    h,
		tr:          tr,
		reader:      resp.Body,
		writer:      pipeWriter,
		cancel:      cancel,
		usePadding:  usePadding,
		keepSession: keepSession,
	}, nil
}

type naiveDialer Outbound

func (d *naiveDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkTCP {
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	return (*Outbound)(d).dialStream(ctx, destination)
}

func (d *naiveDialer) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("naive raw packet listen unsupported")
}

func generatePaddingHeader() string {
	paddingLen := rand.IntN(32) + 30
	padding := make([]byte, paddingLen)
	bits := rand.Uint64()
	const nonHuffman = "!#$()+<>?@[]^`{}"
	for i := range 16 {
		padding[i] = nonHuffman[bits&15]
		bits >>= 4
	}
	for i := 16; i < paddingLen; i++ {
		padding[i] = '~'
	}
	return string(padding)
}

type naiveStreamConn struct {
	outbound    *Outbound
	tr          *naiveTransport
	reader      io.ReadCloser
	writer      *io.PipeWriter
	cancel      context.CancelFunc
	usePadding  bool
	keepSession bool

	readMu           sync.Mutex
	readPadding      int
	readRemaining    int
	paddingRemaining int

	writeMu        sync.Mutex
	writePadding   int
	closeWriteOnce sync.Once
	closeOnce      sync.Once
}

func (c *naiveStreamConn) Read(p []byte) (int, error) {
	if !c.usePadding {
		n, err := c.reader.Read(p)
		return n, baderror.WrapH2(err)
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.readRemaining > 0 {
		if len(p) > c.readRemaining {
			p = p[:c.readRemaining]
		}
		n, err := c.reader.Read(p)
		c.readRemaining -= n
		return n, baderror.WrapH2(err)
	}
	if c.paddingRemaining > 0 {
		if err := rw.SkipN(c.reader, c.paddingRemaining); err != nil {
			return 0, baderror.WrapH2(err)
		}
		c.paddingRemaining = 0
	}
	if c.readPadding < naivePaddingFrames {
		var hdr [3]byte
		if _, err := io.ReadFull(c.reader, hdr[:]); err != nil {
			return 0, baderror.WrapH2(err)
		}
		dataLen := int(binary.BigEndian.Uint16(hdr[:2]))
		padLen := int(hdr[2])
		if len(p) > dataLen {
			p = p[:dataLen]
		}
		n, err := c.reader.Read(p)
		if err != nil {
			return n, baderror.WrapH2(err)
		}
		c.readPadding++
		c.readRemaining = dataLen - n
		c.paddingRemaining = padLen
		return n, nil
	}
	n, err := c.reader.Read(p)
	return n, baderror.WrapH2(err)
}

func (c *naiveStreamConn) Write(p []byte) (int, error) {
	if !c.usePadding {
		n, err := c.writer.Write(p)
		return n, baderror.WrapH2(err)
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	total := 0
	for len(p) > 0 {
		if c.writePadding >= naivePaddingFrames {
			n, err := c.writer.Write(p)
			return total + n, baderror.WrapH2(err)
		}
		chunk := p
		if len(chunk) > 65535 {
			chunk = p[:65535]
		}
		padLen := rand.IntN(256)
		b := buf.NewSize(3 + len(chunk) + padLen)
		hdr := b.Extend(3)
		binary.BigEndian.PutUint16(hdr, uint16(len(chunk)))
		hdr[2] = byte(padLen)
		_, _ = b.Write(chunk)
		_ = b.WriteZeroN(padLen)
		_, err := c.writer.Write(b.Bytes())
		b.Release()
		if err != nil {
			return total, baderror.WrapH2(err)
		}
		c.writePadding++
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *naiveStreamConn) CloseWrite() error {
	var err error
	c.closeWriteOnce.Do(func() {
		if c.writer != nil {
			err = c.writer.Close()
		}
	})
	return err
}

func (c *naiveStreamConn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.CloseWrite()
		c.cancel()
		_ = c.reader.Close()
		if c.tr != nil {
			c.tr.release(c.outbound.closeIdle.Load() && !c.keepSession)
		}
	})
	return nil
}

func (c *naiveStreamConn) LocalAddr() net.Addr              { return M.Socksaddr{} }
func (c *naiveStreamConn) RemoteAddr() net.Addr             { return c.outbound.serverAddr }
func (c *naiveStreamConn) SetDeadline(time.Time) error      { return os.ErrInvalid }
func (c *naiveStreamConn) SetReadDeadline(time.Time) error  { return os.ErrInvalid }
func (c *naiveStreamConn) SetWriteDeadline(time.Time) error { return os.ErrInvalid }
func (c *naiveStreamConn) NeedAdditionalReadDeadline() bool { return true }
