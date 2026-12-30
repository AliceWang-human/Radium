//go:build with_quic

package juicityoutbound

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/hacrubin/hacbox/core-shared/internal/quicutil"
	"github.com/hacrubin/hacbox/core-shared/internal/session"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	sTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	sQUIC "github.com/sagernet/sing-quic"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	TypeJuicity = "juicity"

	juicityVersion0     byte = 0x00
	cmdAuthenticate     byte = 0x00
	networkByteTCP      byte = 0x01
	networkByteUDP      byte = 0x03
	atypIPv4            byte = 0x01
	atypDomain          byte = 0x03
	atypIPv6            byte = 0x04
	authenticateFrameSz      = 2 + 16 + 32
)

// OutboundOptions configures a Juicity QUIC proxy outbound compatible with official juicity-server.
type OutboundOptions struct {
	option.DialerOptions
	option.ServerOptions
	UUID                  string `json:"uuid"`
	Password              string `json:"password"`
	CongestionControl     string `json:"congestion_control,omitempty"` // bbr | cubic | new_reno
	PinnedCertChainSHA256 string `json:"pinned_certchain_sha256,omitempty"`
	option.OutboundTLSOptionsContainer
}

// RegisterOutbound registers the "juicity" outbound type on sing-box's outbound registry.
func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[OutboundOptions](registry, TypeJuicity, NewOutbound)
}

var (
	_ adapter.OutboundWithMultiplex   = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper    = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger            logger.ContextLogger
	dialer            N.Dialer
	serverAddr        M.Socksaddr
	tlsConfig         sTLS.Config
	stdTLSConfig      *tls.Config
	uuid              [16]byte
	password          string
	congestionControl string

	connMu    sync.Mutex
	sessions  session.Shared[*quicSession]
	closeIdle bool
	streams   int
}

type quicSession struct {
	quicConn *quic.Conn
	rawConn  net.Conn
	closed   chan struct{}
	once     sync.Once
}

func (s *quicSession) Alive() bool {
	select {
	case <-s.closed:
		return false
	case <-s.quicConn.Context().Done():
		return false
	default:
		return true
	}
}

func (s *quicSession) Shutdown() {
	s.once.Do(func() {
		close(s.closed)
		_ = s.quicConn.CloseWithError(0, "closed")
		_ = s.rawConn.Close()
	})
}

func NewOutbound(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options OutboundOptions) (adapter.Outbound, error) {
	if strings.TrimSpace(options.Server) == "" {
		return nil, E.New("juicity: missing server")
	}
	if options.ServerPort == 0 {
		options.ServerPort = 443
	}
	parsedUUID, err := uuid.FromString(strings.TrimSpace(options.UUID))
	if err != nil {
		return nil, E.Cause(err, "juicity: invalid uuid")
	}

	tlsOpts := options.TLS
	if tlsOpts == nil {
		tlsOpts = &option.OutboundTLSOptions{Enabled: true}
	} else {
		cp := *tlsOpts
		cp.Enabled = true
		tlsOpts = &cp
	}
	// Juicity always uses QUIC (quic-go via sing-quic), which requires stdlib *tls.Config and rejects uTLS.
	tlsOpts.UTLS = nil
	if len(tlsOpts.ALPN) == 0 {
		tlsOpts.ALPN = []string{"h3"}
	}
	if tlsOpts.MinVersion == "" {
		tlsOpts.MinVersion = "1.3"
	}

	var pinnedHash []byte
	if pin := strings.TrimSpace(options.PinnedCertChainSHA256); pin != "" {
		pinnedHash, err = decodeCertPin(pin)
		if err != nil {
			return nil, E.Cause(err, "juicity: invalid pinned_certchain_sha256")
		}
		tlsOpts.Insecure = true
	}

	sni := tlsOpts.ServerName
	if sni == "" {
		sni = options.Server
	}

	var (
		tlsConfig    sTLS.Config
		stdTLSConfig *tls.Config
	)
	if len(pinnedHash) > 0 {
		stdTLSConfig = &tls.Config{
			ServerName:         sni,
			NextProtos:         tlsOpts.ALPN,
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true,
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if !bytes.Equal(GenerateCertChainHash(rawCerts), pinnedHash) {
					return E.New("juicity: pinned certificate chain SHA256 mismatch")
				}
				return nil
			},
		}
	} else {
		tlsConfig, err = sTLS.NewClient(ctx, logger, options.Server, *tlsOpts)
		if err != nil {
			return nil, E.Cause(err, "juicity: configure TLS")
		}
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

	return &Outbound{
		Adapter:           outbound.NewAdapterWithDialerOptions(TypeJuicity, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		logger:            logger,
		dialer:            outboundDialer,
		serverAddr:        options.ServerOptions.Build(),
		tlsConfig:         tlsConfig,
		stdTLSConfig:      stdTLSConfig,
		uuid:              parsedUUID,
		password:          options.Password,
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
	h.sessions.Close()
	return nil
}

func (h *Outbound) MultiplexEnabled() bool {
	return true
}

func (h *Outbound) InterfaceUpdated(_ context.Context) {
	h.sessions.Reset()
}

func (h *Outbound) SetKeepIdleConnections(keep bool) {
	h.connMu.Lock()
	h.closeIdle = !keep
	h.finishIdleLocked(!keep)
}

func (h *Outbound) CloseIdleConnections() {
	h.connMu.Lock()
	h.finishIdleLocked(true)
}

func (h *Outbound) releaseStream(keepSession bool) {
	h.connMu.Lock()
	h.streams--
	h.finishIdleLocked(h.closeIdle && !keepSession)
}

func (h *Outbound) finishIdleLocked(drop bool) {
	var idle *quicSession
	if drop && h.streams == 0 {
		idle = h.sessions.TakeIdle()
	}
	h.connMu.Unlock()
	if idle != nil {
		idle.Shutdown()
	}
}

func (h *Outbound) getSession(ctx context.Context) (*quicSession, error) {
	return h.sessions.Get(ctx, h.dialSession)
}

func (h *Outbound) dialSession(ctx context.Context) (*quicSession, error) {
	rawConn, err := h.dialer.DialContext(adapter.ContextForMultiplexSession(ctx), N.NetworkUDP, h.serverAddr)
	if err != nil {
		return nil, E.Cause(err, "juicity: dial UDP")
	}

	qCfg := &quic.Config{
		InitialStreamReceiveWindow:     8 * 1024 * 1024,
		MaxStreamReceiveWindow:         8 * 1024 * 1024,
		InitialConnectionReceiveWindow: 16 * 1024 * 1024,
		MaxConnectionReceiveWindow:     16 * 1024 * 1024,
		KeepAlivePeriod:                10 * time.Second,
		MaxIdleTimeout:                 45 * time.Second,
		HandshakeIdleTimeout:           8 * time.Second,
		DisablePathMTUDiscovery:        false,
	}

	var quicConn *quic.Conn
	if h.stdTLSConfig != nil {
		quicConn, err = quic.DialConn(ctx, rawConn, h.stdTLSConfig.Clone(), qCfg)
		if err != nil {
			_ = rawConn.Close()
			return nil, E.Cause(err, "juicity: QUIC handshake")
		}
	} else {
		quicConn, err = sQUIC.Dial(ctx, rawConn, h.tlsConfig, qCfg)
		if err != nil {
			_ = rawConn.Close()
			return nil, E.Cause(err, "juicity: QUIC handshake")
		}
	}

	quicutil.SetCongestionControl(quicConn, h.congestionControl)

	if err := h.sendAuthenticate(ctx, quicConn); err != nil {
		_ = quicConn.CloseWithError(0, "auth failed")
		_ = rawConn.Close()
		return nil, E.Cause(err, "juicity: authenticate")
	}

	sess := &quicSession{
		quicConn: quicConn,
		rawConn:  rawConn,
		closed:   make(chan struct{}),
	}
	go func() {
		<-quicConn.Context().Done()
		sess.Shutdown()
	}()

	return sess, nil
}

func (h *Outbound) sendAuthenticate(ctx context.Context, quicConn *quic.Conn) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	uni, err := quicConn.OpenUniStreamSync(ctx)
	if err != nil {
		return err
	}
	defer uni.Close()

	tlsState := quicConn.ConnectionState().TLS
	token, err := tlsState.ExportKeyingMaterial(string(h.uuid[:]), []byte(h.password), 32)
	if err != nil {
		return err
	}
	var frame [authenticateFrameSz]byte
	frame[0] = juicityVersion0
	frame[1] = cmdAuthenticate
	copy(frame[2:18], h.uuid[:])
	copy(frame[18:50], token)
	stop := context.AfterFunc(ctx, func() { _ = uni.SetWriteDeadline(time.Now()) })
	_, err = uni.Write(frame[:])
	if !stop() || ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func (h *Outbound) openStream(ctx context.Context) (*quic.Stream, func(), error) {
	keepSession := adapter.KeepSessionFromContext(ctx)
	h.connMu.Lock()
	h.streams++
	h.connMu.Unlock()

	for attempt := 0; attempt < 2; attempt++ {
		sess, err := h.getSession(ctx)
		if err != nil {
			h.releaseStream(keepSession)
			return nil, nil, err
		}
		stream, err := sess.quicConn.OpenStreamSync(ctx)
		if err == nil {
			return stream, func() { h.releaseStream(keepSession) }, nil
		}
		// If only the caller's request context was canceled/timed out while the shared QUIC
		// session is still healthy, DO NOT tear down the session and break sibling streams.
		if ctx.Err() != nil && sess.quicConn.Context().Err() == nil {
			h.releaseStream(keepSession)
			return nil, nil, ctx.Err()
		}
		sess.Shutdown()
		if attempt == 1 {
			h.releaseStream(keepSession)
			return nil, nil, err
		}
	}
	h.releaseStream(keepSession)
	return nil, nil, E.New("juicity: failed to open stream")
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.openDestination(ctx, networkByteTCP, destination)
	case N.NetworkUDP:
		pc, err := h.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return &juicityConnectedPacketConn{PacketConn: pc, dst: destination}, nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	base, err := h.openDestination(ctx, networkByteUDP, destination)
	if err != nil {
		return nil, err
	}
	return &juicityPacketConn{conn: base, dst: destination}, nil
}

// Send the destination once before handing the stream to either reader
// or writer. Server-first protocols can now start without a client payload.
func (h *Outbound) openDestination(ctx context.Context, network byte, dst M.Socksaddr) (net.Conn, error) {
	addr, err := encodeSocksAddr(dst)
	if err != nil {
		return nil, err
	}
	stream, release, err := h.openStream(ctx)
	if err != nil {
		return nil, err
	}
	conn := &juicityStreamConn{stream: stream, dst: dst, onClose: release}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { stream.CancelWrite(0) })
	header := append([]byte{network}, addr...)
	n, err := stream.Write(header)
	if !stop() {
		err = ctx.Err()
	}
	if err == nil && n != len(header) {
		err = io.ErrShortWrite
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

type juicityStreamConn struct {
	stream *quic.Stream

	dst     M.Socksaddr
	onClose func()
	writeMu sync.Mutex

	closeOnce sync.Once
}

func (c *juicityStreamConn) Read(p []byte) (int, error) {
	return c.stream.Read(p)
}

func (c *juicityStreamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.stream.Write(p)
}

func (c *juicityStreamConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.stream.Close()
}

func (c *juicityStreamConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		_ = c.stream.SetWriteDeadline(time.Now())
		c.writeMu.Lock()
		c.stream.CancelRead(0)
		err = c.stream.Close()
		c.writeMu.Unlock()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

func (c *juicityStreamConn) LocalAddr() net.Addr                { return M.Socksaddr{} }
func (c *juicityStreamConn) RemoteAddr() net.Addr               { return c.dst.TCPAddr() }
func (c *juicityStreamConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *juicityStreamConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *juicityStreamConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

type juicityPacketConn struct {
	dst     M.Socksaddr
	conn    net.Conn
	readMu  sync.Mutex
	writeMu sync.Mutex
}

func (c *juicityPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	var head [1]byte
	if _, err := io.ReadFull(c.conn, head[:]); err != nil {
		return 0, nil, err
	}
	n, addr, err := c.readFrame(p, head[0])
	// Once a frame has begun, a failed read cannot resume at a new header.
	if err != nil {
		_ = c.conn.Close()
	}
	return n, addr, err
}

func (c *juicityPacketConn) readFrame(p []byte, kind byte) (int, net.Addr, error) {
	src, err := readSocksAddr(c.conn, kind)
	if err != nil {
		return 0, nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(c.conn, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	payloadLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if payloadLen <= len(p) {
		if _, err := io.ReadFull(c.conn, p[:payloadLen]); err != nil {
			return 0, nil, err
		}
		return payloadLen, src.UDPAddr(), nil
	}
	if _, err := io.ReadFull(c.conn, p); err != nil {
		return 0, nil, err
	}
	if _, err := io.CopyN(io.Discard, c.conn, int64(payloadLen-len(p))); err != nil {
		return 0, nil, err
	}
	return len(p), src.UDPAddr(), nil
}

func (c *juicityPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if len(p) > 65535 {
		return 0, E.New("juicity: UDP payload too large")
	}
	dst := M.SocksaddrFromNet(addr)
	if !dst.IsValid() {
		dst = c.dst
	}
	addrBytes, err := encodeSocksAddr(dst)
	if err != nil {
		return 0, err
	}
	frame := make([]byte, len(addrBytes)+2+len(p))
	copy(frame, addrBytes)
	binary.BigEndian.PutUint16(frame[len(addrBytes):], uint16(len(p)))
	copy(frame[len(addrBytes)+2:], p)
	n, err := c.conn.Write(frame)
	if err == nil && n != len(frame) {
		err = io.ErrShortWrite
	}
	if err != nil {
		if n > 0 {
			_ = c.conn.Close()
		}
		return 0, err
	}
	return len(p), nil
}

func (c *juicityPacketConn) Close() error                       { return c.conn.Close() }
func (c *juicityPacketConn) LocalAddr() net.Addr                { return M.Socksaddr{} }
func (c *juicityPacketConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *juicityPacketConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *juicityPacketConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

type juicityConnectedPacketConn struct {
	net.PacketConn
	dst M.Socksaddr
}

func (c *juicityConnectedPacketConn) Read(p []byte) (int, error) {
	n, _, err := c.PacketConn.ReadFrom(p)
	return n, err
}

func (c *juicityConnectedPacketConn) Write(p []byte) (int, error) {
	return c.PacketConn.WriteTo(p, c.dst.UDPAddr())
}

func (c *juicityConnectedPacketConn) RemoteAddr() net.Addr {
	return c.dst.UDPAddr()
}

func encodeSocksAddr(dst M.Socksaddr) ([]byte, error) {
	if dst.IsFqdn() {
		if len(dst.Fqdn) > 255 {
			return nil, E.New("juicity: domain too long")
		}
		b := make([]byte, 1+1+len(dst.Fqdn)+2)
		b[0] = atypDomain
		b[1] = byte(len(dst.Fqdn))
		copy(b[2:], dst.Fqdn)
		binary.BigEndian.PutUint16(b[2+len(dst.Fqdn):], dst.Port)
		return b, nil
	}
	addr := dst.Addr.Unmap()
	if addr.Is4() {
		v4 := addr.As4()
		b := make([]byte, 1+4+2)
		b[0] = atypIPv4
		copy(b[1:5], v4[:])
		binary.BigEndian.PutUint16(b[5:7], dst.Port)
		return b, nil
	}
	if addr.Is6() {
		v6 := addr.As16()
		b := make([]byte, 1+16+2)
		b[0] = atypIPv6
		copy(b[1:17], v6[:])
		binary.BigEndian.PutUint16(b[17:19], dst.Port)
		return b, nil
	}
	return nil, E.New("juicity: invalid destination address")
}

func readSocksAddr(r io.Reader, kind byte) (M.Socksaddr, error) {
	switch kind {
	case atypIPv4:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return M.Socksaddr{}, err
		}
		return M.Socksaddr{
			Addr: netip.AddrFrom4([4]byte(buf[0:4])),
			Port: binary.BigEndian.Uint16(buf[4:6]),
		}, nil
	case atypIPv6:
		var buf [18]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return M.Socksaddr{}, err
		}
		return M.Socksaddr{
			Addr: netip.AddrFrom16([16]byte(buf[0:16])),
			Port: binary.BigEndian.Uint16(buf[16:18]),
		}, nil
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return M.Socksaddr{}, err
		}
		buf := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return M.Socksaddr{}, err
		}
		return M.Socksaddr{
			Fqdn: string(buf[:l[0]]),
			Port: binary.BigEndian.Uint16(buf[l[0]:]),
		}, nil
	default:
		return M.Socksaddr{}, fmt.Errorf("juicity: unknown address type %d", kind)
	}
}

// GenerateCertChainHash matches github.com/juicity/juicity/common.GenerateCertChainHash.
func GenerateCertChainHash(rawCerts [][]byte) []byte {
	var chainHash []byte
	for _, cert := range rawCerts {
		certHash := sha256.Sum256(cert)
		if chainHash == nil {
			chainHash = make([]byte, sha256.Size)
			copy(chainHash, certHash[:])
		} else {
			combined := make([]byte, 0, len(chainHash)+sha256.Size)
			combined = append(combined, chainHash...)
			combined = append(combined, certHash[:]...)
			next := sha256.Sum256(combined)
			chainHash = next[:]
		}
	}
	return chainHash
}

func decodeCertPin(raw string) ([]byte, error) {
	if b, err := base64.URLEncoding.DecodeString(raw); err == nil && len(b) == sha256.Size {
		return b, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(raw); err == nil && len(b) == sha256.Size {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == sha256.Size {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(raw); err == nil && len(b) == sha256.Size {
		return b, nil
	}
	if b, err := hex.DecodeString(raw); err == nil && len(b) == sha256.Size {
		return b, nil
	}
	return nil, E.New("expected 32-byte base64 or hex SHA256 hash")
}
