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

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	sTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	sQUIC "github.com/sagernet/sing-quic"
	congestion_meta1 "github.com/sagernet/sing-quic/congestion_meta1"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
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
	ctx               context.Context
	logger            logger.ContextLogger
	dialer            N.Dialer
	serverAddr        M.Socksaddr
	tlsConfig         sTLS.Config
	stdTLSConfig      *tls.Config
	uuid              [16]byte
	password          string
	congestionControl string

	connMu    sync.Mutex
	session   *quicSession
	closeIdle bool
	streams   int
}

type quicSession struct {
	quicConn *quic.Conn
	rawConn  net.Conn
	closed   chan struct{}
	once     sync.Once
}

func (s *quicSession) active() bool {
	select {
	case <-s.closed:
		return false
	case <-s.quicConn.Context().Done():
		return false
	default:
		return true
	}
}

func (s *quicSession) close() {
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
		ctx:               ctx,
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
	h.connMu.Lock()
	s := h.session
	h.session = nil
	h.connMu.Unlock()
	if s != nil {
		s.close()
	}
	return nil
}

func (h *Outbound) MultiplexEnabled() bool {
	return true
}

func (h *Outbound) InterfaceUpdated(_ context.Context) {
	_ = h.Close()
}

func (h *Outbound) SetKeepIdleConnections(keep bool) {
	h.connMu.Lock()
	h.closeIdle = !keep
	idle := !keep && h.streams == 0
	var s *quicSession
	if idle {
		s = h.session
		h.session = nil
	}
	h.connMu.Unlock()
	if s != nil {
		s.close()
	}
}

func (h *Outbound) CloseIdleConnections() {
	h.connMu.Lock()
	var s *quicSession
	if h.streams == 0 {
		s = h.session
		h.session = nil
	}
	h.connMu.Unlock()
	if s != nil {
		s.close()
	}
}

func (h *Outbound) releaseStream(keepSession bool) {
	h.connMu.Lock()
	h.streams--
	var s *quicSession
	if h.closeIdle && !keepSession && h.streams == 0 {
		s = h.session
		h.session = nil
	}
	h.connMu.Unlock()
	if s != nil {
		s.close()
	}
}

func (h *Outbound) getSession(ctx context.Context) (*quicSession, error) {
	h.connMu.Lock()
	if h.session != nil && h.session.active() {
		s := h.session
		h.connMu.Unlock()
		return s, nil
	}
	old := h.session
	h.session = nil
	h.connMu.Unlock()
	if old != nil {
		old.close()
	}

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

	applyCongestionControl(quicConn, h.congestionControl)

	if err := h.sendAuthenticate(quicConn); err != nil {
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
		sess.close()
	}()

	h.connMu.Lock()
	if h.session != nil && h.session.active() {
		existing := h.session
		h.connMu.Unlock()
		sess.close()
		return existing, nil
	}
	h.session = sess
	h.connMu.Unlock()
	return sess, nil
}

func (h *Outbound) sendAuthenticate(quicConn *quic.Conn) error {
	uni, err := quicConn.OpenUniStream()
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
	_, err = uni.Write(frame[:])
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
		sess.close()
		h.connMu.Lock()
		if h.session == sess {
			h.session = nil
		}
		h.connMu.Unlock()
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
		stream, release, err := h.openStream(ctx)
		if err != nil {
			return nil, err
		}
		return &juicityStreamConn{
			stream:   stream,
			network:  networkByteTCP,
			dst:      destination,
			onClose:  release,
		}, nil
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
	stream, release, err := h.openStream(ctx)
	if err != nil {
		return nil, err
	}
	base := &juicityStreamConn{
		stream:  stream,
		network: networkByteUDP,
		dst:     destination,
		onClose: release,
	}
	return &juicityPacketConn{conn: base}, nil
}

type juicityStreamConn struct {
	stream     *quic.Stream
	network    byte
	dst        M.Socksaddr
	onClose    func()
	writeMu    sync.Mutex
	headerSent bool
	closeOnce  sync.Once
}

func (c *juicityStreamConn) Read(p []byte) (int, error) {
	return c.stream.Read(p)
}

func (c *juicityStreamConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if !c.headerSent {
		addrBytes, err := encodeSocksAddr(c.dst)
		if err != nil {
			return 0, err
		}
		buf := make([]byte, 1+len(addrBytes)+len(p))
		buf[0] = c.network
		copy(buf[1:], addrBytes)
		copy(buf[1+len(addrBytes):], p)
		if _, err := c.stream.Write(buf); err != nil {
			return 0, err
		}
		c.headerSent = true
		return len(p), nil
	}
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
	conn    *juicityStreamConn
	readMu  sync.Mutex
	writeMu sync.Mutex
}

func (c *juicityPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	src, err := readSocksAddr(c.conn)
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
		dst = c.conn.dst
	}
	addrBytes, err := encodeSocksAddr(dst)
	if err != nil {
		return 0, err
	}
	frame := make([]byte, len(addrBytes)+2+len(p))
	copy(frame, addrBytes)
	binary.BigEndian.PutUint16(frame[len(addrBytes):], uint16(len(p)))
	copy(frame[len(addrBytes)+2:], p)
	if _, err := c.conn.Write(frame); err != nil {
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

func readSocksAddr(r io.Reader) (M.Socksaddr, error) {
	var head [1]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return M.Socksaddr{}, err
	}
	switch head[0] {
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
		return M.Socksaddr{}, fmt.Errorf("juicity: unknown address type %d", head[0])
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
