package ssroutbound

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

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
)

// OutboundOptions configures a ShadowsocksR (SSR) outbound.
type OutboundOptions struct {
	option.DialerOptions
	option.ServerOptions
	Method        string             `json:"method"`
	Password      string             `json:"password"`
	Protocol      string             `json:"protocol,omitempty"`
	ProtocolParam string             `json:"protocol_param,omitempty"`
	Obfs          string             `json:"obfs,omitempty"`
	ObfsParam     string             `json:"obfs_param,omitempty"`
	Network       option.NetworkList `json:"network,omitempty"`
}

// RegisterOutbound registers HacBox's pure-Go ShadowsocksR outbound under sing-box's
// standard "shadowsocksr" type (overriding upstream's removed-outbound stub).
func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[OutboundOptions](registry, C.TypeShadowsocksR, NewOutbound)
}

var _ adapter.Outbound = (*Outbound)(nil)

type Outbound struct {
	outbound.Adapter
	logger     logger.ContextLogger
	dialer     N.Dialer
	serverAddr M.Socksaddr
	cipher     *ssrCipher
	obfs       ssrObfs
	protocol   ssrProtocol
}

func NewOutbound(ctx context.Context, _ adapter.Router, logger log.ContextLogger, tag string, options OutboundOptions) (adapter.Outbound, error) {
	if strings.TrimSpace(options.Server) == "" {
		return nil, E.New("shadowsocksr: missing server")
	}
	if options.ServerPort == 0 {
		return nil, E.New("shadowsocksr: missing server_port")
	}

	ciph, err := newSSRCipher(options.Method, options.Password)
	if err != nil {
		return nil, err
	}
	obfsImpl, err := pickObfs(options.Obfs, obfsBase{
		host:  options.Server,
		port:  options.ServerPort,
		key:   ciph.key,
		ivLen: ciph.spec.ivLen,
		param: options.ObfsParam,
	})
	if err != nil {
		return nil, err
	}
	protoImpl, err := pickProtocol(options.Protocol, protoBase{
		key:      ciph.key,
		overhead: obfsImpl.overhead(),
		param:    options.ProtocolParam,
	})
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

	networks := options.Network.Build()
	if len(networks) == 0 {
		networks = []string{N.NetworkTCP, N.NetworkUDP}
	}

	return &Outbound{
		Adapter:    outbound.NewAdapterWithDialerOptions(C.TypeShadowsocksR, tag, networks, options.DialerOptions),
		logger:     logger,
		dialer:     outboundDialer,
		serverAddr: options.ServerOptions.Build(),
		cipher:     ciph,
		obfs:       obfsImpl,
		protocol:   protoImpl,
	}, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		raw, err := h.dialer.DialContext(ctx, N.NetworkTCP, h.serverAddr)
		if err != nil {
			return nil, err
		}
		obfsConn := h.obfs.wrap(raw)
		ciphConn, err := h.cipher.wrapStream(obfsConn)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		protoConn := h.protocol.wrapStream(ciphConn, ciphConn.writeIV)
		addrBytes, err := encodeSSAddr(destination)
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
		return &lazyAddrConn{
			Conn:      protoConn,
			addrBytes: addrBytes,
		}, nil
	case N.NetworkUDP:
		pc, err := h.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return &ssrConnectedPacketConn{PacketConn: pc, dst: destination}, nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	raw, err := h.dialer.DialContext(ctx, N.NetworkUDP, h.serverAddr)
	if err != nil {
		return nil, err
	}
	return &ssrPacketConn{
		conn:     raw,
		cipher:   h.cipher,
		protocol: h.protocol,
	}, nil
}

// lazyAddrConn prepends the Shadowsocks destination address onto the first Write so
// SSR protocols (auth_sha1_v4, auth_aes128, auth_chain_a) bundle address + initial payload
// into the first authenticated frame.
type lazyAddrConn struct {
	net.Conn
	addrBytes []byte
	sentAddr  bool
	writeMu   sync.Mutex
}

// Server-first protocols need the address even when the client has no
// payload. If another writer is already sending it, let reads progress.
func (c *lazyAddrConn) Read(p []byte) (int, error) {
	if len(p) > 0 && c.writeMu.TryLock() {
		var err error
		if !c.sentAddr {
			_, err = c.writeLocked(nil)
		}
		c.writeMu.Unlock()
		if err != nil {
			return 0, err
		}
	}
	return c.Conn.Read(p)
}

func (c *lazyAddrConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.writeLocked(p)
}

func (c *lazyAddrConn) writeLocked(p []byte) (int, error) {
	if !c.sentAddr {
		c.sentAddr = true
		combined := make([]byte, len(c.addrBytes)+len(p))
		copy(combined, c.addrBytes)
		copy(combined[len(c.addrBytes):], p)
		if _, err := c.Conn.Write(combined); err != nil {
			_ = c.Conn.Close()
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}

type ssrPacketConn struct {
	conn     net.Conn
	cipher   *ssrCipher
	protocol ssrProtocol
	readMu   sync.Mutex
	writeMu  sync.Mutex
}

func (c *ssrPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	buf := make([]byte, 65536)
	n, err := c.conn.Read(buf)
	if err != nil {
		return 0, nil, err
	}
	plain, err := c.cipher.decryptPacket(buf[:n])
	if err != nil {
		return 0, nil, err
	}
	decoded, err := c.protocol.decodePacket(plain)
	if err != nil {
		return 0, nil, err
	}
	src, hdrLen, err := decodeSSAddr(decoded)
	if err != nil {
		return 0, nil, err
	}
	copied := copy(p, decoded[hdrLen:])
	return copied, src.UDPAddr(), nil
}

func (c *ssrPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	dst := M.SocksaddrFromNet(addr)
	addrBytes, err := encodeSSAddr(dst)
	if err != nil {
		return 0, err
	}
	raw := make([]byte, len(addrBytes)+len(p))
	copy(raw, addrBytes)
	copy(raw[len(addrBytes):], p)
	framed, err := c.protocol.encodePacket(raw)
	if err != nil {
		return 0, err
	}
	enc, err := c.cipher.encryptPacket(framed)
	if err != nil {
		return 0, err
	}
	if _, err := c.conn.Write(enc); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *ssrPacketConn) Close() error                       { return c.conn.Close() }
func (c *ssrPacketConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *ssrPacketConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *ssrPacketConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *ssrPacketConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

type ssrConnectedPacketConn struct {
	net.PacketConn
	dst M.Socksaddr
}

func (c *ssrConnectedPacketConn) Read(p []byte) (int, error) {
	n, _, err := c.PacketConn.ReadFrom(p)
	return n, err
}

func (c *ssrConnectedPacketConn) Write(p []byte) (int, error) {
	return c.PacketConn.WriteTo(p, c.dst.UDPAddr())
}

func (c *ssrConnectedPacketConn) RemoteAddr() net.Addr {
	return c.dst.UDPAddr()
}

func encodeSSAddr(dst M.Socksaddr) ([]byte, error) {
	if dst.IsFqdn() {
		if len(dst.Fqdn) > 255 {
			return nil, E.New("ssr: domain too long")
		}
		b := make([]byte, 1+1+len(dst.Fqdn)+2)
		b[0] = 3
		b[1] = byte(len(dst.Fqdn))
		copy(b[2:], dst.Fqdn)
		binary.BigEndian.PutUint16(b[2+len(dst.Fqdn):], dst.Port)
		return b, nil
	}
	addr := dst.Addr.Unmap()
	if addr.Is4() {
		v4 := addr.As4()
		b := make([]byte, 1+4+2)
		b[0] = 1
		copy(b[1:5], v4[:])
		binary.BigEndian.PutUint16(b[5:7], dst.Port)
		return b, nil
	}
	if addr.Is6() {
		v6 := addr.As16()
		b := make([]byte, 1+16+2)
		b[0] = 4
		copy(b[1:17], v6[:])
		binary.BigEndian.PutUint16(b[17:19], dst.Port)
		return b, nil
	}
	return nil, E.New("ssr: invalid destination address")
}

func decodeSSAddr(b []byte) (M.Socksaddr, int, error) {
	if len(b) < 4 {
		return M.Socksaddr{}, 0, E.New("ssr: address truncated")
	}
	switch b[0] {
	case 1:
		if len(b) < 7 {
			return M.Socksaddr{}, 0, E.New("ssr: ipv4 address truncated")
		}
		return M.Socksaddr{
			Addr: netip.AddrFrom4([4]byte(b[1:5])),
			Port: binary.BigEndian.Uint16(b[5:7]),
		}, 7, nil
	case 4:
		if len(b) < 19 {
			return M.Socksaddr{}, 0, E.New("ssr: ipv6 address truncated")
		}
		return M.Socksaddr{
			Addr: netip.AddrFrom16([16]byte(b[1:17])),
			Port: binary.BigEndian.Uint16(b[17:19]),
		}, 19, nil
	case 3:
		l := int(b[1])
		if len(b) < 4+l {
			return M.Socksaddr{}, 0, E.New("ssr: domain address truncated")
		}
		return M.Socksaddr{
			Fqdn: string(b[2 : 2+l]),
			Port: binary.BigEndian.Uint16(b[2+l : 4+l]),
		}, 4 + l, nil
	default:
		return M.Socksaddr{}, 0, fmt.Errorf("ssr: unknown address type %d", b[0])
	}
}
