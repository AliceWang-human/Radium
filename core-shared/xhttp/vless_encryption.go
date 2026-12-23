package xhttp

import (
	"context"
	"encoding/base64"
	"net"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/xtls/xray-core/proxy/vless/encryption"
)

// Keep the instance on the outbound so 0-RTT tickets survive individual connections.
func newVLESSEncryption(value string) (*encryption.ClientInstance, error) {
	value = strings.TrimSpace(value)
	if value == "" || value == "none" {
		return nil, nil
	}
	parts := strings.Split(value, ".")
	if len(parts) < 4 || parts[0] != "mlkem768x25519plus" {
		return nil, E.New("unsupported VLESS encryption")
	}
	var mode, seconds uint32
	switch parts[1] {
	case "native":
	case "xorpub":
		mode = 1
	case "random":
		mode = 2
	default:
		return nil, E.New("invalid VLESS encryption mode")
	}
	switch parts[2] {
	case "1rtt":
	case "0rtt":
		seconds = 1
	default:
		return nil, E.New("invalid VLESS encryption round trips")
	}

	var keys [][]byte
	var padding []string
	for _, part := range parts[3:] {
		if len(keys) == 0 && len(part) > 0 && len(part) < 20 {
			padding = append(padding, part)
			continue
		}
		key, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil || (len(key) != 32 && len(key) != 1184) {
			return nil, E.New("invalid VLESS encryption public key")
		}
		keys = append(keys, key)
	}
	client := new(encryption.ClientInstance)
	if err := client.Init(keys, mode, seconds, strings.Join(padding, ".")); err != nil {
		return nil, E.Cause(err, "initialize VLESS encryption")
	}
	return client, nil
}

type tcpTransport struct {
	dialer    N.Dialer
	server    M.Socksaddr
	tlsConfig tls.Config
}

func (t *tcpTransport) DialContext(ctx context.Context) (net.Conn, error) {
	if t.tlsConfig != nil {
		return tls.NewDialer(t.dialer, t.tlsConfig).DialTLSContext(ctx, t.server)
	}
	return t.dialer.DialContext(ctx, N.NetworkTCP, t.server)
}

func (*tcpTransport) Close() error { return nil }

type vlessTransport struct {
	adapter.V2RayClientTransport
	encryption *encryption.ClientInstance
}

// The encryption handshake runs inside the selected transport, before the VLESS header.
func (t *vlessTransport) DialContext(ctx context.Context) (net.Conn, error) {
	conn, err := t.V2RayClientTransport.DialContext(ctx)
	if err != nil || t.encryption == nil {
		return conn, err
	}
	handshake, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	stop := context.AfterFunc(handshake, func() { _ = conn.Close() })
	secure, err := t.encryption.Handshake(conn)
	if !stop() {
		if secure != nil {
			_ = secure.Close()
		}
		return nil, handshake.Err()
	}
	if err != nil {
		_ = conn.Close()
		return nil, E.Cause(err, "VLESS encryption handshake")
	}
	return secure, nil
}

func (t *vlessTransport) MultiplexEnabled() bool {
	tr, ok := t.V2RayClientTransport.(adapter.V2RayMultiplexClientTransport)
	return ok && tr.MultiplexEnabled()
}

func (t *vlessTransport) Reset() {
	if tr, ok := t.V2RayClientTransport.(*Client); ok {
		tr.Reset()
	} else {
		_ = t.Close()
	}
}

func (t *vlessTransport) SetKeepIdleConnections(keep bool) {
	if tr, ok := t.V2RayClientTransport.(adapter.IdleConnectionKeeper); ok {
		tr.SetKeepIdleConnections(keep)
	}
}

func (t *vlessTransport) CloseIdleConnections() {
	if tr, ok := t.V2RayClientTransport.(adapter.IdleConnectionKeeper); ok {
		tr.CloseIdleConnections()
	}
}
