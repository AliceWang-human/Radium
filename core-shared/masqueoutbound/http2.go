//go:build with_quic && with_gvisor

package masqueoutbound

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/net/http2"
)

// The HTTP/2 CONNECT and WARP variants follow HacBox v0.3.2. Session
// ownership and cancellation use the same shared dial as our HTTP/3 path.
func (h *Outbound) dialHTTP2(ctx context.Context) (*masqueTunnel, error) {
	conn, err := h.dialer.DialContext(adapter.ContextForMultiplexSession(ctx), N.NetworkTCP, h.serverAddr)
	if err != nil {
		return nil, fmt.Errorf("masque: dial TCP: %w", err)
	}
	cfg := h.tlsConfig.Clone()
	cfg.NextProtos = []string{http2.NextProtoTLS}
	stream := tls.Client(conn, cfg)
	// NewClientConn writes the preface before RoundTrip sees its context.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	ch, err := h.openHTTP2(ctx, stream)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if !stop() || ctx.Err() != nil {
		ch.close()
		return nil, ctx.Err()
	}
	tunnel, err := h.openIPStack(ch)
	if err != nil {
		ch.close()
	}
	return tunnel, err
}

func (h *Outbound) openHTTP2(ctx context.Context, stream *tls.Conn) (capsuleChannel, error) {
	var empty capsuleChannel
	if err := stream.HandshakeContext(ctx); err != nil {
		return empty, fmt.Errorf("masque: TLS: %w", err)
	}
	if stream.ConnectionState().NegotiatedProtocol != http2.NextProtoTLS {
		return empty, fmt.Errorf("masque: server did not negotiate h2")
	}
	tr := http2.Transport{DisableCompression: true, ReadIdleTimeout: 30 * time.Second, PingTimeout: 10 * time.Second}
	client, err := tr.NewClientConn(stream)
	if err != nil {
		return empty, err
	}
	// The channel must outlive the timeout of the first connection using it.
	lifetime, cancel := context.WithCancel(context.WithoutCancel(ctx))
	reader, writer := io.Pipe()
	closeSession := func() { cancel(); _ = writer.Close(); _ = reader.Close(); _ = client.Close() }
	req, err := http.NewRequestWithContext(lifetime, http.MethodConnect, h.connectURI, reader)
	if err != nil {
		closeSession()
		return empty, err
	}
	raw := cloudflareEndpoint(req.URL.Hostname()) || cloudflareEndpoint(h.tlsConfig.ServerName)
	if raw {
		if req.URL.Port() == "" {
			req.Host = net.JoinHostPort(req.URL.Hostname(), "443")
		}
		req.Header.Set("cf-connect-proto", "cf-connect-ip")
		req.Header.Set("pq-enabled", "false")
	} else {
		req.Header.Set(":protocol", "connect-ip")
		req.Header.Set(http3.CapsuleProtocolHeader, "?1")
	}
	req.ContentLength = -1
	resp, err := client.RoundTrip(req)
	if err != nil {
		closeSession()
		return empty, fmt.Errorf("masque: HTTP/2 CONNECT-IP: %w", err)
	}
	ch := capsuleChannel{Reader: resp.Body, Writer: writer, rawIP: raw, close: func() { closeSession(); _ = resp.Body.Close() }}
	if resp.StatusCode/100 != 2 {
		ch.close()
		return empty, fmt.Errorf("masque: HTTP/2 CONNECT-IP rejected with HTTP %d", resp.StatusCode)
	}
	return ch, nil
}

func cloudflareEndpoint(host string) bool {
	name := "." + strings.TrimSuffix(strings.ToLower(host), ".")
	return strings.HasSuffix(name, ".cloudflareaccess.com") || strings.HasSuffix(name, ".cloudflareclient.com")
}
