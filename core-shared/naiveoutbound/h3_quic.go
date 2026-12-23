//go:build with_quic

package naiveoutbound

import (
	"context"
	"net/http"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	sQUIC "github.com/sagernet/sing-quic"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func buildHTTP3Transport(dialer N.Dialer, serverAddr M.Socksaddr, tlsConfig tls.Config) (http.RoundTripper, func(), func() error) {
	tr := &http3.Transport{
		QUICConfig: &quic.Config{
			InitialPacketSize: 1200,
		},
		Dial: func(ctx context.Context, _ string, _ *tls.STDConfig, cfg *quic.Config) (*quic.Conn, error) {
			conn, err := dialer.DialContext(adapter.ContextForMultiplexSession(ctx), N.NetworkUDP, serverAddr)
			if err != nil {
				return nil, err
			}
			quicConn, err := sQUIC.DialEarly(ctx, conn, tlsConfig, cfg)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			go func() {
				<-quicConn.Context().Done()
				_ = conn.Close()
			}()
			return quicConn, nil
		},
	}
	return tr, tr.CloseIdleConnections, tr.Close
}
