//go:build with_quic

package trusttunneloutbound

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	sTLS "github.com/sagernet/sing-box/common/tls"
	sQUIC "github.com/sagernet/sing-quic"
	congestion_meta1 "github.com/sagernet/sing-quic/congestion_meta1"
	congestion_meta2 "github.com/sagernet/sing-quic/congestion_meta2"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func buildHTTP3Transport(dialer N.Dialer, serverAddr M.Socksaddr, tlsConfig sTLS.Config, cc string) (http.RoundTripper, func(), func() error, error) {
	tr := &http3.Transport{
		QUICConfig: &quic.Config{
			InitialPacketSize:          1200,
			InitialStreamReceiveWindow: 131072,
			KeepAlivePeriod:            15 * time.Second,
			MaxIdleTimeout:             60 * time.Second,
		},
		Dial: func(ctx context.Context, _ string, _ *sTLS.STDConfig, cfg *quic.Config) (*quic.Conn, error) {
			conn, err := dialer.DialContext(adapter.ContextForMultiplexSession(ctx), N.NetworkUDP, serverAddr)
			if err != nil {
				return nil, err
			}
			quicConn, err := sQUIC.DialEarly(ctx, conn, tlsConfig, cfg)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			applyCongestionControl(quicConn, cc)
			go func() {
				<-quicConn.Context().Done()
				_ = conn.Close()
			}()
			return quicConn, nil
		},
	}
	return tr, tr.CloseIdleConnections, tr.Close, nil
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
