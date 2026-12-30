//go:build with_quic

// Package quicutil holds common HTTP/3 transport and congestion settings.
package quicutil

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

// HTTP3 owns the connected UDP socket through the end of its QUIC
// session. Protocol-specific windows and idle policies remain at the caller.
func HTTP3(dialer N.Dialer, server M.Socksaddr, tlsConfig sTLS.Config, cfg *quic.Config, tune func(*quic.Conn)) (http.RoundTripper, func(), func() error) {
	tr := &http3.Transport{
		// Match H2: the response body is a tunnel. Transparent gzip may
		// hold small writes until an unrelated later flush.
		DisableCompression: true,
		QUICConfig:         cfg,
		Dial: func(ctx context.Context, _ string, _ *sTLS.STDConfig, config *quic.Config) (*quic.Conn, error) {
			udp, err := dialer.DialContext(adapter.ContextForMultiplexSession(ctx), N.NetworkUDP, server)
			if err != nil {
				return nil, err
			}
			conn, err := sQUIC.DialEarly(ctx, udp, tlsConfig, config)
			if err != nil {
				_ = udp.Close()
				return nil, err
			}
			if tune != nil {
				tune(conn)
			}
			context.AfterFunc(conn.Context(), func() { _ = udp.Close() })
			return conn, nil
		},
	}
	return tr, tr.CloseIdleConnections, tr.Close
}

func SetCongestionControl(conn *quic.Conn, cc string) {
	size := conn.InitialPacketSize()
	switch mode := strings.ToLower(strings.TrimSpace(cc)); mode {
	case "bbr", "":
		conn.SetCongestionControl(congestion_meta2.NewBbrSenderWithProfile(size, congestion_meta2.ProfileStandard))
	case "cubic", "new_reno", "reno":
		conn.SetCongestionControl(congestion_meta1.NewCubicSender(
			congestion_meta1.DefaultClock{TimeFunc: time.Now}, size, mode != "cubic",
		))
	}
}
