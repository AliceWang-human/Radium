//go:build with_quic

package trusttunneloutbound

import (
	"net/http"
	"time"

	"github.com/hacrubin/hacbox/core-shared/internal/quicutil"
	"github.com/sagernet/quic-go"
	sTLS "github.com/sagernet/sing-box/common/tls"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func buildHTTP3Transport(dialer N.Dialer, serverAddr M.Socksaddr, tlsConfig sTLS.Config, cc string) (http.RoundTripper, func(), func() error, error) {
	tr, idle, closeTransport := quicutil.HTTP3(dialer, serverAddr, tlsConfig, &quic.Config{
		InitialPacketSize:          1200,
		InitialStreamReceiveWindow: 131072,
		KeepAlivePeriod:            15 * time.Second,
		MaxIdleTimeout:             60 * time.Second,
	}, func(c *quic.Conn) { quicutil.SetCongestionControl(c, cc) })
	return tr, idle, closeTransport, nil
}
