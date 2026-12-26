//go:build with_quic

package xhttp

import (
	"net/http"
	"time"

	"github.com/hacrubin/hacbox/core-shared/internal/quicutil"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/common/tls"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func buildHTTP3Transport(dialer N.Dialer, serverAddr M.Socksaddr, tlsConfig tls.Config, keepAlive time.Duration) (http.RoundTripper, func(), func() error) {
	return quicutil.HTTP3(dialer, serverAddr, tlsConfig, &quic.Config{InitialPacketSize: 1200, KeepAlivePeriod: keepAlive}, nil)
}
