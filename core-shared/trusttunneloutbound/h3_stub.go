//go:build !with_quic

package trusttunneloutbound

import (
	"net/http"

	sTLS "github.com/sagernet/sing-box/common/tls"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func buildHTTP3Transport(_ N.Dialer, _ M.Socksaddr, _ sTLS.Config, _ string) (http.RoundTripper, func(), func() error, error) {
	return nil, nil, nil, E.New("trusttunnel: QUIC requires build tag with_quic")
}
