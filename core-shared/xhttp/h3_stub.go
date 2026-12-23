//go:build !with_quic

package xhttp

import (
	"net/http"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func buildHTTP3Transport(_ N.Dialer, _ M.Socksaddr, _ tls.Config, _ time.Duration) (http.RoundTripper, func(), func() error) {
	return nil, nil, nil
}
