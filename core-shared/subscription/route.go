package subscription

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
)

// Route is shared by the subscription document and its providers. A pinned
// dialer has no listener or direct fallback. A zero value means local access.
type Route struct {
	ProxyPort      int
	DialProxy      func(context.Context, string, string) (net.Conn, error)
	LookupProvider func(context.Context, string) ([]netip.Addr, error)
}

func (r Route) Transport() *http.Transport {
	tr := &http.Transport{MaxResponseHeaderBytes: 64 << 10}
	if r.DialProxy != nil {
		tr.DialContext = r.DialProxy
	} else if r.ProxyPort > 0 {
		tr.Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(r.ProxyPort))})
	}
	return tr
}
