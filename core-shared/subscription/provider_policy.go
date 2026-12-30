package subscription

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
)

// Local sources explicitly configured by the user may host their own feeds.
// A remote document cannot nominate a different LAN or loopback server.
type providerPolicy struct {
	source *url.URL
}

func (p providerPolicy) sameHost(u *url.URL) bool {
	return p.source != nil && strings.EqualFold(p.source.Hostname(), u.Hostname()) && p.source.Scheme == u.Scheme
}

var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

func publicProviderIP(a netip.Addr) bool {
	a = a.Unmap()
	return a.Zone() == "" && a.IsGlobalUnicast() && !a.IsPrivate() && !carrierNAT.Contains(a)
}
func (p providerPolicy) allows(u *url.URL) bool {
	if u == nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return false
	}
	if p.sameHost(u) {
		return true
	}
	if u.Scheme != "https" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if ip, err := netip.ParseAddr(host); err == nil {
		return publicProviderIP(ip)
	}
	return strings.Contains(host, ".") && strings.Trim(host, "0123456789.") != "" && !strings.HasSuffix(host, ".localhost") && !strings.HasSuffix(host, ".local") && !strings.HasSuffix(host, ".home.arpa")
}
func (p providerPolicy) client(route Route) *http.Client {
	transport := route.Transport()
	if route.ProxyPort == 0 && route.DialProxy == nil {
		transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			if p.source == nil || !strings.EqualFold(host, p.source.Hostname()) {
				// Check the address Go actually selected, including after a DNS refresh.
				d.ControlContext = func(_ context.Context, _, addr string, _ syscall.RawConn) error {
					ap, err := netip.ParseAddrPort(addr)
					if err != nil || !publicProviderIP(ap.Addr()) {
						return errors.New("provider address is not public")
					}
					return nil
				}
			}
			return d.DialContext(ctx, network, address)
		}
	}
	return &http.Client{Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		first := via[0].URL
		if len(via) > 3 || !p.allows(req.URL) || req.URL.Scheme != first.Scheme || !strings.EqualFold(req.URL.Host, first.Host) {
			return http.ErrUseLastResponse
		}
		req.Header.Del("Referer")
		return nil
	}}
}
