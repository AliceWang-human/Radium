package subscription

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

// Local sources explicitly configured by the user may host their own feeds.
// A remote document cannot nominate a different LAN or loopback server.
type providerPolicy struct {
	source *url.URL
}

func effectivePort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

func sameOrigin(a, b *url.URL) bool {
	return a != nil && b != nil && a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && effectivePort(a) == effectivePort(b)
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
	if sameOrigin(p.source, u) {
		return true
	}
	if p.source != nil && strings.EqualFold(p.source.Hostname(), u.Hostname()) && effectivePort(p.source) == effectivePort(u) {
		return false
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

// Bind the policy to the address actually dialed. TLS and the HTTP Host
// header still use the provider name. A proxied lookup never uses host DNS.
func (p providerPolicy) client(route Route) *http.Client {
	transport := route.Transport()
	dial := route.DialProxy
	lookup := route.LookupProvider
	if dial == nil && route.ProxyPort > 0 {
		transport.Proxy = nil
		client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(route.ProxyPort)), socks.Version5, "", "")
		dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			return client.DialContext(ctx, network, M.ParseSocksaddr(address))
		}
	}
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if p.source != nil && strings.EqualFold(host, p.source.Hostname()) && port == effectivePort(p.source) {
			return dial(ctx, network, address)
		}
		var targets []netip.Addr
		if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
			targets = []netip.Addr{addr}
		} else if lookup != nil {
			targets, err = lookup(ctx, host)
			if err != nil {
				return nil, err
			}
		}
		err = errors.New("provider has no public destination")
		for _, ip := range targets {
			if !publicProviderIP(ip) {
				continue
			}
			var conn net.Conn
			conn, err = dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if err == nil || ctx.Err() != nil {
				return conn, err
			}
		}
		return nil, err
	}
	return &http.Client{Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		first := via[0].URL
		if len(via) > 3 || !p.allows(req.URL) || !sameOrigin(req.URL, first) {
			return http.ErrUseLastResponse
		}
		req.Header.Del("Referer")
		return nil
	}}
}
