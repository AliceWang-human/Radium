package coreruntime

import (
	"context"
	"net/url"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	sHTTP "github.com/sagernet/sing/protocol/http"
	"golang.org/x/net/http2"
)

// WrapDNSTransportRegistry registers hacbox-doh-fallback and overrides sing-box's
// DoH (https) and DoH3 (h3) constructors. Query parameters in options.Path
// populate URL.RawQuery instead of being escaped into URL.Path by sHTTP.URLSetPath.
func WrapDNSTransportRegistry(registry *dns.TransportRegistry) *dns.TransportRegistry {
	if registry == nil {
		return nil
	}
	dns.RegisterTransport[option.RemoteHTTPSDNSServerOptions](registry, C.DNSTypeHTTPS, newQueryAwareHTTPS)
	dns.RegisterTransport(registry, dohFallbackType, newDoHFallback)
	dns.RegisterTransport(registry, nodeBootstrapType, newNodeBootstrap)
	registerQueryAwareHTTP3(registry)
	return registry
}

func setDoHPathAndQuery(u *url.URL, rawPath string) error {
	p := rawPath
	if p == "" {
		p = "/dns-query"
	}
	pathPart, rawQuery, hasQuery := strings.Cut(p, "?")
	if pathPart == "" {
		pathPart = "/dns-query"
	}
	if err := sHTTP.URLSetPath(u, pathPart); err != nil {
		return err
	}
	if hasQuery {
		u.RawQuery = rawQuery
	}
	return nil
}

func buildDoHDestinationURL(host string, serverPort uint16, rawPath string) (url.URL, error) {
	destinationAddress := M.ParseSocksaddrHostPort(host, serverPort)
	destinationURL := url.URL{Scheme: "https"}
	if serverPort != 0 && serverPort != 443 {
		destinationURL.Host = destinationAddress.String()
	} else if destinationAddress.IsIPv6() {
		destinationURL.Host = "[" + destinationAddress.AddrString() + "]"
	} else {
		destinationURL.Host = destinationAddress.AddrString()
	}
	if err := setDoHPathAndQuery(&destinationURL, rawPath); err != nil {
		return url.URL{}, err
	}
	return destinationURL, nil
}

func newQueryAwareHTTPS(
	ctx context.Context,
	logger log.ContextLogger,
	tag string,
	options option.RemoteHTTPSDNSServerOptions,
) (adapter.DNSTransport, error) {
	transportDialer, err := dns.NewRemoteDialer(ctx, options.RemoteDNSServerOptions)
	if err != nil {
		return nil, err
	}
	tlsOptions := common.PtrValueOrDefault(options.TLS)
	tlsOptions.Enabled = true
	tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
		Context:        ctx,
		Logger:         logger,
		ServerAddress:  options.Server,
		Options:        tlsOptions,
		DomainResolver: options.DomainResolver,
		DirectResolver: true,
	})
	if err != nil {
		return nil, err
	}
	if len(tlsConfig.NextProtos()) == 0 {
		tlsConfig.SetNextProtos([]string{http2.NextProtoTLS, "http/1.1"})
	}
	headers := options.Headers.Build()
	host := headers.Get("Host")
	if host != "" {
		headers.Del("Host")
	} else if tlsConfig.ServerName() != "" {
		host = tlsConfig.ServerName()
	} else {
		host = options.Server
	}
	destinationURL, err := buildDoHDestinationURL(host, options.ServerPort, options.Path)
	if err != nil {
		return nil, err
	}
	serverAddr := options.DNSServerAddressOptions.Build()
	if serverAddr.Port == 0 {
		serverAddr.Port = 443
	}
	if !serverAddr.IsValid() {
		return nil, E.New("invalid server address: ", serverAddr)
	}
	return transport.NewHTTPSRaw(
		dns.NewTransportAdapterWithRemoteOptions(C.DNSTypeHTTPS, tag, options.RemoteDNSServerOptions),
		logger,
		transportDialer,
		&destinationURL,
		headers,
		serverAddr,
		tlsConfig,
	), nil
}
