//go:build with_quic

package coreruntime

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"sync"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	sQUIC "github.com/sagernet/sing-quic"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

func registerQueryAwareHTTP3(registry *dns.TransportRegistry) {
	dns.RegisterTransport[option.RemoteHTTPSDNSServerOptions](registry, C.DNSTypeHTTP3, newQueryAwareHTTP3)
}

type queryAwareHTTP3Transport struct {
	dns.TransportAdapter
	*dohEndpoint
	transportAccess sync.Mutex
	transport       *http3.Transport
}

func newQueryAwareHTTP3(
	ctx context.Context,
	logger log.ContextLogger,
	tag string,
	options option.RemoteHTTPSDNSServerOptions,
) (adapter.DNSTransport, error) {
	e, err := newDoHEndpoint(ctx, logger, options)
	if err != nil {
		return nil, err
	}
	e.tlsConfig.SetNextProtos([]string{http3.NextProtoH3})
	if _, err = e.tlsConfig.STDConfig(); err != nil {
		return nil, err
	}
	t := &queryAwareHTTP3Transport{
		TransportAdapter: dns.NewTransportAdapterWithRemoteOptions(C.DNSTypeHTTP3, tag, options.RemoteDNSServerOptions),
		dohEndpoint:      e,
	}
	t.transport = t.newTransport()
	return t, nil
}

func (t *queryAwareHTTP3Transport) newTransport() *http3.Transport {
	return &http3.Transport{
		QUICConfig: &quic.Config{
			InitialPacketSize: 1200,
		},
		Dial: func(ctx context.Context, _ string, _ *tls.STDConfig, cfg *quic.Config) (*quic.Conn, error) {
			conn, dialErr := t.dialer.DialContext(ctx, N.NetworkUDP, t.serverAddr)
			if dialErr != nil {
				return nil, dialErr
			}
			quicConn, dialErr := sQUIC.DialEarly(ctx, conn, t.tlsConfig, cfg)
			if dialErr != nil {
				_ = conn.Close()
				return nil, dialErr
			}
			go func() {
				<-quicConn.Context().Done()
				_ = conn.Close()
			}()
			return quicConn, nil
		},
	}
}

func (t *queryAwareHTTP3Transport) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	scope.Add(t.close)
	return dialer.InitializeDetour(t.dialer)
}

func (t *queryAwareHTTP3Transport) close() error {
	t.transportAccess.Lock()
	old := t.transport
	t.transport = nil
	t.transportAccess.Unlock()
	if old == nil {
		return nil
	}
	return old.Close()
}

func (t *queryAwareHTTP3Transport) Reset() {
	t.transportAccess.Lock()
	old := t.transport
	if old != nil {
		t.transport = t.newTransport()
	}
	t.transportAccess.Unlock()
	if old != nil {
		_ = old.Close()
	}
}

func (t *queryAwareHTTP3Transport) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	t.transportAccess.Lock()
	currentTransport := t.transport
	t.transportAccess.Unlock()
	if currentTransport == nil {
		return nil, net.ErrClosed
	}
	exMessage := message.Copy()
	exMessage.Id = 0
	exMessage.Compress = true
	rawMessage, err := exMessage.Pack()
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, t.destination.String(), bytes.NewReader(rawMessage))
	if err != nil {
		return nil, err
	}
	request.Header = t.headers.Clone()
	request.Header.Set("Content-Type", transport.MimeType)
	request.Header.Set("Accept", transport.MimeType)
	response, err := currentTransport.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, E.New("unexpected status: ", response.Status)
	}
	return readDoH3Message(response.Body, response.ContentLength)
}

// A DNS wire message fits in 65535 bytes, with or without Content-Length.
func readDoH3Message(body io.Reader, size int64) (*mDNS.Msg, error) {
	if size > mDNS.MaxMsgSize {
		return nil, E.New("DNS response exceeds message limit")
	}
	raw, err := io.ReadAll(io.LimitReader(body, mDNS.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > mDNS.MaxMsgSize {
		return nil, E.New("DNS response exceeds message limit")
	}
	if size >= 0 && int64(len(raw)) != size {
		return nil, io.ErrUnexpectedEOF
	}
	var message mDNS.Msg
	if err := message.Unpack(raw); err != nil {
		return nil, err
	}
	return &message, nil
}

func (t *queryAwareHTTP3Transport) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	go func() {
		callback(t.Exchange(ctx, message))
	}()
}
