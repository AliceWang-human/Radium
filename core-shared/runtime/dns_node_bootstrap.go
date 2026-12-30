package coreruntime

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

const nodeBootstrapType = "hacbox-node-bootstrap"

type nodeBootstrapOptions struct {
	Domains []string `json:"domains"`
}

// This private fallback has no generic UDP tag. Only the direct dialer of
// an opted-in node may use it, and only for its exact server hostname.
type nodeBootstrap struct {
	dns.TransportAdapter
	manager     adapter.DNSTransportManager
	encrypted   *dohFallback
	domains     map[string]bool
	udp         func(context.Context, *mDNS.Msg) (*mDNS.Msg, error)
	logger      log.ContextLogger
	lastWarning atomic.Int64
}

func newNodeBootstrap(ctx context.Context, logger log.ContextLogger, tag string, opts nodeBootstrapOptions) (adapter.DNSTransport, error) {
	manager := service.FromContext[adapter.DNSTransportManager](ctx)
	if manager == nil || tag != "dns-node-bootstrap" || len(opts.Domains) == 0 {
		return nil, errors.New("invalid node bootstrap configuration")
	}
	domains := make(map[string]bool, len(opts.Domains))
	for _, domain := range opts.Domains {
		if !M.IsDomainName(domain) || !strings.Contains(strings.TrimSuffix(domain, "."), ".") {
			return nil, errors.New("invalid node bootstrap hostname")
		}
		domains[mDNS.CanonicalName(domain)] = true
	}
	optsUDP := option.RemoteDNSServerOptions{
		DNSServerAddressOptions: option.DNSServerAddressOptions{Server: "119.29.29.29", ServerPort: 53},
	}
	dialer, err := dns.NewRemoteDialer(ctx, optsUDP)
	if err != nil {
		return nil, err
	}
	return &nodeBootstrap{
		TransportAdapter: dns.NewTransportAdapter(nodeBootstrapType, tag, []string{"dns-direct"}),
		manager:          manager,
		domains:          domains,
		logger:           logger,
		udp: func(ctx context.Context, query *mDNS.Msg) (*mDNS.Msg, error) {
			// Single connected datagram socket, no TCP retry on truncation,
			// no system resolver and no lingering socket after cancellation.
			conn, err := dialer.DialContext(ctx, "udp", optsUDP.Build())
			if err != nil {
				return nil, err
			}
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			return exchangeNodeDatagram(conn, query)
		},
	}, nil
}

// sing-box wraps connected UDP sockets as net.Conn. Using an API that
// infers framing from net.PacketConn would add a TCP length prefix.
func exchangeNodeDatagram(conn io.ReadWriter, query *mDNS.Msg) (*mDNS.Msg, error) {
	packet, err := query.Pack()
	if err != nil {
		return nil, err
	}
	if n, err := conn.Write(packet); err != nil {
		return nil, err
	} else if n != len(packet) {
		return nil, io.ErrShortWrite
	}
	var buffer [4096]byte
	n, err := conn.Read(buffer[:])
	if err != nil {
		return nil, err
	}
	reply := new(mDNS.Msg)
	if err := reply.Unpack(buffer[:n]); err != nil {
		return nil, err
	}
	return reply, nil
}

func (t *nodeBootstrap) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	server, _ := t.manager.Transport("dns-direct")
	group, ok := server.(*dohFallback)
	if !ok || len(group.members) != 2 {
		return errors.New("node bootstrap requires two encrypted direct resolvers")
	}
	t.encrypted = group
	return nil
}

func (t *nodeBootstrap) Reset() {}

func (t *nodeBootstrap) ExchangeAsync(ctx context.Context, message *mDNS.Msg, callback func(*mDNS.Msg, error)) {
	go func() { callback(t.Exchange(ctx, message)) }()
}

func (t *nodeBootstrap) Exchange(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	if message == nil || message.Response || message.Opcode != mDNS.OpcodeQuery || len(message.Question) != 1 {
		return nil, errors.New("invalid node bootstrap query")
	}
	q := message.Question[0]
	if q.Qclass != mDNS.ClassINET || (q.Qtype != mDNS.TypeA && q.Qtype != mDNS.TypeAAAA) || !t.domains[mDNS.CanonicalName(q.Name)] {
		return nil, errors.New("node bootstrap query outside allowed scope")
	}
	reply, err := t.encrypted.exchange(ctx, message, 1500*time.Millisecond)
	if !errors.Is(err, errAllDoHFailed) {
		return reply, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	now, prev := time.Now().Unix(), t.lastWarning.Load()
	if t.logger != nil && now-prev >= 60 && t.lastWarning.CompareAndSwap(prev, now) {
		t.logger.Warn("both encrypted DNS servers failed; using opted-in plaintext UDP for node bootstrap")
	}
	// Do not forward user-supplied additional sections or EDNS client subnet.
	query := new(mDNS.Msg).SetQuestion(mDNS.Fqdn(q.Name), q.Qtype)
	udpCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	reply, err = t.udp(udpCtx, query)
	if err != nil {
		return nil, err
	}
	if reply == nil || !reply.Response || reply.Truncated || reply.Id != query.Id ||
		reply.Opcode != mDNS.OpcodeQuery || len(reply.Question) != 1 || reply.Question[0].Qclass != q.Qclass ||
		reply.Question[0].Qtype != q.Qtype || mDNS.CanonicalName(reply.Question[0].Name) != mDNS.CanonicalName(q.Name) {
		return nil, errors.New("invalid node bootstrap response")
	}
	reply.Question[0] = q
	reply.Id = message.Id
	return reply, nil
}
