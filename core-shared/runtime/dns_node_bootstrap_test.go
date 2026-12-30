package coreruntime

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing/service"
)

type fakeDNSManager struct {
	adapter.DNSTransportManager
	servers map[string]adapter.DNSTransport
}

func (m *fakeDNSManager) Transport(tag string) (adapter.DNSTransport, bool) {
	server, ok := m.servers[tag]
	return server, ok
}

func TestDoHFallbackRejectsUnencryptedMembers(t *testing.T) {
	for _, kind := range []string{"udp", "tcp", "local", "https", "h3"} {
		t.Run(kind, func(t *testing.T) {
			manager := &fakeDNSManager{servers: map[string]adapter.DNSTransport{
				"one": &dohFallback{TransportAdapter: dns.NewTransportAdapter("https", "one", nil)},
				"two": &dohFallback{TransportAdapter: dns.NewTransportAdapter(kind, "two", nil)},
			}}
			ctx := service.ContextWith[adapter.DNSTransportManager](t.Context(), manager)
			group, err := newDoHFallback(ctx, nil, "direct", dohFallbackOptions{Servers: []string{"one", "two"}})
			if err != nil {
				t.Fatal(err)
			}
			err = group.Start(adapter.StartStateInitialize, nil)
			if (err == nil) != (kind == "https" || kind == "h3") {
				t.Fatalf("unexpected acceptance for %q: %v", kind, err)
			}
		})
	}
}

func TestNodeBootstrapEncryptedFirst(t *testing.T) {
	for _, mode := range []string{"blocked", "timeout", "primary-slow", "backup-answers", "negative", "empty", "cancelled", "deadline", "truncated"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var started, finished, plain atomic.Int32
				member := testDoHMember{exchange: func(ctx context.Context, query *mDNS.Msg) (*mDNS.Msg, error) {
					index := started.Add(1)
					defer finished.Add(1)
					switch mode {
					case "timeout", "deadline":
						<-ctx.Done()
						return nil, ctx.Err()
					case "primary-slow":
						if index == 1 {
							time.Sleep(800 * time.Millisecond)
							return new(mDNS.Msg).SetReply(query), nil
						}
					case "backup-answers":
						if index == 2 {
							return new(mDNS.Msg).SetReply(query), nil
						}
					case "negative":
						return new(mDNS.Msg).SetRcode(query, mDNS.RcodeNameError), nil
					case "empty":
						return new(mDNS.Msg).SetReply(query), nil
					}
					return nil, errors.New("blocked")
				}}
				b := nodeBootstrap{
					domains:   map[string]bool{"node.example.": true},
					encrypted: &dohFallback{members: []adapter.DNSTransport{member, member}},
					udp: func(ctx context.Context, query *mDNS.Msg) (*mDNS.Msg, error) {
						plain.Add(1)
						if started.Load() != 2 || finished.Load() != 2 || len(query.Extra) != 0 || len(query.Question) != 1 {
							t.Fatal("UDP raced an encrypted lookup or copied additional data")
						}
						reply := new(mDNS.Msg).SetReply(query)
						reply.Question[0].Name = "node.example."
						reply.Truncated = mode == "truncated"
						return reply, nil
					},
				}
				query := new(mDNS.Msg).SetQuestion("Node.Example.", mDNS.TypeA)
				query.SetEdns0(1232, true)
				budget := 4 * time.Second
				if mode == "deadline" {
					budget = 100 * time.Millisecond
				}
				ctx, cancel := context.WithTimeout(t.Context(), budget)
				defer cancel()
				if mode == "cancelled" {
					cancel()
				}
				reply, err := b.Exchange(ctx, query)
				wantUDP := mode == "timeout" || mode == "blocked" || mode == "truncated"
				wantErr := mode == "cancelled" || mode == "deadline" || mode == "truncated"
				if (plain.Load() == 1) != wantUDP || (err != nil) != wantErr || (err == nil && (reply == nil || reply.Id != query.Id)) {
					t.Fatalf("UDP %d, reply %v, err %v", plain.Load(), reply, err)
				}
				if mode == "cancelled" && started.Load() != 0 {
					t.Fatal("cancelled request started an exchange")
				}
			})
		})
	}
}

func TestNodeBootstrapRejectsUnrelatedQueries(t *testing.T) {
	b := nodeBootstrap{domains: map[string]bool{"node.example.": true}}
	multi := new(mDNS.Msg).SetQuestion("node.example.", mDNS.TypeA)
	multi.Question = append(multi.Question, mDNS.Question{Name: "other.example.", Qtype: mDNS.TypeA, Qclass: mDNS.ClassINET})
	for _, q := range []*mDNS.Msg{nil, {}, multi,
		new(mDNS.Msg).SetQuestion("other.example.", mDNS.TypeA),
		new(mDNS.Msg).SetQuestion("sub.node.example.", mDNS.TypeAAAA),
		new(mDNS.Msg).SetQuestion("node.example.", mDNS.TypeTXT),
		new(mDNS.Msg).SetQuestion("node.example.", mDNS.TypeHTTPS),
	} {
		if _, err := b.Exchange(t.Context(), q); err == nil {
			t.Fatal("unexpected bootstrap query accepted")
		}
	}
}

type testNodeDatagram struct {
	packet []byte
}

func (d *testNodeDatagram) Write(b []byte) (int, error) {
	message := new(mDNS.Msg)
	if err := message.Unpack(b); err != nil {
		return 0, err
	}
	reply := new(mDNS.Msg).SetReply(message)
	var err error
	d.packet, err = reply.Pack()
	return len(b), err
}

func (d *testNodeDatagram) Read(b []byte) (int, error) {
	return copy(b, d.packet), nil
}

func TestNodeBootstrapDatagramFraming(t *testing.T) {
	query := new(mDNS.Msg).SetQuestion("node.example.", mDNS.TypeAAAA)
	reply, err := exchangeNodeDatagram(&testNodeDatagram{}, query)
	if err != nil || !reply.Response || reply.Id != query.Id || len(reply.Question) != 1 || reply.Question[0] != query.Question[0] {
		t.Fatalf("unexpected DNS datagram: %v, %v", reply, err)
	}
}
