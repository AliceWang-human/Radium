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
)

type testDoHMember struct {
	adapter.DNSTransport
	exchange func(context.Context, *mDNS.Msg) (*mDNS.Msg, error)
}

func (m testDoHMember) Exchange(ctx context.Context, query *mDNS.Msg) (*mDNS.Msg, error) {
	return m.exchange(ctx, query)
}

func TestDoHFallback(t *testing.T) {
	for _, mode := range []string{"healthy", "timeout", "servfail", "nxdomain", "all-failed", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			var backupCalls atomic.Int32
			stopped := make(chan struct{})
			primary := testDoHMember{exchange: func(ctx context.Context, query *mDNS.Msg) (*mDNS.Msg, error) {
				switch mode {
				case "healthy":
					return new(mDNS.Msg).SetReply(query), nil
				case "timeout":
					<-ctx.Done()
					close(stopped)
					return nil, ctx.Err()
				case "servfail":
					return new(mDNS.Msg).SetRcode(query, mDNS.RcodeServerFailure), nil
				case "nxdomain":
					return new(mDNS.Msg).SetRcode(query, mDNS.RcodeNameError), nil
				default:
					return nil, errors.New("private resolver address")
				}
			}}
			backup := testDoHMember{exchange: func(ctx context.Context, query *mDNS.Msg) (*mDNS.Msg, error) {
				backupCalls.Add(1)
				if mode == "all-failed" {
					return nil, errors.New("private resolver address")
				}
				return new(mDNS.Msg).SetReply(query), nil
			}}
			group := dohFallback{members: []adapter.DNSTransport{primary, backup}}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if mode == "cancelled" {
				cancel()
			}
			reply, err := group.Exchange(ctx, new(mDNS.Msg).SetQuestion("node.example.", mDNS.TypeAAAA))
			switch mode {
			case "cancelled":
				if !errors.Is(err, context.Canceled) || backupCalls.Load() != 0 {
					t.Fatal("cancelled lookup started another request")
				}
				return
			case "all-failed":
				if err == nil || err.Error() != "all DNS fallback resolvers failed" {
					t.Fatalf("expected sanitized failure, got %v", err)
				}
				return
			case "timeout":
				select {
				case <-stopped:
				case <-time.After(time.Second):
					t.Fatal("primary was not cancelled")
				}
			}
			if err != nil || reply == nil || reply.Rcode != mDNS.RcodeSuccess {
				t.Fatalf("unexpected DNS result: %v", err)
			}
			if (backupCalls.Load() == 0) != (mode == "healthy") {
				t.Fatalf("unexpected backup calls: %d", backupCalls.Load())
			}
		})
	}
}

func TestDoHFallbackLateFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var thirdCalls atomic.Int32
		primary := testDoHMember{exchange: func(_ context.Context, query *mDNS.Msg) (*mDNS.Msg, error) {
			time.Sleep(510 * time.Millisecond)
			return new(mDNS.Msg).SetRcode(query, mDNS.RcodeServerFailure), nil
		}}
		second := testDoHMember{exchange: func(ctx context.Context, query *mDNS.Msg) (*mDNS.Msg, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(100 * time.Millisecond):
				r := new(mDNS.Msg).SetReply(query)
				r.Answer = append(r.Answer, &mDNS.A{Hdr: mDNS.RR_Header{Name: query.Question[0].Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60}, A: []byte{192, 0, 2, 1}})
				return r, nil
			}
		}}
		third := testDoHMember{exchange: func(_ context.Context, query *mDNS.Msg) (*mDNS.Msg, error) {
			thirdCalls.Add(1)
			return new(mDNS.Msg).SetReply(query), nil
		}}
		group := dohFallback{members: []adapter.DNSTransport{primary, second, third}}
		_, err := group.Exchange(t.Context(), new(mDNS.Msg).SetQuestion("node.example.", mDNS.TypeA))
		if err != nil || thirdCalls.Load() != 0 {
			t.Fatalf("late primary failure skipped the second resolver's grace period: %v", err)
		}
	})
}

func TestDoHFallbackEmptyA(t *testing.T) {
	// Primary returns filtered empty NOERROR for A; backup has real answer.
	primary := testDoHMember{exchange: func(_ context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
		return new(mDNS.Msg).SetReply(q), nil
	}}
	backup := testDoHMember{exchange: func(_ context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
		r := new(mDNS.Msg).SetReply(q)
		r.Answer = append(r.Answer, &mDNS.A{Hdr: mDNS.RR_Header{Name: q.Question[0].Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60}, A: []byte{192, 0, 2, 1}})
		return r, nil
	}}
	g := dohFallback{members: []adapter.DNSTransport{primary, backup}}
	reply, err := g.Exchange(context.Background(), new(mDNS.Msg).SetQuestion("node.example.", mDNS.TypeA))
	if err != nil || len(reply.Answer) != 1 {
		t.Fatalf("empty A must fall through to backup: %v %v", err, reply)
	}
	// All empty: return empty NOERROR, not error.
	g2 := dohFallback{members: []adapter.DNSTransport{primary, primary}}
	reply, err = g2.Exchange(context.Background(), new(mDNS.Msg).SetQuestion("node.example.", mDNS.TypeA))
	if err != nil || reply.Rcode != mDNS.RcodeSuccess || len(reply.Answer) != 0 {
		t.Fatalf("all-empty must return empty NOERROR: %v %v", err, reply)
	}
	// AAAA empty is normal: accepted immediately, backup not called.
	var calls atomic.Int32
	counting := testDoHMember{exchange: func(_ context.Context, q *mDNS.Msg) (*mDNS.Msg, error) {
		calls.Add(1)
		return new(mDNS.Msg).SetReply(q), nil
	}}
	g3 := dohFallback{members: []adapter.DNSTransport{primary, counting}}
	if _, err := g3.Exchange(context.Background(), new(mDNS.Msg).SetQuestion("node.example.", mDNS.TypeAAAA)); err != nil || calls.Load() != 0 {
		t.Fatalf("AAAA empty must not trigger fallback: %v calls=%d", err, calls.Load())
	}
}
