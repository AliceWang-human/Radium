//go:build with_quic

package outboundgroup

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

type hy2TestDNS struct {
	adapter.DNSRouter
	addresses []netip.Addr
	lookups   atomic.Int32
}

func (d *hy2TestDNS) Lookup(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
	d.lookups.Add(1)
	return d.addresses, nil
}

type hy2TestClient struct {
	hy2Client
	resolver *hy2Resolver
	strategy C.DomainStrategy
	dial     func(context.Context, netip.Addr) error
	resets   atomic.Int32
}

func (c *hy2TestClient) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	addresses, err := c.resolver.Lookup(ctx, "node.test", adapter.DNSQueryOptions{Strategy: c.strategy})
	if err != nil {
		return nil, err
	}
	if err = c.dial(ctx, addresses[0]); err != nil {
		return nil, err
	}
	conn, peer := net.Pipe()
	_ = peer.Close()
	return conn, nil
}

func (c *hy2TestClient) InterfaceUpdated(context.Context) {
	c.resets.Add(1)
}

func testHy2(dial func(context.Context, netip.Addr) error) (*dualHysteria2, *hy2TestDNS) {
	h := &dualHysteria2{delay: time.Second}
	dns := &hy2TestDNS{addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}}
	for i := range h.clients {
		h.clients[i] = &hy2TestClient{
			resolver: &hy2Resolver{DNSRouter: dns, owner: h, index: i, server: "node.test"},
			dial:     dial,
		}
	}
	return h, dns
}

func dialHy2(ctx context.Context, h *dualHysteria2) error {
	conn, err := h.DialContext(ctx, "tcp", M.Socksaddr{})
	if err == nil {
		_ = conn.Close()
	}
	return err
}

func TestHy2FallbackPreferenceAndReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		h, dns := testHy2(func(ctx context.Context, addr netip.Addr) error {
			if addr.Is4() {
				attempts.Add(1)
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		})
		check := func(delay time.Duration) {
			t.Helper()
			start := time.Now()
			if err := dialHy2(t.Context(), h); err != nil || time.Since(start) != delay {
				t.Fatalf("dial returned %v after %s, want success after %s", err, time.Since(start), delay)
			}
		}
		check(time.Second)
		check(0)
		if dns.lookups.Load() != 2 || attempts.Load() != 1 || h.clients[0].(*hy2TestClient).resets.Load() != 1 {
			t.Fatal("expected one lookup per offer and one discarded handshake")
		}
		h.InterfaceUpdated(t.Context())
		check(time.Second)
		time.Sleep(6 * time.Minute)
		check(time.Second)

		// A cached family must never introduce an address absent from the latest reply.
		dns.addresses = dns.addresses[:1]
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		if err := dialHy2(ctx, h); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("single-stack result: %v", err)
		}
	})
}

type replacingDNS struct {
	*hy2TestDNS
	replace func()
}

func (d *replacingDNS) Lookup(ctx context.Context, host string, opts adapter.DNSQueryOptions) ([]netip.Addr, error) {
	d.replace()
	return d.hy2TestDNS.Lookup(ctx, host, opts)
}

func TestHy2LookupAfterAnotherStreamWins(t *testing.T) {
	h, dns := testHy2(nil)
	r := h.clients[0].(*hy2TestClient).resolver
	for _, cancelled := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		h.pending = &hy2Attempt{primary: 0, ready: make(chan struct{})}
		r.DNSRouter = &replacingDNS{dns, func() {
			// A concurrent opener finished the handshake while this stream
			// was resolving. Its completion must not cancel this request.
			h.mu.Lock()
			h.pending = nil
			h.ready = true
			h.gen++
			h.mu.Unlock()
			if cancelled {
				cancel()
			}
		}}
		_, err := r.Lookup(ctx, "node.test", adapter.DNSQueryOptions{})
		cancel()
		want := errHy2NeedRace
		if cancelled {
			want = context.Canceled
		}
		if !errors.Is(err, want) {
			t.Fatalf("cancelled=%v: %v", cancelled, err)
		}
	}
}

func TestHy2ConcurrentFallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		h, _ := testHy2(func(ctx context.Context, addr netip.Addr) error {
			if addr.Is4() {
				attempts.Add(1)
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		})
		var wg sync.WaitGroup
		for range 32 {
			wg.Go(func() {
				if err := dialHy2(t.Context(), h); err != nil {
					t.Errorf("concurrent open: %v", err)
				}
			})
		}
		wg.Wait()
		if attempts.Load() != 1 {
			t.Fatalf("started %d redundant primary handshakes", attempts.Load())
		}
	})
}

func TestHy2EarlyFailure(t *testing.T) {
	for _, tc := range []struct {
		name  string
		err   error
		retry bool
	}{
		{"unreachable", &net.OpError{Op: "dial", Net: "udp", Err: errors.New("unreachable")}, true},
		{"authentication", errors.New("authentication failed"), false},
		{"certificate", &tls.CertificateVerificationError{Err: errors.New("untrusted")}, false},
		{"udp disabled", errors.New("UDP disabled by server"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var alternate atomic.Bool
			h, _ := testHy2(func(_ context.Context, addr netip.Addr) error {
				if addr.Is4() {
					return tc.err
				}
				alternate.Store(true)
				return nil
			})
			err := dialHy2(t.Context(), h)
			if alternate.Load() != tc.retry || (err == nil) != tc.retry || !tc.retry && !errors.Is(err, tc.err) {
				t.Fatalf("alternate=%v, error=%v", alternate.Load(), err)
			}
		})
	}
}

func TestHy2CancelDuringHandshake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := testHy2(func(ctx context.Context, _ netip.Addr) error {
			<-ctx.Done()
			return ctx.Err()
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- dialHy2(ctx, h) }()
		synctest.Wait()
		waitCtx, stop := context.WithTimeout(t.Context(), time.Millisecond)
		defer stop()
		if err := dialHy2(waitCtx, h); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waiting caller: %v", err)
		}
		time.Sleep(2 * time.Second)
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("leader: %v", err)
		}
		synctest.Wait()
		for _, cl := range h.clients {
			if cl.(*hy2TestClient).resets.Load() != 1 {
				t.Fatal("orphaned handshake after cancellation")
			}
		}
	})
}

func TestHy2LeaderCancelDoesNotAbortFollower(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var v4Attempts atomic.Int32
		h, _ := testHy2(func(ctx context.Context, addr netip.Addr) error {
			if addr.Is4() {
				v4Attempts.Add(1)
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		})
		leaderCtx, cancelLeader := context.WithTimeout(t.Context(), 300*time.Millisecond)
		defer cancelLeader()
		leaderErr := make(chan error, 1)
		go func() { leaderErr <- dialHy2(leaderCtx, h) }()
		synctest.Wait()

		followerStart := time.Now()
		followerErr := make(chan error, 1)
		go func() { followerErr <- dialHy2(t.Context(), h) }()
		synctest.Wait()

		if err := <-leaderErr; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("leader err = %v, want DeadlineExceeded", err)
		}
		if err := <-followerErr; err != nil {
			t.Fatalf("follower failed after leader canceled: %v", err)
		}
		if elapsed := time.Since(followerStart); elapsed != time.Second {
			t.Fatalf("follower waited %s, want 1s (must not restart fallback timer)", elapsed)
		}
		if v4Attempts.Load() != 1 {
			t.Fatalf("expected 1 v4 attempt, got %d", v4Attempts.Load())
		}
	})
}

func TestHy2RacingKeepsHealthyAlternateOnPrimaryCertError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, _ := testHy2(func(ctx context.Context, addr netip.Addr) error {
			if addr.Is4() {
				// Primary hangs past the 1s delay so both families race, then fails with a poisoned cert.
				time.Sleep(1200 * time.Millisecond)
				return &tls.CertificateVerificationError{Err: errors.New("poisoned")}
			}
			time.Sleep(300 * time.Millisecond)
			return nil
		})
		if err := dialHy2(t.Context(), h); err != nil {
			t.Fatalf("expected healthy IPv6 alternate to win race despite late IPv4 cert error: %v", err)
		}
	})
}

type blockingDNSRouter struct {
	adapter.DNSRouter
	addresses []netip.Addr
	entered   chan struct{}
	release   chan struct{}
}

func (d *blockingDNSRouter) Lookup(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
	close(d.entered)
	<-d.release
	if len(d.addresses) > 0 {
		return d.addresses, nil
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}, nil
}

func TestHy2OldDNSAfterNetworkChange(t *testing.T) {
	for iter := range 20 {
		synctest.Test(t, func(t *testing.T) {
			var dialed netip.Addr
			h, dns := testHy2(func(_ context.Context, a netip.Addr) error {
				dialed = a
				return nil
			})
			h.ready = true
			blocked := &blockingDNSRouter{
				entered: make(chan struct{}),
				release: make(chan struct{}),
			}
			resolver := h.clients[0].(*hy2TestClient).resolver
			resolver.DNSRouter = blocked

			done := make(chan error, 1)
			go func() { done <- dialHy2(t.Context(), h) }()
			<-blocked.entered

			h.InterfaceUpdated(t.Context())
			dns.addresses = []netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8::2")}
			resolver.DNSRouter = dns
			close(blocked.release)

			if err := <-done; err != nil {
				t.Fatalf("iter %d: %v", iter, err)
			}
			if dialed != dns.addresses[0] {
				t.Fatalf("iter %d: dialed pre-change address %v; queries on new network=%d", iter, dialed, dns.lookups.Load())
			}
		})
	}
}

type blockingResetClient struct {
	*hy2TestClient
	resetting chan struct{}
	release   chan struct{}
	opened    atomic.Int32
}

func (c *blockingResetClient) InterfaceUpdated(context.Context) {
	close(c.resetting)
	<-c.release
	c.resets.Add(1)
}

func (c *blockingResetClient) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	c.opened.Add(1)
	return c.hy2TestClient.DialContext(ctx, network, dest)
}

func TestHy2ResetFence(t *testing.T) {
	for iter := range 20 {
		synctest.Test(t, func(t *testing.T) {
			var calls atomic.Int32
			h, _ := testHy2(func(ctx context.Context, _ netip.Addr) error {
				if calls.Add(1) == 1 {
					<-ctx.Done()
					return ctx.Err()
				}
				return nil
			})
			c := &blockingResetClient{
				hy2TestClient: h.clients[0].(*hy2TestClient),
				resetting:     make(chan struct{}),
				release:       make(chan struct{}),
			}
			h.clients[0] = c

			ctx, cancel := context.WithCancel(t.Context())
			go dialHy2(ctx, h)
			synctest.Wait()
			cancel()
			<-c.resetting

			done := make(chan error, 1)
			go func() { done <- dialHy2(t.Context(), h) }()
			synctest.Wait()
			openedDuringReset := c.opened.Load()
			close(c.release)

			if err := <-done; err != nil {
				t.Fatalf("iter %d: %v", iter, err)
			}
			if openedDuringReset > 1 {
				t.Fatalf("iter %d: new dial entered client before old reset finished, calls=%d", iter, openedDuringReset)
			}
		})
	}
}

func TestHy2FirstStreamFailureDoesNotAbortFollower(t *testing.T) {
	for iter := range 20 {
		synctest.Test(t, func(t *testing.T) {
			var calls atomic.Int32
			h, _ := testHy2(func(ctx context.Context, _ netip.Addr) error {
				if calls.Add(1) == 1 {
					time.Sleep(50 * time.Millisecond)
					return net.ErrClosed
				}
				return nil
			})
			leader := make(chan error, 1)
			go func() { leader <- dialHy2(t.Context(), h) }()
			synctest.Wait()
			follower := make(chan error, 1)
			go func() { follower <- dialHy2(t.Context(), h) }()
			synctest.Wait()

			if err := <-leader; err == nil {
				t.Fatalf("iter %d: expected leader stream to fail", iter)
			}
			if err := <-follower; err != nil {
				t.Fatalf("iter %d: follower inherited transient stream error=%v (calls=%d)", iter, err, calls.Load())
			}
		})
	}
}

func TestHy2DeterministicAuthFailureSharedWithFollowers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		authErr := errors.New("authentication failed")
		h, _ := testHy2(func(_ context.Context, _ netip.Addr) error {
			calls.Add(1)
			time.Sleep(50 * time.Millisecond)
			return authErr
		})
		leader := make(chan error, 1)
		go func() { leader <- dialHy2(t.Context(), h) }()
		synctest.Wait()
		follower := make(chan error, 1)
		go func() { follower <- dialHy2(t.Context(), h) }()
		synctest.Wait()

		if err := <-leader; !errors.Is(err, authErr) {
			t.Fatalf("leader err = %v, want %v", err, authErr)
		}
		if err := <-follower; !errors.Is(err, authErr) {
			t.Fatalf("follower err = %v, want %v", err, authErr)
		}
		if calls.Load() != 1 {
			t.Fatalf("deterministic auth failure hammered server %d times, want 1", calls.Load())
		}
	})
}

func TestHy2ExplicitNetworkResetFence(t *testing.T) {
	for iter := range 20 {
		synctest.Test(t, func(t *testing.T) {
			h, _ := testHy2(func(context.Context, netip.Addr) error { return nil })
			h.ready = true
			c := &blockingResetClient{
				hy2TestClient: h.clients[0].(*hy2TestClient),
				resetting:     make(chan struct{}),
				release:       make(chan struct{}),
			}
			h.clients[0] = c

			resetDone := make(chan struct{})
			go func() {
				h.InterfaceUpdated(t.Context())
				close(resetDone)
			}()
			<-c.resetting

			done := make(chan error, 1)
			go func() { done <- dialHy2(t.Context(), h) }()
			synctest.Wait()

			callsDuringReset := c.opened.Load()
			completedEarly := len(done) > 0
			close(c.release)
			<-resetDone

			if err := <-done; err != nil {
				t.Fatalf("iter %d: %v", iter, err)
			}
			if callsDuringReset > 0 || completedEarly {
				t.Fatalf("iter %d: new dial entered resetting client (calls=%d early=%v)", iter, callsDuringReset, completedEarly)
			}
		})
	}
}

func TestHy2SingleStackStaleDNSAfterNetworkChange(t *testing.T) {
	for iter := range 10 {
		synctest.Test(t, func(t *testing.T) {
			var dialed netip.Addr
			h, dns := testHy2(func(_ context.Context, addr netip.Addr) error {
				dialed = addr
				return nil
			})
			resolver := h.clients[0].(*hy2TestClient).resolver
			blocked := &blockingDNSRouter{
				addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
				entered:   make(chan struct{}),
				release:   make(chan struct{}),
			}
			resolver.DNSRouter = blocked

			done := make(chan error, 1)
			go func() { done <- dialHy2(t.Context(), h) }()
			<-blocked.entered

			h.InterfaceUpdated(t.Context())
			dns.addresses = []netip.Addr{netip.MustParseAddr("192.0.2.2")}
			resolver.DNSRouter = dns
			close(blocked.release)

			if err := <-done; err != nil {
				t.Fatalf("iter %d: %v", iter, err)
			}
			if dialed != netip.MustParseAddr("192.0.2.2") {
				t.Fatalf("iter %d: dialed stale single-stack pre-change address %v", iter, dialed)
			}
		})
	}
}

type overlapResetClient struct {
	*hy2TestClient
	entered chan struct{}
	release chan struct{}
}

func (c *overlapResetClient) InterfaceUpdated(context.Context) {
	c.entered <- struct{}{}
	<-c.release
}

func TestHy2OverlappingResetsAndWaiterCancel(t *testing.T) {
	for iter := range 20 {
		synctest.Test(t, func(t *testing.T) {
			var opened atomic.Int32
			h, _ := testHy2(func(context.Context, netip.Addr) error {
				opened.Add(1)
				return nil
			})
			c := &overlapResetClient{
				hy2TestClient: h.clients[0].(*hy2TestClient),
				entered:       make(chan struct{}, 2),
				release:       make(chan struct{}, 2),
			}
			h.clients[0] = c
			h.ready = true

			reset := make(chan struct{}, 2)
			for range 2 {
				go func() {
					h.InterfaceUpdated(t.Context())
					reset <- struct{}{}
				}()
				<-c.entered
			}

			waiter := make(chan error, 1)
			go func() { waiter <- dialHy2(t.Context(), h) }()
			ctx, cancel := context.WithCancel(t.Context())
			short := make(chan error, 1)
			go func() { short <- dialHy2(ctx, h) }()
			synctest.Wait()

			cancel()
			if err := <-short; !errors.Is(err, context.Canceled) {
				t.Fatalf("iter %d: cancelled waiter got %v, want context.Canceled", iter, err)
			}

			c.release <- struct{}{}
			<-reset
			synctest.Wait()
			if len(waiter) > 0 || opened.Load() != 0 {
				t.Fatalf("iter %d: waiter entered before second overlapping reset completed", iter)
			}

			c.release <- struct{}{}
			<-reset
			if err := <-waiter; err != nil {
				t.Fatalf("iter %d: waiter failed: %v", iter, err)
			}
			if opened.Load() != 1 {
				t.Fatalf("iter %d: open count = %d, want 1", iter, opened.Load())
			}
		})
	}
}
