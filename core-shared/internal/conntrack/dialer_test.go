package conntrack

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type testConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *testConn) Close() error {
	c.closes.Add(1)
	return nil
}

type testDialer struct {
	N.Dialer
	dial func() net.Conn
}

func (d testDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return d.dial(), nil
}

func TestResetCloseAndRedial(t *testing.T) {
	var raw []*testConn
	d := New(testDialer{dial: func() net.Conn {
		c := &testConn{}
		raw = append(raw, c)
		return c
	}})
	dial := func() net.Conn {
		c, err := d.DialContext(t.Context(), N.NetworkTCP, M.Socksaddr{})
		if err != nil {
			t.Fatal(err)
		}
		if c.(interface{ Upstream() any }).Upstream() != raw[len(raw)-1] {
			t.Fatal("lost underlying connection")
		}
		return c
	}
	first, second := dial(), dial()
	_ = first.Close()
	d.Reset()
	_ = second.Close()
	third := dial()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = d.Close(); _ = third.Close(); d.Reset() }()
	}
	wg.Wait()
	if c, err := d.DialContext(t.Context(), N.NetworkTCP, M.Socksaddr{}); c != nil || !errors.Is(err, net.ErrClosed) {
		t.Fatal("permanently closed transport admitted a connection")
	}
	if len(raw) != 3 {
		t.Errorf("attempted %d upstream dials, want 3", len(raw))
	}
	for i, c := range raw {
		if n := c.closes.Load(); n != 1 {
			t.Errorf("connection %d closed %d times", i, n)
		}
	}
}

func TestResetRejectsInFlightDial(t *testing.T) {
	for _, permanent := range []bool{false, true} {
		started, finish := make(chan struct{}), make(chan struct{})
		raw := &testConn{}
		d := New(testDialer{dial: func() net.Conn { close(started); <-finish; return raw }})
		done := make(chan error, 1)
		go func() {
			_, err := d.DialContext(t.Context(), N.NetworkTCP, M.Socksaddr{})
			done <- err
		}()
		<-started
		if permanent {
			_ = d.Close()
		} else {
			d.Reset()
		}
		close(finish)
		if err := <-done; !errors.Is(err, net.ErrClosed) || raw.closes.Load() != 1 {
			t.Errorf("stale dial admitted (permanent=%v, error=%v, closes=%d)", permanent, err, raw.closes.Load())
		}
		_ = d.Close()
	}
}
