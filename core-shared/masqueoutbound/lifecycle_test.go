//go:build with_quic && with_gvisor

package masqueoutbound

import (
	"context"
	"errors"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"net"
	"testing"
	"time"
)

type pendingDial struct {
	N.Dialer
	started chan struct{}
}

func (d pendingDial) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	d.started <- struct{}{}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestMasqueResetCancelsOpenAndCloseIsFinal(t *testing.T) {
	d := pendingDial{started: make(chan struct{}, 4)}
	h := &Outbound{dialer: d}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dial := func() <-chan error {
		done := make(chan error, 1)
		go func() { _, err := h.ensureTunnel(ctx); done <- err }()
		select {
		case <-d.started:
		case <-ctx.Done():
			t.Fatal("missing new dial")
		}
		return done
	}
	for _, reset := range []func(){func() { h.InterfaceUpdated(ctx) }, func() { _ = h.Close() }} {
		result := dial()
		reset()
		select {
		case err := <-result:
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("stale result: %v", err)
			}
		case <-time.After(450 * time.Millisecond):
			t.Fatal("dial remained in flight after reset")
		}
	}
	h.InterfaceUpdated(ctx)
	if _, err := h.ensureTunnel(ctx); !errors.Is(err, net.ErrClosed) {
		t.Fatal("closed outbound reopened")
	}
}
