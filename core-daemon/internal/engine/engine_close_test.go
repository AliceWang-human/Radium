package engine

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// fakeCloser records whether the context was already cancelled when Close
// ran, which is the ordering closeBox exists to guarantee.
type fakeCloser struct {
	ctx       context.Context
	err       error
	closed    bool
	cancelled bool
}

func (f *fakeCloser) Close() error {
	f.closed = true
	f.cancelled = f.ctx.Err() != nil
	return f.err
}

func TestCloseBoxCancelsBeforeClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	fake := &fakeCloser{ctx: ctx}
	if err := closeBox(cancel, fake); err != nil {
		t.Fatalf("closeBox: %v", err)
	}
	if !fake.closed {
		t.Fatal("closer was not closed")
	}
	if !fake.cancelled {
		t.Fatal("context was not cancelled before Close ran")
	}
	if ctx.Err() == nil {
		t.Fatal("context not cancelled after closeBox")
	}
}

func TestCloseBoxTreatsContextCanceledAsClean(t *testing.T) {
	for _, closeErr := range []error{
		context.Canceled,
		fmt.Errorf("close inbound: %w", context.Canceled),
	} {
		ctx, cancel := context.WithCancel(context.Background())
		fake := &fakeCloser{ctx: ctx, err: closeErr}
		if err := closeBox(cancel, fake); err != nil {
			t.Fatalf("closeBox with Close error %v: got %v, want nil", closeErr, err)
		}
	}
}

func TestCloseBoxPropagatesRealCloseError(t *testing.T) {
	want := errors.New("listener stuck")
	ctx, cancel := context.WithCancel(context.Background())
	fake := &fakeCloser{ctx: ctx, err: want}
	if err := closeBox(cancel, fake); !errors.Is(err, want) {
		t.Fatalf("closeBox: got %v, want %v", err, want)
	}
	if !fake.cancelled {
		t.Fatal("context was not cancelled before Close ran")
	}
}

func TestCloseBoxNilParts(t *testing.T) {
	if err := closeBox(nil, nil); err != nil {
		t.Fatalf("closeBox(nil, nil): %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := closeBox(cancel, nil); err != nil {
		t.Fatalf("closeBox(cancel, nil): %v", err)
	}
	if ctx.Err() == nil {
		t.Fatal("cancel not called when closer is nil")
	}
	fake := &fakeCloser{ctx: context.Background()}
	if err := closeBox(nil, fake); err != nil || !fake.closed {
		t.Fatalf("closeBox(nil, fake): err=%v closed=%v", err, fake.closed)
	}
}

// Stop must be safe before any start and idempotent after a real one, and
// a start/stop cycle must leave the engine able to start again.
func TestEngineStopIdempotentAndRestartable(t *testing.T) {
	e := New(t.TempDir(), t.TempDir())
	if err := e.Stop(); err != nil {
		t.Fatalf("stop before start: %v", err)
	}
	cfg := `{"log":{"disabled":true},"inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":0}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`
	for cycle := 0; cycle < 3; cycle++ {
		if err := e.Start(cfg); err != nil {
			t.Fatalf("cycle %d start: %v", cycle, err)
		}
		if !e.IsRunning() {
			t.Fatalf("cycle %d: not running after start", cycle)
		}
		start := time.Now()
		if err := e.Stop(); err != nil {
			t.Fatalf("cycle %d stop: %v", cycle, err)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("cycle %d stop took %v", cycle, elapsed)
		}
		if e.IsRunning() {
			t.Fatalf("cycle %d: still running after stop", cycle)
		}
		if err := e.Stop(); err != nil {
			t.Fatalf("cycle %d second stop: %v", cycle, err)
		}
	}
}
