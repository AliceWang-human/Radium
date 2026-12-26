package session

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

type resourceStub struct{ closes atomic.Int32 }

func (r *resourceStub) Alive() bool { return r.closes.Load() == 0 }
func (r *resourceStub) Shutdown()   { r.closes.Add(1) }

func TestOneDialAndIndependentCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s Shared[*resourceStub]
		gate := make(chan struct{})
		var dials atomic.Int32
		next := &resourceStub{}
		dial := func(context.Context) (*resourceStub, error) {
			dials.Add(1)
			<-gate
			return next, nil
		}
		results := make(chan *resourceStub, 32)
		for range cap(results) {
			go func() {
				got, err := s.Get(t.Context(), dial)
				if err != nil {
					t.Error(err)
				}
				results <- got
			}()
		}
		synctest.Wait()
		ctx, cancel := context.WithCancel(t.Context())
		stopped := make(chan error, 1)
		go func() { _, err := s.Get(ctx, dial); stopped <- err }()
		synctest.Wait()
		cancel()
		if !errors.Is(<-stopped, context.Canceled) {
			t.Fatal("cancelled waiter hung")
		}
		close(gate)
		for range cap(results) {
			if <-results != next {
				t.Fatal("session split")
			}
		}
		if dials.Load() != 1 {
			t.Fatal("duplicate dial", dials.Load())
		}
		s.Reset()
		s.Close()
		if next.closes.Load() != 1 {
			t.Fatal("resource closed twice")
		}
	})
}

func TestStaleSuccessCannotReplaceNewSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s Shared[*resourceStub]
		old, fresh := &resourceStub{}, &resourceStub{}
		gate := make(chan struct{})
		result := make(chan error, 2)
		dial := func(context.Context) (*resourceStub, error) { <-gate; return old, nil }
		for range 2 {
			go func() { _, err := s.Get(t.Context(), dial); result <- err }()
		}
		synctest.Wait()
		s.Reset()
		if !errors.Is(<-result, net.ErrClosed) {
			t.Fatal("waiter not released")
		}
		get := func() *resourceStub {
			got, err := s.Get(t.Context(), func(context.Context) (*resourceStub, error) { return fresh, nil })
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		if get() != fresh {
			t.Fatal("new connection missing")
		}
		close(gate)
		if !errors.Is(<-result, net.ErrClosed) || old.closes.Load() != 1 || get() != fresh {
			t.Fatal("old dial published")
		}
		if s.TakeIdle() != fresh || s.TakeIdle() != nil {
			t.Fatal("idle session not detached")
		}
		fresh.Shutdown()
		s.Close()
	})
}

func TestLeaderCancellationDoesNotFailWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s Shared[*resourceStub]
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 2)
		go func() {
			_, err := s.Get(ctx, func(ctx context.Context) (*resourceStub, error) { <-ctx.Done(); return nil, ctx.Err() })
			done <- err
		}()
		synctest.Wait()
		go func() {
			_, err := s.Get(t.Context(), func(context.Context) (*resourceStub, error) { return &resourceStub{}, nil })
			done <- err
		}()
		synctest.Wait()
		cancel()
		a, b := <-done, <-done
		if a == nil {
			a, b = b, a
		}
		if !errors.Is(a, context.Canceled) || b != nil {
			t.Fatal(a, b)
		}
		s.Close()
	})
}
