// Package session manages one multiplexed connection per outbound.
package session

import (
	"context"
	"net"
	"sync"
)

type resource interface {
	comparable
	Alive() bool
	Shutdown()
}

type attempt struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

// Shared coalesces simultaneous opens. Reset invalidates both the session
// and any unfinished dial. Close additionally prevents future dials.
type Shared[T resource] struct {
	mu      sync.Mutex
	current T
	opening *attempt
	closed  bool
}

func (s *Shared[T]) Get(ctx context.Context, dial func(context.Context) (T, error)) (T, error) {
	var zero T
	for {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return zero, net.ErrClosed
		}
		old := s.current
		if old != zero && old.Alive() {
			s.mu.Unlock()
			return old, nil
		}
		if pending := s.opening; pending != nil {
			s.mu.Unlock()
			select {
			case <-ctx.Done():
				return zero, ctx.Err()
			case <-pending.done:
				if pending.err != nil {
					return zero, pending.err
				}
				// Recheck after waking. A reset may already have retired it.
				continue
			}
		}
		openCtx, cancel := context.WithCancel(ctx)
		pending := &attempt{cancel: cancel, done: make(chan struct{})}
		s.opening, s.current = pending, zero
		s.mu.Unlock()
		if old != zero {
			old.Shutdown()
		}
		next, err := dial(openCtx)
		cancel()

		s.mu.Lock()
		if s.opening != pending {
			err = net.ErrClosed
		} else {
			s.opening = nil
			if ctx.Err() != nil {
				// Only the leader's request expired. A waiting caller with
				// its own deadline can make a new attempt.
				err = ctx.Err()
			} else {
				if err == nil && (next == zero || !next.Alive()) {
					err = net.ErrClosed
				}
				if err == nil {
					s.current = next
				}
				pending.err = err
			}
			close(pending.done)
		}
		s.mu.Unlock()
		if err != nil {
			if next != zero {
				next.Shutdown()
			}
			return zero, err
		}
		return next, nil
	}
}

func (s *Shared[T]) Close() { s.reset(true) }
func (s *Shared[T]) Reset() { s.reset(false) }

func (s *Shared[T]) reset(final bool) {
	var zero T
	s.mu.Lock()
	s.closed = s.closed || final
	old := s.current
	s.current = zero
	pending := s.opening
	if pending != nil {
		s.opening = nil
		pending.err = net.ErrClosed
		close(pending.done)
	}
	s.mu.Unlock()
	if pending != nil {
		pending.cancel()
	}
	if old != zero {
		old.Shutdown()
	}
}

// TakeIdle detaches the idle resource while the owner holds its stream
// counter lock. Shutdown can then run without holding either lock.
func (s *Shared[T]) TakeIdle() T {
	s.mu.Lock()
	defer s.mu.Unlock()
	var zero T
	old := s.current
	s.current = zero
	return old
}
