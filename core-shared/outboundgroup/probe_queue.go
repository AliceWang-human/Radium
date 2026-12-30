package outboundgroup

import (
	"context"
	"sync"
)

// At most one batch is in flight. A network change supersedes it, while
// overlapping timer ticks may be discarded. Only keep the latest interface.
type probeQueue struct {
	mu      sync.Mutex
	cancel  context.CancelFunc
	pending context.Context
	closed  bool
}

func (q *probeQueue) begin(ctx context.Context, networkChanged bool) context.Context {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || ctx.Err() != nil {
		return nil
	}
	if q.cancel != nil {
		if networkChanged {
			q.pending = ctx
			q.cancel()
		}
		return nil
	}
	ctx, q.cancel = context.WithCancel(ctx)
	return ctx
}

func (q *probeQueue) finish() context.Context {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.cancel()
	q.cancel = nil
	ctx := q.pending
	q.pending = nil
	if q.closed || ctx == nil || ctx.Err() != nil {
		return nil
	}
	ctx, q.cancel = context.WithCancel(ctx)
	return ctx
}

func (q *probeQueue) stop() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	if q.cancel != nil {
		q.cancel()
	}
	q.pending = nil
}
