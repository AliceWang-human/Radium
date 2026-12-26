// Package conntrack owns TCP connections for HTTP transports that may need
// to retire a session during a network change or process shutdown.
package conntrack

import (
	"context"
	"net"
	"sync"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type Dialer struct {
	N.Dialer
	mu         sync.Mutex
	generation uint64
	closed     bool
	active     map[*conn]struct{}
}

func New(d N.Dialer) *Dialer { return &Dialer{Dialer: d} }

func (d *Dialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, net.ErrClosed
	}
	generation := d.generation
	d.mu.Unlock()

	raw, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}

	d.mu.Lock()
	// A dial started before Reset must not repopulate the new session.
	if generation != d.generation {
		d.mu.Unlock()
		_ = raw.Close()
		return nil, net.ErrClosed
	}
	c := &conn{Conn: raw, owner: d}
	if d.active == nil {
		d.active = make(map[*conn]struct{})
	}
	d.active[c] = struct{}{}
	d.mu.Unlock()
	return c, nil
}

// Reset retires the current generation and allows subsequent dials.
func (d *Dialer) Reset() { d.drain(false) }

// Close also prevents new connections, even after a later Reset.
func (d *Dialer) Close() error { d.drain(true); return nil }

func (d *Dialer) drain(permanent bool) {
	d.mu.Lock()
	d.generation++
	d.closed = d.closed || permanent
	old := d.active
	d.active = nil
	d.mu.Unlock()
	// Close may block. Detach first and use the same close guard as the caller.
	for c := range old {
		_ = c.Close()
	}
}

type conn struct {
	net.Conn
	owner *Dialer
	once  sync.Once
}

func (c *conn) Close() error {
	var err error
	c.once.Do(func() {
		c.owner.mu.Lock()
		delete(c.owner.active, c)
		c.owner.mu.Unlock()
		err = c.Conn.Close()
	})
	return err
}

func (c *conn) Upstream() any { return c.Conn }
