package amneziawg

import (
	"context"
	"net"
	"sync"

	"github.com/metacubex/wireguard-go/conn"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// AmneziaWG owns all four header bytes. The ordinary WireGuard bind overwrites
// bytes 1..3 with reserved data, so use a connected socket through the node dialer.
type clientBind struct {
	ctx    context.Context
	dialer N.Dialer
	server M.Socksaddr
	mu     sync.Mutex
	socket net.Conn
	cancel context.CancelFunc
	active context.Context
	ready  chan struct{}
}

func (b *clientBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.active, b.cancel = context.WithCancel(b.ctx)
	b.ready = make(chan struct{})
	return []conn.ReceiveFunc{b.receive}, 0, nil
}

func (b *clientBind) Close() error {
	b.mu.Lock()
	cancel := b.cancel
	socket := b.socket
	b.cancel = nil
	b.active = nil
	b.socket = nil
	b.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if socket != nil {
		return socket.Close()
	}
	return nil
}

func (b *clientBind) resetSocket(ctx context.Context, failed net.Conn) {
	b.mu.Lock()
	if b.active != ctx || b.socket == nil || (failed != nil && b.socket != failed) {
		b.mu.Unlock()
		return
	}
	old := b.socket
	b.socket = nil
	b.ready = make(chan struct{})
	b.mu.Unlock()
	_ = old.Close()
}

func (b *clientBind) receive(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
	for {
		b.mu.Lock()
		ctx, ready := b.active, b.ready
		b.mu.Unlock()
		if ctx == nil {
			return 0, net.ErrClosed
		}
		select {
		case <-ctx.Done():
			return 0, net.ErrClosed
		case <-ready:
		}
		b.mu.Lock()
		if b.active != ctx {
			b.mu.Unlock()
			return 0, net.ErrClosed
		}
		socket := b.socket
		b.mu.Unlock()
		if socket == nil {
			continue
		}
		n, err := socket.Read(packets[0])
		if err != nil {
			if ctx.Err() != nil {
				return 0, net.ErrClosed
			}
			// Reset the broken UDP socket and wait for the next Send to redial,
			// keeping amneziawg-go's RoutineReceiveIncoming goroutine alive.
			b.resetSocket(ctx, socket)
			continue
		}
		sizes[0] = n
		endpoints[0] = &conn.StdNetEndpoint{AddrPort: M.SocksaddrFromNet(socket.RemoteAddr()).AddrPort()}
		return 1, nil
	}
}

func (b *clientBind) Send(packets [][]byte, _ conn.Endpoint) error {
	b.mu.Lock()
	ctx, socket := b.active, b.socket
	b.mu.Unlock()
	if ctx == nil || ctx.Err() != nil {
		return net.ErrClosed
	}
	if socket == nil {
		s, err := b.dialer.DialContext(ctx, N.NetworkUDP, b.server)
		if err != nil {
			return err
		}
		b.mu.Lock()
		if ctx.Err() != nil || b.active != ctx || b.socket != nil {
			socket = b.socket
			if b.active != ctx {
				socket = nil
			}
			b.mu.Unlock()
			_ = s.Close()
		} else {
			b.socket = s
			socket = s
			close(b.ready)
			b.mu.Unlock()
		}
		if ctx.Err() != nil || socket == nil {
			return net.ErrClosed
		}
	}
	for _, packet := range packets {
		if _, err := socket.Write(packet); err != nil {
			if ctx.Err() == nil {
				b.resetSocket(ctx, socket)
			}
			return err
		}
	}
	return nil
}

func (b *clientBind) ParseEndpoint(string) (conn.Endpoint, error) {
	return &conn.StdNetEndpoint{AddrPort: b.server.AddrPort()}, nil
}

func (*clientBind) BatchSize() int       { return 1 }
func (*clientBind) SetMark(uint32) error { return nil }
