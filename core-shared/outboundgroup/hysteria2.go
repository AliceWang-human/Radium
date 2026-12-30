//go:build with_quic

package outboundgroup

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/hysteria2"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func registerHysteria2(registry *outbound.Registry) {
	outbound.Register(registry, C.TypeHysteria2, newHysteria2)
}

type hy2Client interface {
	adapter.OutboundWithMultiplex
	adapter.Lifecycle
	adapter.InterfaceUpdateListener
	adapter.IdleConnectionKeeper
}

var (
	_              hy2Client = (*hysteria2.Outbound)(nil)
	errHy2NeedRace           = errors.New("hysteria2 dual-stack race required")
)

// UDP connect can succeed even when every packet to that address is lost.
// Let the native Hy2 clients finish QUIC authentication before choosing a path.
type dualHysteria2 struct {
	hy2Client
	clients [2]hy2Client
	delay   time.Duration

	baseCtx    context.Context
	baseCancel context.CancelFunc

	mu            sync.Mutex
	active        int
	ready         bool
	gen           uint64
	netGen        uint64
	pending       *hy2Attempt
	resetting     int
	resetDone     chan struct{}
	prefetched    []netip.Addr
	prefetchedGen uint64
	closed        bool

	// Short-lived streams may need a fresh handshake after each idle close.
	// Remember only the working family, never an address or a DNS answer.
	preferIPv6  bool
	preferUntil time.Time
}

type hy2Attempt struct {
	primary    int
	packet     bool
	netGen     uint64
	cancel     context.CancelFunc
	done       chan struct{}
	err        error
	waiters    int
	leaderLeft bool
	claimed    bool
	ready      chan struct{}
	resolving  bool
	prefetched []netip.Addr
	alternate  []netip.Addr
}

func newHysteria2(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.Hysteria2OutboundOptions) (adapter.Outbound, error) {
	// A detour may resolve the peer remotely. Never leak its name to local DNS.
	dnsRouter := service.FromContext[adapter.DNSRouter](ctx)
	if options.Realm != nil || !options.ServerIsDomain() || options.Detour != "" || dnsRouter == nil {
		return hysteria2.NewOutbound(ctx, router, logger, tag, options)
	}
	baseCtx, baseCancel := context.WithCancel(ctx)
	h := &dualHysteria2{
		delay:      time.Duration(options.FallbackDelay),
		baseCtx:    baseCtx,
		baseCancel: baseCancel,
	}
	if h.delay <= 0 {
		h.delay = 800 * time.Millisecond
	}
	for i := range h.clients {
		// ExtendContext keeps the override local to this client, including in URL tests.
		resolver := &hy2Resolver{
			DNSRouter: dnsRouter,
			owner:     h,
			index:     i,
			server:    options.Server,
		}
		clientCtx := service.ContextWith[adapter.DNSRouter](service.ExtendContext(ctx), resolver)
		ob, err := hysteria2.NewOutbound(clientCtx, router, logger, tag, options)
		if err != nil {
			baseCancel()
			return nil, err
		}
		h.clients[i] = ob.(hy2Client)
	}
	h.hy2Client = h.clients[0]
	return h, nil
}

func (h *dualHysteria2) lifecycleContext() context.Context {
	if h.baseCtx != nil {
		return h.baseCtx
	}
	return context.Background()
}

type hy2Resolver struct {
	adapter.DNSRouter
	owner  *dualHysteria2
	index  int
	server string
}

func splitAddressFamilies(addresses []netip.Addr, preferIPv6 bool) (primary, alternate []netip.Addr) {
	for _, address := range addresses {
		if address.Unmap().Is6() == preferIPv6 {
			primary = append(primary, address)
		} else {
			alternate = append(alternate, address)
		}
	}
	return primary, alternate
}

// Split one normal lookup so both attempts honor the same resolver, DNS rules,
// address order and IPv6 availability. Never synthesize a missing address family.
func (r *hy2Resolver) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	if !strings.EqualFold(domain, r.server) {
		return r.DNSRouter.Lookup(ctx, domain, options)
	}
	h := r.owner
	h.mu.Lock()
	attempt := h.pending
	if attempt == nil {
		// Fast-path reconnect after an idle timeout or transport drop: perform one lookup
		// tagged with the current network generation. If a network change occurs in flight,
		// discard the stale addresses and force a fresh lookup on the new network.
		netGen := h.netGen
		h.mu.Unlock()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		addresses, err := r.DNSRouter.Lookup(ctx, domain, options)
		if err != nil {
			return nil, err
		}
		h.mu.Lock()
		if h.closed || h.netGen != netGen || ctx.Err() != nil {
			h.mu.Unlock()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, errHy2NeedRace
		}
		if len(addresses) < 2 || options.Strategy == C.DomainStrategyIPv4Only || options.Strategy == C.DomainStrategyIPv6Only {
			h.mu.Unlock()
			return addresses, nil
		}
		primary, alternate := splitAddressFamilies(addresses, addresses[0].Unmap().Is6())
		if len(primary) == 0 || len(alternate) == 0 {
			h.mu.Unlock()
			return addresses, nil
		}
		if h.pending == nil {
			h.prefetched = addresses
			h.prefetchedGen = netGen
		}
		h.mu.Unlock()
		return nil, errHy2NeedRace
	}
	if err := ctx.Err(); err != nil {
		h.mu.Unlock()
		return nil, err
	}
	if r.index != attempt.primary {
		addresses := attempt.alternate
		h.mu.Unlock()
		if len(addresses) == 0 {
			return nil, errHy2NeedRace
		}
		return addresses, nil
	}
	attempt.resolving = true
	prefetched := attempt.prefetched
	attempt.prefetched = nil
	attemptNetGen := attempt.netGen
	h.mu.Unlock()

	var (
		addresses []netip.Addr
		err       error
	)
	if len(prefetched) > 0 {
		addresses = prefetched
	} else {
		addresses, err = r.DNSRouter.Lookup(ctx, domain, options)
	}
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// A live stream may outlast another opener's handshake. Rejoin the
	// current session instead of reporting a cancellation to its caller.
	if h.pending != attempt || h.netGen != attemptNetGen {
		return nil, errHy2NeedRace
	}
	if len(addresses) < 2 || options.Strategy == C.DomainStrategyIPv4Only || options.Strategy == C.DomainStrategyIPv6Only {
		return addresses, nil
	}
	preferIPv6 := addresses[0].Unmap().Is6()
	if time.Now().Before(h.preferUntil) {
		preferIPv6 = h.preferIPv6
	}
	primary, alternate := splitAddressFamilies(addresses, preferIPv6)
	if len(primary) == 0 || len(alternate) == 0 {
		return addresses, nil
	}
	if attempt.alternate == nil {
		attempt.alternate = alternate
		close(attempt.ready)
	}
	return primary, nil
}

func (h *dualHysteria2) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return openHy2(ctx, h, N.NetworkName(network) == N.NetworkUDP, func(ctx context.Context, client hy2Client) (net.Conn, error) {
		return client.DialContext(ctx, network, destination)
	})
}

func (h *dualHysteria2) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return openHy2(ctx, h, true, func(ctx context.Context, client hy2Client) (net.PacketConn, error) {
		return client.ListenPacket(ctx, destination)
	})
}

// Coordinate only session establishment. Once an active QUIC session is established,
// concurrent streams bypass coordination so they never serialize or propagate per-stream errors.
func openHy2[T io.Closer](ctx context.Context, h *dualHysteria2, packet bool, open func(context.Context, hy2Client) (T, error)) (T, error) {
	var zero T
	inheritedFailures := 0
	for {
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			return zero, net.ErrClosed
		}
		if waitReset := h.resetDone; waitReset != nil {
			h.mu.Unlock()
			select {
			case <-ctx.Done():
				return zero, ctx.Err()
			case <-waitReset:
				continue
			}
		}
		if h.ready && h.pending == nil {
			active := h.active
			gen := h.gen
			h.mu.Unlock()

			conn, err := open(ctx, h.clients[active])
			if err == nil {
				return conn, nil
			}
			if errors.Is(err, errHy2NeedRace) || (retryHy2(err) && ctx.Err() == nil) {
				h.mu.Lock()
				if h.gen == gen {
					h.ready = false
					h.gen++
				}
				h.mu.Unlock()
				continue
			}
			return zero, err
		}
		if current := h.pending; current != nil {
			current.waiters++
			h.mu.Unlock()
			select {
			case <-ctx.Done():
				h.mu.Lock()
				current.waiters--
				var cancel context.CancelFunc
				if current.waiters == 0 {
					cancel = current.cancel
				}
				h.mu.Unlock()
				if cancel != nil {
					cancel()
				}
				return zero, ctx.Err()
			case <-current.done:
				if current.packet == packet && current.err != nil {
					if isSharedSessionFailure(current.err) || inheritedFailures >= 1 {
						return zero, current.err
					}
					// Allow a waiting caller one independent attempt when the leader
					// encountered a per-stream or transient failure (e.g. net.ErrClosed).
					inheritedFailures++
				}
				continue
			}
		}

		// Decouple the shared handshake context from the leader's request ctx so a short-lived
		// foreground cancellation cannot abort a handshake still awaited by other callers.
		offerCtx, cancel := context.WithCancel(h.lifecycleContext())
		var prefetched []netip.Addr
		if len(h.prefetched) > 0 && h.prefetchedGen == h.netGen {
			prefetched = h.prefetched
		}
		h.prefetched = nil
		attempt := &hy2Attempt{
			primary:    h.active,
			packet:     packet,
			netGen:     h.netGen,
			cancel:     cancel,
			done:       make(chan struct{}),
			waiters:    1,
			ready:      make(chan struct{}),
			prefetched: prefetched,
		}
		h.pending = attempt
		h.mu.Unlock()

		type leaderResult struct {
			conn T
			err  error
		}
		leaderCh := make(chan leaderResult, 1)
		go func() {
			conn, winner, err := raceHy2(offerCtx, h, attempt, open)
			var (
				closeOrphan   bool
				resetWinner   bool
				winnerClient  hy2Client
				deliverLeader bool
				deliverErr    error
				fenceReset    bool
			)
			h.mu.Lock()
			if cause := offerCtx.Err(); cause != nil || h.netGen != attempt.netGen {
				closeOrphan = err == nil
				resetWinner = attempt.resolving
				winnerClient = h.clients[winner]
				if h.netGen != attempt.netGen && !h.closed {
					deliverErr = errHy2NeedRace
				} else if cause != nil {
					deliverErr = cause
				} else {
					deliverErr = net.ErrClosed
				}
				// Hold h.pending as a reset fence until winnerClient.InterfaceUpdated completes
				// outside h.mu so a new caller cannot reuse the client while it is still resetting.
				fenceReset = resetWinner && winnerClient != nil
			} else if err == nil {
				if !h.closed && h.pending == attempt && h.netGen == attempt.netGen {
					h.active = winner
					h.ready = true
					h.gen++
					if winner != attempt.primary && len(attempt.alternate) > 0 {
						h.preferIPv6 = attempt.alternate[0].Unmap().Is6()
						h.preferUntil = time.Now().Add(5 * time.Minute)
					}
				}
				if attempt.leaderLeft {
					closeOrphan = true
				} else {
					attempt.claimed = true
					deliverLeader = true
				}
			} else {
				attempt.err = err
				deliverErr = err
			}
			if !deliverLeader && !attempt.leaderLeft {
				attempt.claimed = true
				deliverLeader = true
			}
			if !fenceReset {
				cancel()
				if h.pending == attempt {
					h.pending = nil
					close(attempt.done)
				}
			}
			h.mu.Unlock()

			// Perform all socket teardowns strictly outside h.mu.
			if closeOrphan {
				_ = conn.Close()
			}
			if resetWinner && winnerClient != nil {
				winnerClient.InterfaceUpdated(h.lifecycleContext())
			}
			if fenceReset {
				cancel()
				h.mu.Lock()
				if h.pending == attempt {
					h.pending = nil
					close(attempt.done)
				}
				h.mu.Unlock()
			}
			if deliverLeader {
				if deliverErr != nil {
					leaderCh <- leaderResult{err: deliverErr}
				} else {
					leaderCh <- leaderResult{conn: conn}
				}
			}
		}()

		select {
		case res := <-leaderCh:
			if errors.Is(res.err, errHy2NeedRace) && ctx.Err() == nil {
				continue
			}
			return res.conn, res.err
		case <-ctx.Done():
			h.mu.Lock()
			claimed := attempt.claimed
			var cancelOffer context.CancelFunc
			if !claimed {
				attempt.leaderLeft = true
				attempt.waiters--
				if attempt.waiters == 0 {
					cancelOffer = attempt.cancel
				}
			}
			h.mu.Unlock()
			if claimed {
				res := <-leaderCh
				if res.err == nil {
					_ = res.conn.Close()
				}
				return zero, ctx.Err()
			}
			if cancelOffer != nil {
				cancelOffer()
			}
			return zero, ctx.Err()
		}
	}
}

func raceHy2[T io.Closer](ctx context.Context, h *dualHysteria2, attempt *hy2Attempt, open func(context.Context, hy2Client) (T, error)) (T, int, error) {
	type result struct {
		conn  T
		index int
		err   error
	}
	results := make(chan result, 2)
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	dial := func(index int) {
		conn, err := open(dialCtx, h.clients[index])
		results <- result{conn, index, err}
	}
	first, other := attempt.primary, 1-attempt.primary
	go dial(first)
	ready := attempt.ready
	var timer <-chan time.Time
	var failed error
	racing := false
	for {
		select {
		case <-ready:
			ready = nil
			delay := time.NewTimer(h.delay)
			defer delay.Stop()
			timer = delay.C
		case <-timer:
			timer = nil
			racing = true
			go dial(other)
		case res := <-results:
			if !racing {
				if res.err != nil && retryHy2(res.err) && ctx.Err() == nil {
					select {
					case <-attempt.ready:
						conn, err := open(ctx, h.clients[other])
						if err != nil {
							err = errors.Join(res.err, err)
						}
						return conn, other, err
					default:
					}
				}
				return res.conn, res.index, res.err
			}
			if failed != nil {
				if res.err != nil {
					res.err = errors.Join(failed, res.err)
				}
				return res.conn, res.index, res.err
			}
			// While both families are racing, do not abort the other path when one side fails:
			// a single poisoned/interfered family can return a TLS or auth error while the other
			// family succeeds. Wait for the second result unless the shared attempt was canceled.
			if res.err != nil && ctx.Err() == nil {
				failed = res.err
				continue
			}
			cancel()
			loser := <-results
			if res.err != nil && loser.err == nil && ctx.Err() == nil {
				h.clients[res.index].InterfaceUpdated(h.lifecycleContext())
				return loser.conn, loser.index, nil
			}
			if loser.err == nil {
				_ = loser.conn.Close()
			}
			// sing-quic owns the handshake independently of each waiting stream.
			// Reset only the unused client, after its caller has left offer().
			h.clients[loser.index].InterfaceUpdated(h.lifecycleContext())
			return res.conn, res.index, res.err
		}
	}
}

func isSharedSessionFailure(err error) bool {
	if err == nil {
		return false
	}
	var certificate *tls.CertificateVerificationError
	if errors.As(err, &certificate) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "authentication") ||
		strings.Contains(msg, "udp disabled") ||
		strings.Contains(msg, "udp not enabled")
}

func retryHy2(err error) bool {
	var certificate *tls.CertificateVerificationError
	if errors.Is(err, context.Canceled) || errors.As(err, &certificate) {
		return false
	}
	var network net.Error
	var op *net.OpError
	return errors.As(err, &op) || errors.As(err, &network) && network.Timeout()
}

func (h *dualHysteria2) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	for _, client := range h.clients {
		if err := client.Start(stage, scope); err != nil {
			return err
		}
	}
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error {
			h.mu.Lock()
			h.closed = true
			h.ready = false
			var cancel context.CancelFunc
			if h.pending != nil {
				cancel = h.pending.cancel
			}
			baseCancel := h.baseCancel
			h.mu.Unlock()
			if cancel != nil {
				cancel()
			}
			if baseCancel != nil {
				baseCancel()
			}
			return nil
		})
	}
	return nil
}

func (h *dualHysteria2) InterfaceUpdated(ctx context.Context) {
	h.mu.Lock()
	h.active = 0
	h.ready = false
	h.gen++
	h.netGen++
	h.preferUntil = time.Time{}
	h.prefetched = nil
	if h.resetting == 0 {
		h.resetDone = make(chan struct{})
	}
	h.resetting++
	var cancel context.CancelFunc
	if h.pending != nil {
		cancel = h.pending.cancel
	}
	clients := h.clients
	h.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	for _, client := range clients {
		client.InterfaceUpdated(ctx)
	}
	h.mu.Lock()
	h.resetting--
	if h.resetting == 0 && h.resetDone != nil {
		close(h.resetDone)
		h.resetDone = nil
	}
	h.mu.Unlock()
}

func (h *dualHysteria2) SetKeepIdleConnections(keep bool) {
	for _, client := range h.clients {
		client.SetKeepIdleConnections(keep)
	}
}

func (h *dualHysteria2) CloseIdleConnections() {
	for _, client := range h.clients {
		client.CloseIdleConnections()
	}
}
