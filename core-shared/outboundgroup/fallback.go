package outboundgroup

import (
	"context"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hacrubin/hacbox/core-shared/juicityoutbound"
	"github.com/hacrubin/hacbox/core-shared/masqueoutbound"
	"github.com/hacrubin/hacbox/core-shared/mieruoutbound"
	"github.com/hacrubin/hacbox/core-shared/naiveoutbound"
	_ "github.com/hacrubin/hacbox/core-shared/ssplugin" // Register the built-in SIP003 transports.
	"github.com/hacrubin/hacbox/core-shared/ssroutbound"
	"github.com/hacrubin/hacbox/core-shared/trusttunneloutbound"
	"github.com/hacrubin/hacbox/core-shared/xhttp"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

const TypeFallback = "fallback"

// FallbackOutboundOptions mirrors Mihomo's fallback proxy-group semantics:
// always selects the first healthy outbound in configured priority order.
type FallbackOutboundOptions struct {
	Outbounds                 []string           `json:"outbounds"`
	URL                       string             `json:"url,omitempty"`
	Interval                  badoption.Duration `json:"interval,omitempty"`
	IdleTimeout               badoption.Duration `json:"idle_timeout,omitempty"`
	InterruptExistConnections bool               `json:"interrupt_exist_connections,omitempty"`
}

// NewOutboundRegistry returns sing-box's standard outbound registry augmented with
// HacBox's custom "fallback" priority failover group, pure-Go XHTTP transport support
// for VLESS/VMess/Trojan, and pure-Go outbounds for NaiveProxy, ShadowsocksR, Mieru,
// TrustTunnel, Juicity, and MASQUE. Hy2 adds handshake-aware dual-stack fallback.
func NewOutboundRegistry() *outbound.Registry {
	registry := include.OutboundRegistry()
	RegisterFallback(registry)
	registerHysteria2(registry)
	xhttp.RegisterOutbounds(registry)
	naiveoutbound.RegisterOutbound(registry)
	ssroutbound.RegisterOutbound(registry)
	mieruoutbound.RegisterOutbound(registry)
	trusttunneloutbound.RegisterOutbound(registry)
	juicityoutbound.RegisterOutbound(registry)
	masqueoutbound.RegisterOutbound(registry)
	return registry
}

// RegisterFallback registers the custom "fallback" outbound group type.
func RegisterFallback(registry *outbound.Registry) {
	outbound.Register[FallbackOutboundOptions](registry, TypeFallback, NewFallback)
}

var (
	_ adapter.OutboundGroup           = (*Fallback)(nil)
	_ adapter.URLTestGroup            = (*Fallback)(nil)
	_ adapter.InterfaceUpdateListener = (*Fallback)(nil)
	_ adapter.Referrer                = (*Fallback)(nil)
)

// Fallback selects the first candidate in priority order with a valid URLTest history record.
// Periodic probes automatically respect sing-box's pause.Manager so Android Doze & network loss
// suspend timers without draining battery.
type Fallback struct {
	outbound.Adapter
	ctx                          context.Context
	outbound                     adapter.OutboundManager
	logger                       log.ContextLogger
	pause                        pause.Manager
	pauseCallback                *list.Element[pause.Callback]
	tags                         []string
	outbounds                    []adapter.Outbound
	link                         string
	interval                     time.Duration
	idleTimeout                  time.Duration
	history                      *urltest.HistoryStorage
	probes                       probeQueue
	lastRecheck                  atomic.Int64
	selectedTCP                  common.TypedValue[adapter.Outbound]
	selectedUDP                  common.TypedValue[adapter.Outbound]
	interruptGroup               *interrupt.Group
	interruptExternalConnections bool
	access                       sync.Mutex
	updateAccess                 sync.Mutex
	ticker                       *time.Ticker
	closeCh                      chan struct{}
	started                      atomic.Bool
	closed                       atomic.Bool
	lastActive                   common.TypedValue[time.Time]
}

func NewFallback(
	ctx context.Context,
	_ adapter.Router,
	logger log.ContextLogger,
	tag string,
	options FallbackOutboundOptions,
) (adapter.Outbound, error) {
	if len(options.Outbounds) == 0 {
		return nil, E.New("missing tags")
	}
	for i, t := range options.Outbounds {
		if slices.Contains(options.Outbounds[:i], t) {
			return nil, E.New("duplicate tag: ", t)
		}
	}
	interval := time.Duration(options.Interval)
	if interval <= 0 {
		interval = 10 * time.Minute
	}
	idleTimeout := time.Duration(options.IdleTimeout)
	if idleTimeout <= 0 {
		idleTimeout = C.DefaultURLTestIdleTimeout
	}
	if interval > idleTimeout {
		idleTimeout = interval * 3
	}
	return &Fallback{
		Adapter:                      outbound.NewAdapter(TypeFallback, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.Outbounds),
		ctx:                          ctx,
		outbound:                     service.FromContext[adapter.OutboundManager](ctx),
		logger:                       logger,
		tags:                         slices.Clone(options.Outbounds),
		link:                         options.URL,
		interval:                     interval,
		idleTimeout:                  idleTimeout,
		interruptGroup:               interrupt.NewGroup(),
		interruptExternalConnections: options.InterruptExistConnections,
		closeCh:                      make(chan struct{}),
	}, nil
}

func (f *Fallback) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateStart:
		history := service.PtrFromContext[urltest.HistoryStorage](f.ctx)
		if history == nil {
			return E.New("missing URL test history storage")
		}
		f.history = history
		f.pause = service.FromContext[pause.Manager](f.ctx)
		outbounds := make([]adapter.Outbound, 0, len(f.tags))
		for i, tag := range f.tags {
			detour, loaded := f.outbound.Outbound(tag)
			if !loaded {
				return E.New("outbound ", i, " not found: ", tag)
			}
			outbounds = append(outbounds, detour)
		}
		f.outbounds = outbounds
		f.performUpdateCheck()
	case adapter.StartStateStarted:
		f.access.Lock()
		f.started.Store(true)
		f.lastActive.Store(time.Now())
		f.access.Unlock()
		scope.Add(f.Close)
		go f.checkOutbounds(f.ctx, false)
	}
	return nil
}

func (f *Fallback) Close() error {
	f.access.Lock()
	defer f.access.Unlock()
	if f.closed.Swap(true) {
		return nil
	}
	if f.ticker != nil {
		f.ticker.Stop()
		f.ticker = nil
		if f.pause != nil && f.pauseCallback != nil {
			f.pause.UnregisterCallback(f.pauseCallback)
		}
		f.pauseCallback = nil
	}
	f.probes.stop()
	close(f.closeCh)
	return nil
}

func (f *Fallback) touch() {
	if !f.started.Load() {
		return
	}
	f.access.Lock()
	defer f.access.Unlock()
	if f.closed.Load() {
		return
	}
	if f.ticker != nil {
		f.lastActive.Store(time.Now())
		return
	}
	ticker := time.NewTicker(f.interval)
	f.ticker = ticker
	if f.pause != nil {
		f.pauseCallback = pause.RegisterTicker(f.pause, ticker, f.interval, nil)
	}
	go f.loopCheck(ticker, f.closeCh)
}

func (f *Fallback) loopCheck(ticker *time.Ticker, closeCh <-chan struct{}) {
	if time.Since(f.lastActive.Load()) > f.interval {
		f.lastActive.Store(time.Now())
		f.checkOutbounds(f.ctx, false)
	}
	for {
		select {
		case <-closeCh:
			return
		case <-ticker.C:
		}
		if time.Since(f.lastActive.Load()) > f.idleTimeout {
			f.access.Lock()
			if f.ticker == ticker {
				f.ticker.Stop()
				f.ticker = nil
				if f.pause != nil && f.pauseCallback != nil {
					f.pause.UnregisterCallback(f.pauseCallback)
				}
				f.pauseCallback = nil
			}
			f.access.Unlock()
			return
		}
		f.checkOutbounds(f.ctx, false)
	}
}

func (f *Fallback) selectPriority(network string) (adapter.Outbound, bool) {
	if f.history != nil {
		for _, detour := range f.outbounds {
			if !common.Contains(detour.Network(), network) {
				continue
			}
			realTag := group.RealTag(detour, network)
			if h := f.history.LoadURLTestHistory(realTag); h != nil && h.Delay > 0 {
				return detour, true
			}
		}
	}
	for _, detour := range f.outbounds {
		if common.Contains(detour.Network(), network) {
			return detour, false
		}
	}
	if len(f.outbounds) > 0 {
		return f.outbounds[0], false
	}
	return nil, false
}

func (f *Fallback) performUpdateCheck() bool {
	f.updateAccess.Lock()
	defer f.updateAccess.Unlock()
	var updated bool
	if nextTCP, ok := f.selectPriority(N.NetworkTCP); nextTCP != nil && (ok || f.selectedTCP.Load() == nil) {
		if prev := f.selectedTCP.Swap(nextTCP); prev != nil && prev != nextTCP {
			updated = true
		}
	}
	if nextUDP, ok := f.selectPriority(N.NetworkUDP); nextUDP != nil && (ok || f.selectedUDP.Load() == nil) {
		if prev := f.selectedUDP.Swap(nextUDP); prev != nil && prev != nextUDP {
			updated = true
		}
	}
	if updated {
		f.interruptGroup.Interrupt(f.interruptExternalConnections)
	}
	return updated
}

func (f *Fallback) checkOutbounds(ctx context.Context, force bool) {
	_, _ = f.urlTest(ctx, force)
}

func (f *Fallback) urlTest(ctx context.Context, force bool) (map[string]uint16, error) {
	run := f.probes.begin(ctx, false)
	if run == nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if f.closed.Load() {
			return nil, net.ErrClosed
		}
		return nil, E.New("fallback probe already running")
	}
	return f.runProbe(run, force, f.outbounds)
}

func (f *Fallback) runProbe(ctx context.Context, force bool, targets []adapter.Outbound) (map[string]uint16, error) {
	result := group.URLTestOutbounds(ctx, f.outbound, f.history, f.logger, targets, f.link, f.interval, force)
	if ctx.Err() == nil {
		f.PerformUpdateCheck()
	}
	err := ctx.Err()
	if next := f.probes.finish(); next != nil {
		go f.runProbe(next, true, f.outbounds)
	}
	return result, err
}

func (f *Fallback) All() []string {
	return f.tags
}

func (f *Fallback) Selected(network string) adapter.Outbound {
	var ob adapter.Outbound
	if network == N.NetworkUDP {
		ob = f.selectedUDP.Load()
	} else {
		ob = f.selectedTCP.Load()
	}
	if ob == nil {
		ob, _ = f.selectPriority(network)
	}
	return ob
}

func (f *Fallback) AttachConnection(closer io.Closer) func() {
	f.touch()
	return f.interruptGroup.Add(closer, true)
}

func (f *Fallback) References() ([]string, []string) {
	var refs []string
	if tcp := f.selectedTCP.Load(); tcp != nil {
		refs = append(refs, tcp.Tag())
	}
	if udp := f.selectedUDP.Load(); udp != nil && (len(refs) == 0 || refs[0] != udp.Tag()) {
		refs = append(refs, udp.Tag())
	}
	return refs, nil
}

func (f *Fallback) URLTest(ctx context.Context) (map[string]uint16, error) {
	return f.urlTest(ctx, true)
}

func (f *Fallback) PerformUpdateCheck() {
	if f.performUpdateCheck() && f.history != nil {
		f.history.NotifyUpdated()
	}
}

func (f *Fallback) InterfaceUpdated(_ context.Context) {
	if !f.started.Load() {
		return
	}
	if f.pause != nil && (f.pause.IsDevicePaused() || f.pause.IsNetworkPaused()) {
		return
	}
	if run := f.probes.begin(f.ctx, true); run != nil {
		go f.runProbe(run, true, f.outbounds)
	}
}

// A destination can refuse a connection while the proxy is healthy.
// Recheck just that path against the configured URL before changing history.
func (f *Fallback) recheck(ob adapter.Outbound, network string, err error) {
	if E.IsClosedOrCanceled(err) || f.history == nil || f.closed.Load() {
		return
	}
	if tag := group.RealTag(ob, network); tag != ob.Tag() {
		leaf, ok := f.outbound.Outbound(tag)
		if !ok {
			return
		}
		ob = leaf
	}
	now := time.Now().Unix()
	previous := f.lastRecheck.Load()
	if now-previous < 5 || !f.lastRecheck.CompareAndSwap(previous, now) {
		return
	}
	if run := f.probes.begin(f.ctx, false); run != nil {
		go f.runProbe(run, true, []adapter.Outbound{ob})
	}
}

func (f *Fallback) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	f.touch()
	netName := N.NetworkName(network)
	var ob adapter.Outbound
	switch netName {
	case N.NetworkTCP:
		ob = f.selectedTCP.Load()
	case N.NetworkUDP:
		ob = f.selectedUDP.Load()
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	if ob == nil {
		ob, _ = f.selectPriority(netName)
	}
	if ob == nil {
		return nil, E.New("missing supported outbound")
	}
	conn, err := ob.DialContext(ctx, network, destination)
	if err == nil {
		return f.interruptGroup.NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
	}
	f.logger.ErrorContext(ctx, err)
	f.recheck(ob, netName, err)
	return nil, err
}

func (f *Fallback) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	f.touch()
	ob := f.selectedUDP.Load()
	if ob == nil {
		ob, _ = f.selectPriority(N.NetworkUDP)
	}
	if ob == nil {
		return nil, E.New("missing supported outbound")
	}
	conn, err := ob.ListenPacket(ctx, destination)
	if err == nil {
		return f.interruptGroup.NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
	}
	f.logger.ErrorContext(ctx, err)
	f.recheck(ob, N.NetworkUDP, err)
	return nil, err
}
