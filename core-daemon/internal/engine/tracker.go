package engine

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	coreruntime "github.com/hacrubin/hacbox/core-shared/runtime"
	"github.com/sagernet/sing-box/adapter"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.ConnectionTracker = (*TrafficTracker)(nil)

type trackedConnection struct {
	profileID   int64
	id          string
	network     string
	source      string
	destination string
	domain      string
	protocol    string
	outbound    string
	isDirect    bool
	rule        string
	process     string
	processName string
	startTimeMs int64
	upload      *atomic.Int64
	download    *atomic.Int64
	drainedUp   atomic.Int64
	drainedDown atomic.Int64
	closer      io.Closer
}

type TrafficTracker struct {
	activeProfileID    int64
	mu                 sync.RWMutex
	stopping           bool
	active             map[string]*trackedConnection
	pendingApp         map[coreruntime.AppTrafficKey]*model.AppTrafficDelta
	pendingDomain      map[string]*model.DomainTrafficDelta
	closedProxyUpload  atomic.Int64
	closedProxyDown    atomic.Int64
	closedDirectUpload atomic.Int64
	closedDirectDown   atomic.Int64
}

func NewTrafficTracker() *TrafficTracker {
	return &TrafficTracker{
		active:        make(map[string]*trackedConnection),
		pendingApp:    make(map[coreruntime.AppTrafficKey]*model.AppTrafficDelta),
		pendingDomain: make(map[string]*model.DomainTrafficDelta),
	}
}

func normalizeRootDomain(raw string) string {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if host == "" || strings.ContainsAny(host, ":/\\ ") {
		return ""
	}
	if net.ParseIP(host) != nil {
		return ""
	}
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return ""
	}
	for _, p := range parts {
		if p == "" {
			return ""
		}
	}
	if len(parts) >= 3 {
		last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
		switch last2 {
		case "co.uk", "org.uk", "ac.uk", "gov.uk",
			"co.jp", "ne.jp", "or.jp", "ac.jp",
			"com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
			"com.hk", "com.tw", "com.au", "co.kr", "com.sg", "com.br", "co.in":
			return parts[len(parts)-3] + "." + last2
		}
	}
	return parts[len(parts)-2] + "." + parts[len(parts)-1]
}

func (t *TrafficTracker) buildEntry(
	metadata adapter.InboundContext,
	matchedRule adapter.Rule,
	matchOutbound adapter.Outbound,
	up, down *atomic.Int64,
	closer io.Closer,
) *trackedConnection {
	entry := t.newEntry(metadata, matchedRule, matchOutbound, up, down, closer)
	if !t.addEntry(entry) && closer != nil {
		_ = closer.Close()
	}
	return entry
}

func (t *TrafficTracker) newEntry(
	metadata adapter.InboundContext,
	matchedRule adapter.Rule,
	matchOutbound adapter.Outbound,
	up, down *atomic.Int64,
	closer io.Closer,
) *trackedConnection {
	id, _ := uuid.NewV4()
	profileID, direct := coreruntime.TrafficRoute(matchOutbound, metadata.Network, t.activeProfileID)
	outboundTag := ""
	if matchOutbound != nil {
		outboundTag = matchOutbound.Tag()
	}
	ruleStr := "final"
	if matchedRule != nil {
		ruleStr = matchedRule.String()
	}
	domain := metadata.Domain
	if domain == "" && metadata.Destination.IsFqdn() {
		domain = metadata.Destination.Fqdn
	}
	processPath := ""
	processName := ""
	if metadata.ProcessInfo != nil && metadata.ProcessInfo.ProcessPath != "" {
		processPath = metadata.ProcessInfo.ProcessPath
		processName = filepath.Base(processPath)
	}
	entry := &trackedConnection{
		id:          id.String(),
		network:     metadata.Network,
		source:      metadata.Source.String(),
		destination: metadata.Destination.String(),
		domain:      domain,
		protocol:    metadata.Protocol,
		outbound:    outboundTag,
		isDirect:    direct,
		profileID:   profileID,
		rule:        ruleStr,
		process:     processPath,
		processName: processName,
		startTimeMs: time.Now().UnixMilli(),
		upload:      up,
		download:    down,
		closer:      closer,
	}
	return entry
}

func (t *TrafficTracker) addEntry(entry *trackedConnection) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopping {
		return false
	}
	t.active[entry.id] = entry
	return true
}

// Preserve the selector tag for display, but use the resolved route captured
// when the connection opened, even if the group has since switched nodes.
func (entry *trackedConnection) directRoute() bool {
	return entry.isDirect || isDirectOutbound(entry.outbound)
}

func isDirectOutbound(tag string) bool {
	return strings.EqualFold(tag, "direct")
}

func (t *TrafficTracker) recordEntryDeltaLocked(entry *trackedConnection) {
	curUp := entry.upload.Load()
	curDown := entry.download.Load()
	prevUp := entry.drainedUp.Swap(curUp)
	prevDown := entry.drainedDown.Swap(curDown)
	upDelta := curUp - prevUp
	downDelta := curDown - prevDown
	if upDelta < 0 {
		upDelta = 0
	}
	if downDelta < 0 {
		downDelta = 0
	}
	if upDelta == 0 && downDelta == 0 {
		return
	}
	key := strings.TrimSpace(entry.processName)
	if key == "" && entry.process != "" {
		key = filepath.Base(entry.process)
	}
	appKey := coreruntime.AppTrafficKey{App: key, ProfileID: entry.profileID}
	bucket, ok := t.pendingApp[appKey]
	if !ok {
		bucket = &model.AppTrafficDelta{
			ProfileID:   entry.profileID,
			App:         key,
			ProcessPath: entry.process,
		}
		t.pendingApp[appKey] = bucket
	} else if bucket.ProcessPath == "" && entry.process != "" {
		bucket.ProcessPath = entry.process
	}
	if entry.directRoute() {
		bucket.DirectUp += upDelta
		bucket.DirectDown += downDelta
	} else {
		bucket.ProxyUp += upDelta
		bucket.ProxyDown += downDelta
	}
	if rootDom := normalizeRootDomain(entry.domain); rootDom != "" {
		db, ok := t.pendingDomain[rootDom]
		if !ok {
			db = &model.DomainTrafficDelta{Domain: rootDom}
			t.pendingDomain[rootDom] = db
		}
		if entry.directRoute() {
			db.DirectUp += upDelta
			db.DirectDown += downDelta
		} else {
			db.ProxyUp += upDelta
			db.ProxyDown += downDelta
		}
	}
}

// DrainTrafficDeltas records every active connection's delta once and
// returns both pending maps. Prefer this over calling DrainAppTrafficDeltas
// and DrainDomainTrafficDeltas back to back: recordEntryDeltaLocked feeds
// both maps from one drainedUp/drainedDown swap, so the second of the pair
// always re-scanned all active connections only to find zero new deltas,
// holding the tracker lock against connection setup/teardown under churn.
// It also removes the fragile pairing requirement: draining only one of
// the single-map variants lets the other pending map grow without bound.
func (t *TrafficTracker) DrainTrafficDeltas() ([]model.AppTrafficDelta, []model.DomainTrafficDelta) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, entry := range t.active {
		t.recordEntryDeltaLocked(entry)
	}
	return t.takePendingAppLocked(), t.takePendingDomainLocked()
}

func (t *TrafficTracker) takePendingAppLocked() []model.AppTrafficDelta {
	if len(t.pendingApp) == 0 {
		return nil
	}
	out := make([]model.AppTrafficDelta, 0, len(t.pendingApp))
	for _, d := range t.pendingApp {
		if d.ProxyUp > 0 || d.ProxyDown > 0 || d.DirectUp > 0 || d.DirectDown > 0 {
			out = append(out, *d)
		}
	}
	t.pendingApp = make(map[coreruntime.AppTrafficKey]*model.AppTrafficDelta)
	return out
}

func (t *TrafficTracker) takePendingDomainLocked() []model.DomainTrafficDelta {
	if len(t.pendingDomain) == 0 {
		return nil
	}
	out := make([]model.DomainTrafficDelta, 0, len(t.pendingDomain))
	for _, d := range t.pendingDomain {
		if d.ProxyUp > 0 || d.ProxyDown > 0 || d.DirectUp > 0 || d.DirectDown > 0 {
			out = append(out, *d)
		}
	}
	t.pendingDomain = make(map[string]*model.DomainTrafficDelta)
	return out
}

// DrainDomainTrafficDeltas drains only the domain map. Callers that also
// need app deltas must use DrainTrafficDeltas instead of pairing the two
// single-map drains (see its comment).
func (t *TrafficTracker) DrainDomainTrafficDeltas() []model.DomainTrafficDelta {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, entry := range t.active {
		t.recordEntryDeltaLocked(entry)
	}
	return t.takePendingDomainLocked()
}

// DrainAppTrafficDeltas drains only the app map. See DrainTrafficDeltas.
func (t *TrafficTracker) DrainAppTrafficDeltas() []model.AppTrafficDelta {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, entry := range t.active {
		t.recordEntryDeltaLocked(entry)
	}
	return t.takePendingAppLocked()
}

func (t *TrafficTracker) removeEntry(entry *trackedConnection) {
	t.mu.Lock()
	_, existed := t.active[entry.id]
	if existed {
		t.recordEntryDeltaLocked(entry)
		delete(t.active, entry.id)
	}
	t.mu.Unlock()
	if existed {
		up := entry.upload.Load()
		down := entry.download.Load()
		if entry.directRoute() {
			t.closedDirectUpload.Add(up)
			t.closedDirectDown.Add(down)
		} else {
			t.closedProxyUpload.Add(up)
			t.closedProxyDown.Add(down)
		}
	}
}

func (t *TrafficTracker) RoutedConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) net.Conn {
	up := new(atomic.Int64)
	down := new(atomic.Int64)
	counter := bufio.NewInt64CounterConn(conn, []*atomic.Int64{up}, []*atomic.Int64{down})
	wrapped := &trackedConn{
		ExtendedConn: counter,
		tracker:      t,
	}
	wrapped.entry = t.buildEntry(metadata, matchedRule, matchOutbound, up, down, counter)
	return wrapped
}

func (t *TrafficTracker) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) N.PacketConn {
	up := new(atomic.Int64)
	down := new(atomic.Int64)
	counter := bufio.NewInt64CounterPacketConn(conn, []*atomic.Int64{up}, nil, []*atomic.Int64{down}, nil)
	wrapped := &trackedPacketConn{
		PacketConn: counter,
		tracker:    t,
	}
	wrapped.entry = t.buildEntry(metadata, matchedRule, matchOutbound, up, down, counter)
	return wrapped
}

func (t *TrafficTracker) RoutedFlow(ctx context.Context, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) tun.FlowTracker {
	up := new(atomic.Int64)
	down := new(atomic.Int64)
	flow := &trackedFlow{tracker: t}
	flow.entry = t.newEntry(metadata, matchedRule, matchOutbound, up, down, flow)
	return flow
}

func (t *TrafficTracker) TotalsSplit() (proxyUp, proxyDown, directUp, directDown int64) {
	proxyUp = t.closedProxyUpload.Load()
	proxyDown = t.closedProxyDown.Load()
	directUp = t.closedDirectUpload.Load()
	directDown = t.closedDirectDown.Load()
	t.mu.RLock()
	for _, entry := range t.active {
		if entry.directRoute() {
			directUp += entry.upload.Load()
			directDown += entry.download.Load()
		} else {
			proxyUp += entry.upload.Load()
			proxyDown += entry.download.Load()
		}
	}
	t.mu.RUnlock()
	return proxyUp, proxyDown, directUp, directDown
}

func (t *TrafficTracker) Count() int {
	t.mu.RLock()
	n := len(t.active)
	t.mu.RUnlock()
	return n
}

func (t *TrafficTracker) Connections() []model.ActiveConnection {
	t.mu.RLock()
	list := make([]model.ActiveConnection, 0, len(t.active))
	for _, entry := range t.active {
		list = append(list, model.ActiveConnection{
			ID:          entry.id,
			Network:     entry.network,
			Source:      entry.source,
			Destination: entry.destination,
			Domain:      entry.domain,
			Protocol:    entry.protocol,
			Outbound:    entry.outbound,
			Direct:      entry.directRoute(),
			Rule:        entry.rule,
			Process:     entry.process,
			ProcessName: entry.processName,
			StartTimeMs: entry.startTimeMs,
			Upload:      entry.upload.Load(),
			Download:    entry.download.Load(),
		})
	}
	t.mu.RUnlock()
	sort.Slice(list, func(i, j int) bool {
		return list[i].StartTimeMs > list[j].StartTimeMs
	})
	return list
}

func (t *TrafficTracker) CloseByID(id string) bool {
	t.mu.RLock()
	entry, ok := t.active[id]
	t.mu.RUnlock()
	if !ok {
		return false
	}
	if entry.closer != nil {
		_ = entry.closer.Close()
	}
	t.removeEntry(entry)
	return true
}

// Only engine shutdown permanently seals a tracker. Ordinary "close all"
// leaves the running listener free to accept subsequent connections.
func (t *TrafficTracker) shutdown() {
	t.mu.Lock()
	t.stopping = true
	t.mu.Unlock()
	t.CloseAll()
}

func (t *TrafficTracker) CloseAll() {
	t.mu.RLock()
	entries := make([]*trackedConnection, 0, len(t.active))
	for _, entry := range t.active {
		entries = append(entries, entry)
	}
	t.mu.RUnlock()
	for _, entry := range entries {
		if entry.closer != nil {
			_ = entry.closer.Close()
		}
		t.removeEntry(entry)
	}
}

type trackedConn struct {
	N.ExtendedConn
	tracker *TrafficTracker
	entry   *trackedConnection
	once    sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() { c.tracker.removeEntry(c.entry) })
	return c.ExtendedConn.Close()
}

func (c *trackedConn) Upstream() any           { return c.ExtendedConn }
func (c *trackedConn) ReaderReplaceable() bool { return true }
func (c *trackedConn) WriterReplaceable() bool { return true }

type trackedPacketConn struct {
	N.PacketConn
	tracker *TrafficTracker
	entry   *trackedConnection
	once    sync.Once
}

func (c *trackedPacketConn) Close() error {
	c.once.Do(func() { c.tracker.removeEntry(c.entry) })
	return c.PacketConn.Close()
}

func (c *trackedPacketConn) Upstream() any           { return c.PacketConn }
func (c *trackedPacketConn) ReaderReplaceable() bool { return true }
func (c *trackedPacketConn) WriterReplaceable() bool { return true }

type trackedFlow struct {
	tracker  *TrafficTracker
	entry    *trackedConnection
	mu       sync.Mutex
	handle   tun.FlowHandle
	attached bool
	closed   bool
}

func (f *trackedFlow) AttachFlow(handle tun.FlowHandle) {
	f.mu.Lock()
	if f.closed || f.attached {
		f.mu.Unlock()
		return
	}
	f.handle = handle
	f.attached = true
	accepted := f.tracker.addEntry(f.entry)
	f.mu.Unlock()
	if !accepted {
		_ = f.Close()
	}
}
func (f *trackedFlow) CountForward(n int) { f.entry.upload.Add(int64(n)) }
func (f *trackedFlow) CountReverse(n int) { f.entry.download.Add(int64(n)) }
func (f *trackedFlow) FlowEstablished()   {}
func (f *trackedFlow) CloseFlow(tun.FlowCloseReason) {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}
	wasAttached := f.attached
	f.closed = true
	f.mu.Unlock()
	if wasAttached {
		f.tracker.removeEntry(f.entry)
	}
}
func (f *trackedFlow) Close() error {
	f.mu.Lock()
	handle := f.handle
	alreadyClosed := f.closed
	wasAttached := f.attached
	f.closed = true
	f.mu.Unlock()
	if !alreadyClosed && handle != nil {
		handle.CloseFlow()
	}
	if !alreadyClosed && wasAttached {
		f.tracker.removeEntry(f.entry)
	}
	return nil
}
