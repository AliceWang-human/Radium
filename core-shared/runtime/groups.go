package coreruntime

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hacrubin/hacbox/core-shared/outboundgroup"
	"github.com/hacrubin/hacbox/core-shared/topology"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-mux"
	"github.com/sagernet/sing-snell"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
)

// GroupSnapshot represents the live runtime state of a single sing-box outbound group
// (selector, urltest, or custom fallback).
type GroupSnapshot struct {
	Tag        string         `json:"tag"`
	Type       string         `json:"type"`
	Selected   string         `json:"selected"`
	Resolved   string         `json:"resolved"`
	Chain      []string       `json:"chain"`
	DelayMs    int            `json:"delayMs"`
	Selectable bool           `json:"selectable"`
	All        []string       `json:"all"`
	Delays     map[string]int `json:"delays,omitempty"`
}

// ReadMemoryUsageBytes reads HeapInuse + StackInuse via runtime/metrics without triggering
// the Stop-The-World pause incurred by runtime.ReadMemStats.
func ReadMemoryUsageBytes() int64 {
	samples := [3]metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"},
	}
	metrics.Read(samples[:])
	var total uint64
	for _, s := range samples {
		if s.Value.Kind() == metrics.KindUint64 {
			total += s.Value.Uint64()
		}
	}
	return int64(total)
}

// ResolveProxyDialer looks up preferredTag, falling back to "proxy" and then the default outbound.
func ResolveProxyDialer(instance *box.Box, preferredTag string) N.Dialer {
	if instance == nil {
		return nil
	}
	om := instance.Outbound()
	if om == nil {
		return nil
	}
	if tag := strings.TrimSpace(preferredTag); tag != "" {
		if ob, ok := om.Outbound(tag); ok && ob != nil {
			return ob
		}
	}
	if ob, ok := om.Outbound("proxy"); ok && ob != nil {
		return ob
	}
	if def := om.Default(); def != nil && !strings.EqualFold(def.Tag(), "direct") {
		return def
	}
	return nil
}

// IsDirectOutbound reports whether matchOutbound resolves to "direct" (even through nested groups).
func IsDirectOutbound(matchOutbound adapter.Outbound, network string) bool {
	_, direct := TrafficRoute(matchOutbound, network, 0)
	return direct
}

// TrafficRoute captures the leaf once when the flow is opened. A later selector
// change must not reattribute bytes already carried by an existing connection.
func TrafficRoute(outbound adapter.Outbound, network string, activeID int64) (int64, bool) {
	if outbound == nil {
		return 0, false
	}
	network = N.NetworkName(network)
	if network == "" {
		network = N.NetworkTCP
	}
	tag := group.RealTag(outbound, network)
	if strings.EqualFold(tag, "direct") {
		return 0, true
	}
	if tag == "proxy" && activeID > 0 {
		return activeID, false
	}
	if id, ok := topology.ParseProfileIDFromTag(tag); ok {
		return id, false
	}
	return 0, false
}

// AppTrafficKey keeps simultaneous connections from one app to different exits separate.
type AppTrafficKey struct {
	App       string
	ProfileID int64
}

// SelectOutbound switches a live selector group to targetTag with zero core restart.
func SelectOutbound(instance *box.Box, groupTag, targetTag string) error {
	if instance == nil {
		return errors.New("core is not running")
	}
	om := instance.Outbound()
	if om == nil {
		return errors.New("outbound manager unavailable")
	}
	ob, found := om.Outbound(groupTag)
	if !found || ob == nil {
		return fmt.Errorf("outbound group not found: %s", groupTag)
	}
	sel, ok := ob.(*group.Selector)
	if !ok {
		return fmt.Errorf("outbound %q (%s) is not manually selectable", groupTag, ob.Type())
	}
	if !sel.SelectOutbound(targetTag) {
		return fmt.Errorf("target %q not found in group %q", targetTag, groupTag)
	}
	return nil
}

// ApplySelections aligns live selector outbounds with persisted app selections right after Start,
// preventing stale cache.db entries from overriding choices changed while disconnected.
func ApplySelections(instance *box.Box, selections map[string]string) {
	if instance == nil || len(selections) == 0 {
		return
	}
	om := instance.Outbound()
	if om == nil {
		return
	}
	for gTag, targetTag := range selections {
		if strings.TrimSpace(gTag) == "" || strings.TrimSpace(targetTag) == "" {
			continue
		}
		if ob, ok := om.Outbound(gTag); ok {
			if sel, isSel := ob.(*group.Selector); isSel {
				_ = sel.SelectOutbound(targetTag)
			}
		}
	}
}

// SnapshotGroups returns live metadata and cached latency history for all outbound groups
// inside a running sing-box instance (works for both HacBox policy groups and raw sing-box JSON).
func SnapshotGroups(instance *box.Box, ctx context.Context) []GroupSnapshot {
	if instance == nil {
		return []GroupSnapshot{}
	}
	om := instance.Outbound()
	if om == nil {
		return []GroupSnapshot{}
	}
	var history *urltest.HistoryStorage
	if ctx != nil {
		history = service.PtrFromContext[urltest.HistoryStorage](ctx)
	}

	outbounds := om.Outbounds()
	result := make([]GroupSnapshot, 0)
	for _, ob := range outbounds {
		og, ok := ob.(adapter.OutboundGroup)
		if !ok {
			continue
		}
		_, isSel := ob.(*group.Selector)
		all := og.All()
		allCopy := make([]string, len(all))
		copy(allCopy, all)

		selectedTag := ""
		resolvedTag := ""
		chain := make([]string, 0, 4)
		visited := map[string]bool{og.Tag(): true}
		cur := og.Selected(N.NetworkTCP)
		if cur != nil {
			selectedTag = cur.Tag()
		}
		for cur != nil {
			t := cur.Tag()
			chain = append(chain, t)
			resolvedTag = t
			if visited[t] {
				break
			}
			visited[t] = true
			nextGroup, isNested := cur.(adapter.OutboundGroup)
			if !isNested {
				break
			}
			cur = nextGroup.Selected(N.NetworkTCP)
		}

		delayMs := -1
		delays := make(map[string]int, len(allCopy))
		if history != nil {
			if resolvedTag != "" {
				if h := history.LoadURLTestHistory(resolvedTag); h != nil {
					delayMs = int(h.Delay)
				}
			}
			for _, memberTag := range allCopy {
				lookupTag := memberTag
				if mOb, loaded := om.Outbound(memberTag); loaded && mOb != nil {
					if _, isNested := mOb.(adapter.OutboundGroup); isNested {
						lookupTag = group.RealTag(mOb, N.NetworkTCP)
					}
				}
				if h := history.LoadURLTestHistory(lookupTag); h != nil {
					delays[memberTag] = int(h.Delay)
				}
			}
		}

		result = append(result, GroupSnapshot{
			Tag:        og.Tag(),
			Type:       og.Type(),
			Selected:   selectedTag,
			Resolved:   resolvedTag,
			Chain:      chain,
			DelayMs:    delayMs,
			Selectable: isSel,
			All:        allCopy,
			Delays:     delays,
		})
	}
	return result
}

func refreshAutoGroups(om adapter.OutboundManager, history *urltest.HistoryStorage) {
	if om != nil {
		seen := make(map[string]bool)
		for _, allOb := range om.Outbounds() {
			if allOb == nil || seen[allOb.Tag()] {
				continue
			}
			if ug, isAuto := allOb.(adapter.URLTestGroup); isAuto {
				seen[allOb.Tag()] = true
				ug.PerformUpdateCheck()
			}
		}
	}
	if history != nil {
		history.NotifyUpdated()
	}
}

// ProbeStatusOK checks the response promised by connectivity-check URLs.
// Other targets are user-defined latency probes and may intentionally redirect.
func ProbeStatusOK(path string, status int) bool {
	switch path {
	case "/generate_204", "/gen_204":
		return status == http.StatusNoContent
	default:
		return status >= 200 && status < 400
	}
}

func probeDialerBounded(parentCtx context.Context, boxCtx context.Context, testURL string, dialer N.Dialer, timeout time.Duration) (uint16, error) {
	probeCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()
	type res struct {
		delay uint16
		err   error
	}
	ch := make(chan res, 1)
	go func() {
		d, err := compactURLTest(probeCtx, boxCtx, testURL, dialer)
		ch <- res{delay: d, err: err}
	}()
	select {
	case r := <-ch:
		return r.delay, r.err
	case <-probeCtx.Done():
		return 0, probeCtx.Err()
	}
}

// WaitForEndpoint waits for OpenConnect's asynchronous login before a cold-start probe.
// It unwraps nested policy groups and, when managers are available in ctx, also follows detour dependencies.
func WaitForEndpoint(ctx context.Context, dialer N.Dialer) error {
	return WaitForEndpointWithManagers(
		ctx,
		dialer,
		service.FromContext[adapter.OutboundManager](ctx),
		service.FromContext[adapter.EndpointManager](ctx),
	)
}

// WaitForEndpointWithManagers waits for any OpenConnect endpoint reached directly,
// through nested policy groups, or via outbound detour dependencies.
func WaitForEndpointWithManagers(
	ctx context.Context,
	dialer N.Dialer,
	om adapter.OutboundManager,
	em adapter.EndpointManager,
) error {
	endpoints := collectOpenConnectEndpoints(dialer, om, em)
	for _, ep := range endpoints {
		if err := waitSingleOpenConnect(ctx, ep); err != nil {
			return err
		}
	}
	return nil
}

func waitSingleOpenConnect(ctx context.Context, ep adapter.OpenConnectEndpoint) error {
	for {
		updated := ep.StatusUpdated()
		status := ep.OpenConnectStatus()
		switch status.State {
		case adapter.OpenConnectStateConnected:
			return nil
		case adapter.OpenConnectStateAuthPending:
			return errors.New("OpenConnect requires interactive authentication")
		case adapter.OpenConnectStateError:
			return errors.New("OpenConnect login failed")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-updated:
		}
	}
}

func collectOpenConnectEndpoints(
	dialer N.Dialer,
	om adapter.OutboundManager,
	em adapter.EndpointManager,
) []adapter.OpenConnectEndpoint {
	if dialer == nil {
		return nil
	}
	visited := make(map[string]struct{})
	seenPtr := make(map[any]struct{})
	queue := []N.Dialer{dialer}
	var endpoints []adapter.OpenConnectEndpoint
	enqueue := func(d N.Dialer) {
		if d == nil {
			return
		}
		if ob, ok := d.(adapter.Outbound); ok {
			if tag := ob.Tag(); tag != "" {
				if _, seen := visited[tag]; seen {
					return
				}
				visited[tag] = struct{}{}
			}
		} else {
			if _, seen := seenPtr[d]; seen {
				return
			}
			seenPtr[d] = struct{}{}
		}
		queue = append(queue, d)
	}
	if ob, ok := dialer.(adapter.Outbound); ok {
		if tag := ob.Tag(); tag != "" {
			visited[tag] = struct{}{}
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if ep, ok := cur.(adapter.OpenConnectEndpoint); ok {
			endpoints = append(endpoints, ep)
		}
		if group, ok := cur.(adapter.OutboundGroup); ok {
			enqueue(group.Selected(N.NetworkTCP))
			continue
		}
		if ob, ok := cur.(adapter.Outbound); ok {
			for _, depTag := range ob.Dependencies() {
				if depTag == "" {
					continue
				}
				if _, seen := visited[depTag]; seen {
					continue
				}
				if em != nil {
					if ep, found := em.Get(depTag); found && ep != nil {
						enqueue(ep)
						continue
					}
				}
				if om != nil {
					if nextOb, found := om.Outbound(depTag); found && nextOb != nil {
						enqueue(nextOb)
					}
				}
			}
		}
	}
	return endpoints
}

// compactURLTest performs a single-packet-ClientHello URLTest probe (classic X25519/P-256/P-384
// curves instead of Go 1.24+ X25519MLKEM768 ~1750B ClientHello that exceeds 1460B TCP MSS and
// stalls on PMTU/NAT/middlebox-constrained Wi-Fi or cellular paths).
func compactURLTest(ctx context.Context, boxCtx context.Context, rawURL string, dialer N.Dialer) (uint16, error) {
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return 0, err
	}
	if parsedURL.Scheme == "" {
		parsedURL.Scheme = "http"
		rawURL = parsedURL.String()
	}
	if parsedURL.Hostname() == "" || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
		return 0, errors.New("invalid HTTP probe URL")
	}
	tlsCtx := boxCtx
	if tlsCtx == nil {
		tlsCtx = ctx
	}
	if err := WaitForEndpointWithManagers(ctx, dialer,
		service.FromContext[adapter.OutboundManager](tlsCtx),
		service.FromContext[adapter.EndpointManager](tlsCtx),
	); err != nil {
		return 0, err
	}
	port := parsedURL.Port()
	if port == "" {
		port = "80"
		if parsedURL.Scheme == "https" {
			port = "443"
		}
	}
	target := M.ParseSocksaddrHostPortStr(parsedURL.Hostname(), port)
	// Match sing-box URLTest timing for live nodes. A multiplexed outbound
	// needs a warm session, and a lazy handshake starts at the first write.
	probe := func(ctx context.Context, method string) (int, time.Duration, error) {
		req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
		if err != nil {
			return 0, 0, err
		}
		start := time.Now()
		conn, err := dialer.DialContext(ctx, N.NetworkTCP, target)
		if err != nil {
			return 0, 0, err
		}
		defer conn.Close()
		if N.NeedHandshakeForWrite(conn) {
			start = time.Now()
		}
		tr := &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return conn, nil
			},
			TLSClientConfig: &tls.Config{
				Time:             ntp.TimeFuncFromContext(tlsCtx),
				RootCAs:          adapter.RootPoolFromContext(tlsCtx),
				CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
			},
			DisableKeepAlives:     true,
			DisableCompression:    true,
			ForceAttemptHTTP2:     false,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 6 * time.Second,
		}
		defer tr.CloseIdleConnections()

		client := &http.Client{
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		resp, err := client.Do(req)
		elapsed := time.Since(start)
		if err != nil {
			return 0, 0, err
		}
		_ = resp.Body.Close()
		return resp.StatusCode, elapsed, nil
	}
	if ob, ok := common.Cast[adapter.OutboundWithMultiplex](dialer); ok && ob.MultiplexEnabled() {
		warm := adapter.ContextWithKeepSession(ctx)
		warm = mux.ContextWithKeepSession(warm)
		warm = withQUICProbeSession(warm)
		warm = snell.ContextWithKeepSession(warm)
		if _, _, err := probe(warm, http.MethodHead); err != nil {
			return 0, err
		}
	}
	status, elapsed, err := probe(ctx, http.MethodHead)
	if err == nil && (status == http.StatusMethodNotAllowed || status == http.StatusNotImplemented) {
		status, elapsed, err = probe(ctx, http.MethodGet)
	}
	if err != nil {
		return 0, err
	}
	if !ProbeStatusOK(parsedURL.Path, status) {
		return 0, fmt.Errorf("HTTP response: unexpected status %d", status)
	}
	return uint16(min(max(elapsed.Milliseconds(), 1), 65535)), nil
}

// SetOutboundDelay synchronizes an externally measured latency (e.g. standalone single-node or
// batch URLTest) into the live sing-box HistoryStorage so policy-group UI snapshots never shadow
// fresh single-node test results with stale history values.
func SetOutboundDelay(boxCtx context.Context, instance *box.Box, outboundTag string, delayMs int) {
	if boxCtx == nil || instance == nil {
		return
	}
	tag := strings.TrimSpace(outboundTag)
	if tag == "" {
		return
	}
	history := service.PtrFromContext[urltest.HistoryStorage](boxCtx)
	if history == nil {
		return
	}
	if delayMs > 0 {
		d := delayMs
		if d > 65535 {
			d = 65535
		}
		history.StoreURLTestHistory(tag, &adapter.URLTestHistory{
			Time:  time.Now(),
			Delay: uint16(d),
		})
	} else {
		history.DeleteURLTestHistory(tag)
	}
	refreshAutoGroups(instance.Outbound(), history)
}

// TestSingleOutbound probes a single live compiled outbound/endpoint directly without spawning a
// temporary sing-box instance, updates HistoryStorage immediately, and refreshes auto groups.
// Returns (delayMs, found, err) where found==false means the caller should fall back to standalone UrlTest.
func TestSingleOutbound(
	parentCtx context.Context,
	boxCtx context.Context,
	instance *box.Box,
	outboundTag string,
	testURL string,
	timeoutMs int,
) (int, bool, error) {
	if instance == nil || instance.Outbound() == nil {
		return 0, false, errors.New("core is not running")
	}
	tag := strings.TrimSpace(outboundTag)
	if tag == "" {
		return 0, false, errors.New("empty outbound tag")
	}
	var dialer N.Dialer
	if ob, loaded := instance.Outbound().Outbound(tag); loaded && ob != nil {
		dialer = ob
	} else if instance.Endpoint() != nil {
		if ep, loaded := instance.Endpoint().Get(tag); loaded && ep != nil {
			if d, ok := ep.(N.Dialer); ok {
				dialer = d
			}
		}
	}
	if dialer == nil {
		return 0, false, nil
	}
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	if strings.TrimSpace(testURL) == "" {
		testURL = "https://www.google.com/generate_204"
	}
	delay, err := probeDialerBounded(parentCtx, boxCtx, testURL, dialer, time.Duration(timeoutMs)*time.Millisecond)
	ms := 0
	if err == nil && delay > 0 {
		ms = int(delay)
	}
	if parentCtx.Value(deferHistoryKey{}) == nil {
		SetOutboundDelay(boxCtx, instance, tag, ms)
	}
	if err != nil {
		return 0, true, err
	}
	return ms, true, nil
}

// RPCs may need to verify probe ownership before publishing history.
type deferHistoryKey struct{}

func WithDeferredHistory(ctx context.Context) context.Context {
	return context.WithValue(ctx, deferHistoryKey{}, true)
}

type groupProbeURLsKey struct{}

// WithGroupProbeURLs captures the effective URLs after config overrides. The
// Clash API tests automatic groups against their own URL, even inside selectors.
func WithGroupProbeURLs(ctx context.Context, opts option.Options) context.Context {
	urls := make(map[string]string)
	for _, ob := range opts.Outbounds {
		var link string
		switch options := ob.Options.(type) {
		case *option.URLTestOutboundOptions:
			link = options.URL
		case *outboundgroup.FallbackOutboundOptions:
			link = options.URL
		default:
			continue
		}
		if link = strings.TrimSpace(link); link == "" {
			link = "https://www.gstatic.com/generate_204"
		}
		urls[ob.Tag] = link
	}
	return context.WithValue(ctx, groupProbeURLsKey{}, urls)
}

// TestGroup probes all non-builtin candidates of groupTag through the live running instance,
// updates sing-box's shared HistoryStorage, triggers PerformUpdateCheck on urltest/fallback
// groups, and returns tag -> delayMs (0 = failed/timeout).
func TestGroup(
	parentCtx context.Context,
	boxCtx context.Context,
	instance *box.Box,
	groupTag string,
	testURL string,
	timeoutMs int,
) (map[string]int, error) {
	return TestGroupWithOptions(parentCtx, boxCtx, instance, groupTag, testURL, timeoutMs, 24, nil)
}

// TestGroupWithOptions probes all unique leaf outbounds reachable from groupTag concurrently,
// updating HistoryStorage and invoking onResult incrementally as each node finishes so UIs
// render fresh latencies immediately instead of blocking on the slowest timed-out node.
func TestGroupWithOptions(
	parentCtx context.Context,
	boxCtx context.Context,
	instance *box.Box,
	groupTag string,
	testURL string,
	timeoutMs int,
	concurrency int,
	onResult func(tag string, delayMs int),
) (map[string]int, error) {
	if instance == nil {
		return nil, errors.New("core is not running")
	}
	om := instance.Outbound()
	if om == nil {
		return nil, errors.New("outbound manager unavailable")
	}
	ob, found := om.Outbound(groupTag)
	if !found || ob == nil {
		return nil, fmt.Errorf("outbound group not found: %s", groupTag)
	}
	og, ok := ob.(adapter.OutboundGroup)
	if !ok {
		return nil, fmt.Errorf("outbound %q is not a group", groupTag)
	}
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	if timeoutMs < 1000 {
		timeoutMs = 1000
	}
	// Live probes share the user's connection. Match sing-box's ten-probe
	// ceiling and respect smaller configured batches on constrained links.
	if concurrency <= 0 || concurrency > 10 {
		concurrency = 10
	}
	if strings.TrimSpace(testURL) == "" {
		testURL = "https://www.google.com/generate_204"
	}

	var history *urltest.HistoryStorage
	var groupURLs map[string]string
	if boxCtx != nil {
		history = service.PtrFromContext[urltest.HistoryStorage](boxCtx)
		groupURLs, _ = boxCtx.Value(groupProbeURLsKey{}).(map[string]string)
	}

	// Collect unique leaf outbounds & WireGuard endpoints reachable from this group (skipping direct/block)
	type probeLeaf struct {
		tag    string
		url    string
		dialer N.Dialer
	}
	leaves := make([]probeLeaf, 0)
	seen := make(map[string]bool)
	em := instance.Endpoint()
	var collect func(g adapter.OutboundGroup, link string)
	collect = func(g adapter.OutboundGroup, link string) {
		if seen["g:"+g.Tag()] {
			return
		}
		seen["g:"+g.Tag()] = true
		if configured := groupURLs[g.Tag()]; configured != "" {
			link = configured
		}
		for _, memberTag := range g.All() {
			if strings.EqualFold(memberTag, "direct") || strings.EqualFold(memberTag, "block") {
				continue
			}
			if mOb, loaded := om.Outbound(memberTag); loaded && mOb != nil {
				if sub, isGroup := mOb.(adapter.OutboundGroup); isGroup {
					collect(sub, link)
					continue
				}
				if !seen["o:"+memberTag] {
					seen["o:"+memberTag] = true
					leaves = append(leaves, probeLeaf{tag: mOb.Tag(), url: link, dialer: mOb})
				}
				continue
			}
			if em != nil && !seen["o:"+memberTag] {
				if ep, loaded := em.Get(memberTag); loaded && ep != nil {
					if d, ok := ep.(N.Dialer); ok {
						seen["o:"+memberTag] = true
						leaves = append(leaves, probeLeaf{tag: memberTag, url: link, dialer: d})
					}
				}
			}
		}
	}
	collect(og, testURL)

	results := make(map[string]int, len(leaves))
	var mu sync.Mutex

	if concurrency > len(leaves) && len(leaves) > 0 {
		concurrency = len(leaves)
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	perTimeout := time.Duration(timeoutMs) * time.Millisecond

	for _, leaf := range leaves {
		leaf := leaf
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-parentCtx.Done():
				return
			}
			delay, err := probeDialerBounded(parentCtx, boxCtx, leaf.url, leaf.dialer, perTimeout)
			ms := 0
			if err == nil && delay > 0 {
				ms = int(delay)
			}
			if history != nil && parentCtx.Value(deferHistoryKey{}) == nil {
				if ms > 0 {
					history.StoreURLTestHistory(leaf.tag, &adapter.URLTestHistory{
						Time:  time.Now(),
						Delay: uint16(ms),
					})
				} else {
					history.DeleteURLTestHistory(leaf.tag)
				}
			}
			mu.Lock()
			results[leaf.tag] = ms
			mu.Unlock()
			if onResult != nil && parentCtx.Err() == nil {
				onResult(leaf.tag, ms)
			}
		}()
	}
	wg.Wait()

	refreshAutoGroups(om, history)

	// Fill resolved delays for direct child group references inside groupTag
	for _, memberTag := range og.All() {
		if _, exists := results[memberTag]; exists {
			continue
		}
		if mOb, loaded := om.Outbound(memberTag); loaded && mOb != nil {
			if _, isGroup := mOb.(adapter.OutboundGroup); isGroup && history != nil {
				realTag := group.RealTag(mOb, N.NetworkTCP)
				if h := history.LoadURLTestHistory(realTag); h != nil {
					results[memberTag] = int(h.Delay)
				} else {
					results[memberTag] = 0
				}
			}
		}
	}

	return results, nil
}

// IsOutboundDirect reports whether the named outbound (or primary fallback) currently resolves to "direct".
func IsOutboundDirect(instance *box.Box, outboundTag string) bool {
	if instance == nil || instance.Outbound() == nil {
		return true
	}
	om := instance.Outbound()
	tag := strings.TrimSpace(outboundTag)
	if tag != "" {
		if ob, ok := om.Outbound(tag); ok && ob != nil {
			return IsDirectOutbound(ob, N.NetworkTCP)
		}
	}
	if ob, ok := om.Outbound("proxy"); ok && ob != nil {
		return IsDirectOutbound(ob, N.NetworkTCP)
	}
	if def := om.Default(); def != nil {
		return IsDirectOutbound(def, N.NetworkTCP)
	}
	return true
}

// HttpGetViaOutbound performs a bounded HTTP GET directly through the specified sing-box outbound/group tag
// so egress IP probes report the exact exit IP of the target policy group on both Android and Desktop.
func HttpGetViaOutbound(parentCtx context.Context, instance *box.Box, outboundTag, rawURL string, timeoutMs int) (string, error) {
	if instance == nil {
		return "", errors.New("core is not running")
	}
	dialer := ResolveProxyDialer(instance, outboundTag)
	if dialer == nil {
		return "", fmt.Errorf("outbound not found: %s", outboundTag)
	}
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	ctx, cancel := context.WithTimeout(parentCtx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port, err := strconv.Atoi(portStr)
			if err != nil || port <= 0 || port > 65535 {
				return nil, fmt.Errorf("invalid port: %s", portStr)
			}
			if err := WaitForEndpointWithManagers(dialCtx, dialer, instance.Outbound(), instance.Endpoint()); err != nil {
				return nil, err
			}
			return dialer.DialContext(dialCtx, N.NetworkTCP, M.ParseSocksaddrHostPort(host, uint16(port)))
		},
	}
	defer tr.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "HacBox/1.0")
	req.Header.Set("Accept", "application/json")

	client := &http.Client{Transport: tr}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", err
	}
	return string(body), nil
}
