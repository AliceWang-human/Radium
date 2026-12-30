package coreruntime

import (
	"context"
	"errors"
	"github.com/hacrubin/hacbox/core-shared/probehttp"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func TestProbeStatusOK(t *testing.T) {
	for _, tc := range []struct {
		path   string
		status int
		want   bool
	}{
		{"/generate_204", 204, true},
		{"/gen_204", 204, true},
		{"/generate_204", 200, false},
		{"/generate_204", 302, false},
		{"/generate_204", 403, false},
		{"/generate_204", 503, false},
		{"/health", 200, true},
		{"/", 301, true},
		{"/", 503, false},
	} {
		if got := probehttp.StatusOK(tc.path, tc.status); got != tc.want {
			t.Errorf("ProbeStatusOK(%q, %d) = %v, want %v", tc.path, tc.status, got, tc.want)
		}
	}
}

type fakeOpenConnectEndpoint struct {
	adapter.OpenConnectEndpoint
	mu      sync.Mutex
	state   string
	updated chan struct{}
}

func (f *fakeOpenConnectEndpoint) Tag() string            { return "oc-1" }
func (f *fakeOpenConnectEndpoint) Type() string           { return "openconnect" }
func (f *fakeOpenConnectEndpoint) Network() []string      { return []string{"tcp"} }
func (f *fakeOpenConnectEndpoint) Dependencies() []string { return nil }
func (f *fakeOpenConnectEndpoint) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, nil
}
func (f *fakeOpenConnectEndpoint) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, nil
}
func (f *fakeOpenConnectEndpoint) OpenConnectStatus() adapter.OpenConnectStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return adapter.OpenConnectStatus{State: f.state}
}
func (f *fakeOpenConnectEndpoint) StatusUpdated() <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.updated
}
func (f *fakeOpenConnectEndpoint) setState(state string) {
	f.mu.Lock()
	f.state = state
	ch := f.updated
	f.updated = make(chan struct{})
	f.mu.Unlock()
	close(ch)
}

type fakeOutboundGroup struct {
	adapter.OutboundGroup
	tag      string
	selected adapter.Outbound
}

func (g *fakeOutboundGroup) Tag() string                       { return g.tag }
func (g *fakeOutboundGroup) Type() string                      { return "selector" }
func (g *fakeOutboundGroup) Network() []string                 { return []string{"tcp"} }
func (g *fakeOutboundGroup) Dependencies() []string            { return nil }
func (g *fakeOutboundGroup) All() []string                     { return nil }
func (g *fakeOutboundGroup) Selected(string) adapter.Outbound  { return g.selected }
func (g *fakeOutboundGroup) AttachConnection(io.Closer) func() { return func() {} }
func (g *fakeOutboundGroup) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, nil
}
func (g *fakeOutboundGroup) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, nil
}

func TestWaitForEndpointUnwrapsNestedGroups(t *testing.T) {
	ep := &fakeOpenConnectEndpoint{
		state:   adapter.OpenConnectStateConnecting,
		updated: make(chan struct{}),
	}
	inner := &fakeOutboundGroup{tag: "auto", selected: ep}
	outer := &fakeOutboundGroup{tag: "proxy", selected: inner}

	go func() {
		time.Sleep(25 * time.Millisecond)
		ep.setState(adapter.OpenConnectStateConnected)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := WaitForEndpoint(ctx, outer); err != nil {
		t.Fatalf("WaitForEndpoint failed through nested groups: %v", err)
	}

	// Cycle guard: cyclic groups must return nil immediately rather than looping forever.
	cycA := &fakeOutboundGroup{tag: "cyc-a"}
	cycB := &fakeOutboundGroup{tag: "cyc-b", selected: cycA}
	cycA.selected = cycB
	if err := WaitForEndpoint(ctx, cycA); err != nil {
		t.Fatalf("cyclic group returned unexpected error: %v", err)
	}
}

type fakeDetourOutbound struct {
	adapter.Outbound
	tag  string
	deps []string
}

func (o *fakeDetourOutbound) Tag() string            { return o.tag }
func (o *fakeDetourOutbound) Type() string           { return "socks" }
func (o *fakeDetourOutbound) Network() []string      { return []string{"tcp"} }
func (o *fakeDetourOutbound) Dependencies() []string { return o.deps }
func (o *fakeDetourOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, nil
}
func (o *fakeDetourOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, nil
}

type fakeEndpointMgr struct {
	adapter.EndpointManager
	eps map[string]adapter.Endpoint
}

func (m *fakeEndpointMgr) Get(tag string) (adapter.Endpoint, bool) {
	ep, ok := m.eps[tag]
	return ep, ok
}

type fakeOutboundMgr struct {
	adapter.OutboundManager
	obs map[string]adapter.Outbound
}

func (m *fakeOutboundMgr) Outbound(tag string) (adapter.Outbound, bool) {
	ob, ok := m.obs[tag]
	return ob, ok
}

func TestWaitForEndpointFollowsDetourDependencies(t *testing.T) {
	ep := &fakeOpenConnectEndpoint{
		state:   adapter.OpenConnectStateConnecting,
		updated: make(chan struct{}),
	}
	hop := &fakeDetourOutbound{tag: "exit-socks", deps: []string{"oc-1"}}
	em := &fakeEndpointMgr{eps: map[string]adapter.Endpoint{"oc-1": ep}}
	om := &fakeOutboundMgr{obs: map[string]adapter.Outbound{"exit-socks": hop}}

	go func() {
		time.Sleep(25 * time.Millisecond)
		ep.setState(adapter.OpenConnectStateConnected)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := WaitForEndpointWithManagers(ctx, hop, om, em); err != nil {
		t.Fatalf("WaitForEndpointWithManagers failed to wait on detour OpenConnect endpoint: %v", err)
	}
}

func TestWaitForEndpointDetourBlockingAndCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ep := &fakeOpenConnectEndpoint{state: adapter.OpenConnectStateConnecting, updated: make(chan struct{})}
		hop := &fakeDetourOutbound{tag: "exit", deps: []string{"office-select"}}
		group := &fakeOutboundGroup{tag: "office-select", selected: ep}
		om := &fakeOutboundMgr{obs: map[string]adapter.Outbound{"office-select": group}}
		em := &fakeEndpointMgr{eps: map[string]adapter.Endpoint{"oc-1": ep}}
		ctx := service.ContextWith[adapter.EndpointManager](t.Context(), em)
		ctx = service.ContextWith[adapter.OutboundManager](ctx, om)

		done := make(chan error, 1)
		go func() { done <- WaitForEndpoint(ctx, hop) }()
		synctest.Wait()
		if len(done) != 0 {
			t.Fatal("reported success before endpoint connected")
		}
		ep.setState(adapter.OpenConnectStateConnected)
		if err := <-done; err != nil {
			t.Fatal(err)
		}

		ep.setState(adapter.OpenConnectStateAuthPending)
		if err := WaitForEndpoint(ctx, hop); err == nil {
			t.Fatal("missed request for interactive auth")
		}

		ep.setState(adapter.OpenConnectStateConnecting)
		req, cancel := context.WithCancel(ctx)
		cancel()
		if err := WaitForEndpoint(req, hop); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel=%v, want context.Canceled", err)
		}
	})
}
