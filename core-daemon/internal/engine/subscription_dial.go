package engine

import (
	"context"
	"errors"
	"github.com/sagernet/sing/service"
	"net"
	"net/netip"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Pin the selected TCP leaf before dialing. A selector can contain DIRECT;
// passing the request to the mixed listener would also reapply routing rules.
func (e *Engine) DialSubscription(ctx context.Context, network, address string) (net.Conn, error) {
	dialer, err := e.EgressDialer(ctx, "")
	if err != nil {
		return nil, err
	}
	leaf, _ := dialer.(adapter.Outbound)
	for leaf != nil {
		group, ok := leaf.(adapter.OutboundGroup)
		if !ok {
			break
		}
		leaf = group.Selected(N.NetworkTCP)
	}
	if leaf == nil || strings.EqualFold(leaf.Type(), "direct") || strings.EqualFold(leaf.Tag(), "direct") || leaf.Type() == "block" || leaf.Tag() == "block" {
		return nil, ErrSubscriptionProxy
	}
	return leaf.DialContext(ctx, network, M.ParseSocksaddr(address))
}

var ErrSubscriptionProxy = errors.New("此订阅仅经代理更新，请先连接可用的代理节点")

// Resolve external provider names using the running core's remote DNS
// transport. Do not re-resolve the selected address through the OS.
func (e *Engine) LookupProvider(ctx context.Context, host string) ([]netip.Addr, error) {
	e.mu.Lock()
	active := e.ctx
	e.mu.Unlock()
	if active == nil {
		return nil, ErrSubscriptionProxy
	}
	manager := service.FromContext[adapter.DNSTransportManager](active)
	router := service.FromContext[adapter.DNSRouter](active)
	if manager == nil || router == nil {
		return nil, ErrSubscriptionProxy
	}
	remote, ok := manager.Transport("dns-remote")
	if !ok || remote.Type() == "local" {
		return nil, ErrSubscriptionProxy
	}
	return router.Lookup(ctx, host, adapter.DNSQueryOptions{Transport: remote})
}
