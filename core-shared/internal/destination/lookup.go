// Package destination resolves application traffic independently of the
// resolver a dialer uses to bootstrap its own proxy server.
package destination

import (
	"context"
	"errors"
	"github.com/sagernet/sing-box/adapter"
	"net/netip"
)

func Lookup(ctx context.Context, router adapter.DNSRouter, name string) ([]netip.Addr, error) {
	if router == nil {
		return nil, errors.New("destination DNS router unavailable")
	}
	// Leave transport unset so sing-box applies its real-address lookup rules.
	addrs, err := router.Lookup(ctx, name, adapter.DNSQueryOptions{})
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, errors.New("no IP records")
	}
	return addrs, nil
}
