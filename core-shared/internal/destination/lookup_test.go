package destination

import (
	"context"
	"github.com/sagernet/sing-box/adapter"
	"net/netip"
	"testing"
)

type testRouter struct {
	adapter.DNSRouter
	options adapter.DNSQueryOptions
}

func (r *testRouter) Lookup(_ context.Context, _ string, opt adapter.DNSQueryOptions) ([]netip.Addr, error) {
	r.options = opt
	return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
}
func TestDestinationUsesRouteAndNoSystemFallback(t *testing.T) {
	r := new(testRouter)
	if _, err := Lookup(t.Context(), r, "example.invalid"); err != nil || r.options.Transport != nil {
		t.Error("unexpected resolver", err)
	}
	if _, err := Lookup(t.Context(), nil, "localhost"); err == nil {
		t.Error("implicit fallback")
	}
}
