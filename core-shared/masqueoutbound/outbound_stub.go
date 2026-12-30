//go:build !with_quic || !with_gvisor

package masqueoutbound

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
)

const TypeMasque = "masque"

type OutboundOptions struct {
	Transport string `json:"transport,omitempty"`
	option.DialerOptions
	option.ServerOptions
	PrivateKey        string                           `json:"private_key,omitempty"`
	PublicKey         string                           `json:"public_key,omitempty"`
	LocalAddress      badoption.Listable[netip.Prefix] `json:"local_address,omitempty"`
	URI               string                           `json:"uri,omitempty"`
	MTU               uint32                           `json:"mtu,omitempty"`
	CongestionControl string                           `json:"congestion_control,omitempty"`
	Network           option.NetworkList               `json:"network,omitempty"`
	option.OutboundTLSOptionsContainer
}

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[OutboundOptions](registry, TypeMasque, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, _ string, _ OutboundOptions) (adapter.Outbound, error) {
		return nil, E.New("masque requires build tags with_quic and with_gvisor")
	})
}
