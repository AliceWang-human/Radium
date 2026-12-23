//go:build !with_quic

package juicityoutbound

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

const TypeJuicity = "juicity"

type OutboundOptions struct {
	option.DialerOptions
	option.ServerOptions
	UUID                  string `json:"uuid"`
	Password              string `json:"password"`
	CongestionControl     string `json:"congestion_control,omitempty"`
	PinnedCertChainSHA256 string `json:"pinned_certchain_sha256,omitempty"`
	option.OutboundTLSOptionsContainer
}

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[OutboundOptions](registry, TypeJuicity, func(_ context.Context, _ adapter.Router, _ log.ContextLogger, _ string, _ OutboundOptions) (adapter.Outbound, error) {
		return nil, E.New("juicity requires build tag with_quic")
	})
}
