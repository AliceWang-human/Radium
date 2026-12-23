//go:build !with_quic

package outboundgroup

import "github.com/sagernet/sing-box/adapter/outbound"

func registerHysteria2(_ *outbound.Registry) {}
