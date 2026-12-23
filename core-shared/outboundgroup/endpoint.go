package outboundgroup

import (
	"github.com/hacrubin/hacbox/core-shared/amneziawg"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/include"
)

// NewEndpointRegistry keeps standard WireGuard on the upstream implementation.
func NewEndpointRegistry() *endpoint.Registry {
	registry := include.EndpointRegistry()
	amneziawg.Register(registry)
	return registry
}
