package engine

import (
	"context"
	"errors"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"
)

// sing-box 1.14 creates the WireGuard userspace stack in the constructor,
// but registers its cleanup only at StartStateInitialize. In a validation
// pass (or a failed Box.New) Box.Close alone has no such cleanup. Keep the
// concrete endpoint unchanged so optional interfaces still work at runtime.
type constructedEndpoints struct {
	adapter.EndpointRegistry
	stacks []adapter.Endpoint
}

func (c *constructedEndpoints) Create(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag, kind string, options any) (adapter.Endpoint, error) {
	ep, err := c.EndpointRegistry.Create(ctx, router, logger, tag, kind, options)
	if err == nil && (kind == "wireguard" || kind == "amneziawg") {
		c.stacks = append(c.stacks, ep)
	}
	return ep, err
}

// Only for a box that has never entered Start. For these two endpoint types
// Initialize only registers a close callback. No transport is started.
func (c *constructedEndpoints) discard() error {
	if c == nil || len(c.stacks) == 0 {
		return nil
	}
	scope := adapter.NewScope(context.Background(), nil)
	var err error
	for _, ep := range c.stacks {
		err = errors.Join(err, ep.Start(adapter.StartStateInitialize, scope))
	}
	c.stacks = nil
	return errors.Join(err, scope.Close())
}

// The registry is private to this one synchronous construction. Capture
// endpoints before the manager can reject a duplicate tag, including on errors.
func construct(options box.Options) (*box.Box, *constructedEndpoints, error) {
	var pending *constructedEndpoints
	if len(options.Options.Endpoints) > 0 {
		registry := service.FromContext[adapter.EndpointRegistry](options.Context)
		if registry != nil {
			pending = &constructedEndpoints{EndpointRegistry: registry}
			options.Context = service.ContextWith[adapter.EndpointRegistry](options.Context, pending)
			defer service.ContextWith[adapter.EndpointRegistry](options.Context, registry)
		}
	}
	instance, err := box.New(options)
	if err != nil {
		return nil, nil, errors.Join(err, pending.discard())
	}
	return instance, pending, nil
}
