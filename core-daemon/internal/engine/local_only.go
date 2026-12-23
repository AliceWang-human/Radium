package engine

import (
	"fmt"
	"net/netip"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// A port probe must identify the HTTP/SOCKS listener in our running config
// before connecting to it. Reject another port, credentials or TLS.
func (e *Engine) CheckMixedProxy(config string, port int) error {
	opts, err := decodeListeners(e.newBaseContext(), config)
	if err != nil {
		return err
	}
	for _, inbound := range opts.Inbounds {
		in, ok := inbound.Options.(*option.HTTPMixedInboundOptions)
		if !ok || inbound.Type != "mixed" || port <= 0 || int(in.ListenPort) != port || len(in.Users) != 0 || in.TLS != nil && in.TLS.Enabled {
			continue
		}
		if in.Listen != nil && netip.Addr(*in.Listen).Unmap() == netip.AddrFrom4([4]byte{127, 0, 0, 1}) {
			return nil
		}
	}
	return fmt.Errorf("no local mixed proxy configured on port %d", port)
}

// Inspect the decoded configuration, including raw custom profiles and
// subscription overrides. The renderer settings alone cannot constrain them.
func validateLabListeners(opts option.Options) error {
	return validateMacListeners(opts, model.MacPolicyFor(model.MacLab, model.MacDrivers{}))
}

func validateMacListeners(opts option.Options, policy model.MacNetwork) error {
	check := func(raw any) error {
		switch v := raw.(type) {
		case *option.TunInboundOptions:
			if !policy.TUN {
				return model.ErrLabTUN
			}
		case *option.HTTPMixedInboundOptions:
			// Only the owned system proxy driver may change macOS settings.
			// An imported sing-box configuration must never do so directly.
			if v.SetSystemProxy {
				return fmt.Errorf("%w (set_system_proxy)", model.ErrLabSystemProxy)
			}
		case *option.WireGuardEndpointOptions:
			if v.System {
				return model.ErrLabTUN
			}
			if v.ListenPort != 0 {
				return model.ErrLabLAN
			}
		case *option.OpenVPNClientEndpointOptions:
			if v.System {
				return model.ErrLabTUN
			}
		case *option.OpenVPNServerEndpointOptions:
			if v.System {
				return model.ErrLabTUN
			}
		case *option.OpenConnectEndpointOptions:
			if v.System {
				return model.ErrLabTUN
			}
		case *option.TailscaleEndpointOptions:
			if v.SystemInterface {
				return model.ErrLabTUN
			}
			if v.ListenPort != 0 || v.RelayServerPort != nil {
				return model.ErrLabLAN
			}
		case *option.DERPServiceOptions:
			if v.STUN != nil && v.STUN.Enabled && (v.STUN.Listen == nil || !netip.Addr(*v.STUN.Listen).IsLoopback()) {
				return model.ErrLabLAN
			}
		}
		if listener, ok := raw.(option.ListenOptionsWrapper); ok {
			bind := listener.TakeListenOptions()
			if bind.Listen == nil {
				// Pin omitted addresses explicitly, including service-specific defaults.
				host := badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))
				bind.Listen = &host
				listener.ReplaceListenOptions(bind)
			} else if !netip.Addr(*bind.Listen).IsLoopback() {
				return model.ErrLabLAN
			}
		}
		return nil
	}
	for _, in := range opts.Inbounds {
		if err := check(in.Options); err != nil {
			return err
		}
	}
	for _, service := range opts.Services {
		if err := check(service.Options); err != nil {
			return err
		}
	}
	for _, ep := range opts.Endpoints {
		if err := check(ep.Options); err != nil {
			return err
		}
	}
	// These APIs take a combined address instead of option.ListenOptions.
	if exp := opts.Experimental; exp != nil {
		local := func(address string) bool {
			addr, err := netip.ParseAddrPort(address)
			return address == "" || err == nil && addr.Addr().IsLoopback()
		}
		if exp.ClashAPI != nil && !local(exp.ClashAPI.ExternalController) ||
			exp.V2RayAPI != nil && !local(exp.V2RayAPI.Listen) ||
			exp.Debug != nil && !local(exp.Debug.Listen) {
			return model.ErrLabLAN
		}
	}
	return nil
}
