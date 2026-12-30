package engine

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/controller"
	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// Only the generated, single mixed inbound is eligible. The virtual inbound
// names below are private routing metadata, never additional listeners. Take
// one snapshot per flow, or per query on a persistent DNS connection.
type macModes struct {
	current   atomic.Value
	hashes    map[string][32]byte
	profileID int64
}

func (e *Engine) macDirectLocked() bool {
	return e.modes != nil && e.modes.current.Load() == "DIRECT"
}

type modeInbounds struct {
	adapter.InboundRegistry
	modes *macModes
}

func (r *modeInbounds) Create(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag, typ string, opts any) (adapter.Inbound, error) {
	if tag != "mixed-in" || typ != "mixed" {
		return nil, errors.New("mode switching requires the standard mixed inbound")
	}
	return r.InboundRegistry.Create(ctx, &modeRouter{router, r.modes}, logger, tag, typ, opts)
}

type modeRouter struct {
	adapter.Router
	modes *macModes
}

func (r *macModes) flow(m adapter.InboundContext) adapter.InboundContext {
	m.Inbound = "mixed-in"
	if mode := r.current.Load().(string); mode != "RULE" {
		m.Inbound = "mixed-in/" + mode
	}
	return m
}

func (r *modeRouter) RouteConnectionEx(ctx context.Context, c net.Conn, m adapter.InboundContext, close N.CloseHandlerFunc) {
	r.Router.RouteConnectionEx(ctx, c, r.modes.flow(m), close)
}

func (r *modeRouter) RoutePacketConnectionEx(ctx context.Context, c N.PacketConn, m adapter.InboundContext, close N.CloseHandlerFunc) {
	r.Router.RoutePacketConnectionEx(ctx, c, r.modes.flow(m), close)
}

// sing-box binds its DNS router before creating the route engine. Decorate
// that service in this instance only, leaving the system resolver untouched.
type modeRegistry struct {
	service.Registry
	modes *macModes
}

func (r *modeRegistry) Register(key, value any) any {
	// sing-box registers the same object as both DNSRouter and
	// DNSRuleSetUpdateValidator. Only decorate the DNSRouter binding:
	// rule-set loads and updates must reach the native validator.
	if _, ok := key.(*adapter.DNSRouter); ok {
		if router, valid := value.(adapter.DNSRouter); valid && router != nil {
			value = &modeDNSRouter{router, r.modes}
		}
	}
	return r.Registry.Register(key, value)
}

type modeDNSRouter struct {
	adapter.DNSRouter
	modes *macModes
}

// Both DNS-over-TCP and DNS datagrams use ExchangeAsync and initially copy
// the flow's inbound tag. A new query must not reuse an earlier proxy choice.
func (r *modeDNSRouter) ExchangeAsync(ctx context.Context, query *dns.Msg, opts adapter.DNSQueryOptions, callback func(*dns.Msg, error)) {
	ctx, m := adapter.ExtendContext(ctx)
	*m = r.modes.flow(*m)
	if m.Inbound == "mixed-in/DIRECT" {
		opts.DisableReverseMapping = true
	}
	r.DNSRouter.ExchangeAsync(ctx, query, opts, callback)
}

func (r *modeDNSRouter) LookupReverseMapping(ip netip.Addr) (string, bool) {
	if r.modes.current.Load() == "DIRECT" {
		return "", false
	}
	return r.DNSRouter.LookupReverseMapping(ip)
}

func modeSubset(base, branch any) bool {
	full, _ := base.([]any)
	subset, _ := branch.([]any)
	for _, item := range subset {
		if !slices.ContainsFunc(full, func(candidate any) bool { return reflect.DeepEqual(candidate, item) }) {
			return false
		}
	}
	return len(subset) != 0
}

// Build the special branches out of the exact route and DNS actions produced
// by the normal compiler. The original RULE branch stays intact, including
// logical matchers, local rule sets and the default outbound.
func macModeConfig(raw map[string]string) (string, bool) {
	type object = map[string]any
	decode := func(src string) object {
		var root object
		d := json.NewDecoder(strings.NewReader(src))
		d.UseNumber()
		if d.Decode(&root) != nil {
			return nil
		}
		return root
	}
	base := decode(raw["RULE"])
	ins, _ := base["inbounds"].([]any)
	outs, _ := base["outbounds"].([]any)
	if len(ins) != 1 || len(outs) != 2 || base["endpoints"] != nil {
		return "", false
	}
	in, _ := ins[0].(object)
	if in["type"] != "mixed" || in["tag"] != "mixed-in" {
		return "", false
	}
	for _, mode := range []string{"GLOBAL", "DIRECT"} {
		alternate := decode(raw[mode])
		if !reflect.DeepEqual(ins, alternate["inbounds"]) || alternate["endpoints"] != nil {
			return "", false
		}
		if mode == "GLOBAL" && !reflect.DeepEqual(outs, alternate["outbounds"]) ||
			mode == "DIRECT" && !modeSubset(outs, alternate["outbounds"]) {
			return "", false
		}
		for section, key := range map[string]string{"route": "outbound", "dns": "server"} {
			target, _ := base[section].(object)
			branch, _ := alternate[section].(object)
			if target == nil || branch == nil || !reflect.DeepEqual(target["strategy"], branch["strategy"]) ||
				!reflect.DeepEqual(target["default_domain_resolver"], branch["default_domain_resolver"]) ||
				section == "dns" && !modeSubset(target["servers"], branch["servers"]) {
				return "", false
			}
			rules, _ := branch["rules"].([]any)
			name := "mixed-in/" + mode
			for _, item := range rules {
				rule, ok := item.(object)
				// Only simple, positive generated predicates may be scoped by
				// adding an inbound. Never rewrite logical or inverted rules.
				if !ok || rule["type"] != nil || rule["invert"] != nil ||
					rule["inbound"] != nil && !reflect.DeepEqual(rule["inbound"], []any{"mixed-in"}) {
					return "", false
				}
				rule["inbound"] = []string{name}
			}
			tail, _ := branch["final"].(string)
			if tail == "" || mode == "DIRECT" && tail != map[string]string{"route": "direct", "dns": "dns-direct"}[section] {
				return "", false
			}
			rules = append(rules, object{"inbound": []string{name}, "action": "route", key: tail})
			existing, _ := target["rules"].([]any)
			target["rules"] = append(rules, existing...)
		}
	}
	merged, err := json.Marshal(base)
	return string(merged), err == nil
}

// ErrMacModesUnsupported is returned only before starting any listener.
// A real startup failure must not silently disable live mode switching.
var ErrMacModesUnsupported = errors.New("incompatible outbound configurations")

func (e *Engine) StartMacModes(raw map[string]string, initial string, external controller.Settings, profiles controller.RuntimeProfiles) error {
	if !model.IsMacRelease() || external.Enabled || external.Native.Enabled || profiles.ActiveID <= 0 ||
		(initial != "RULE" && initial != "GLOBAL") {
		return ErrMacModesUnsupported
	}
	merged, ok := macModeConfig(raw)
	if !ok {
		return ErrMacModesUnsupported
	}
	modes := &macModes{hashes: make(map[string][32]byte), profileID: profiles.ActiveID}
	modes.current.Store(initial)
	for _, mode := range []string{"GLOBAL", "DIRECT", "RULE"} {
		modes.hashes[mode] = sha256.Sum256([]byte(raw[mode]))
	}
	return e.startWithModes(merged, external, profiles, false, modes)
}

// SwitchMacMode commits only a previously compiled, byte-identical candidate.
// A changed subscription, rule set path or controller must go through reload.
func (e *Engine) SwitchMacMode(oldMode, nextMode, oldConfig, nextConfig string, profileID int64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	m := e.modes
	if m == nil || m.current.Load() != oldMode || m.profileID != profileID ||
		m.hashes[oldMode] != sha256.Sum256([]byte(oldConfig)) ||
		m.hashes[nextMode] != sha256.Sum256([]byte(nextConfig)) {
		return false
	}
	if e.ctx == nil {
		return false
	}
	dns := service.FromContext[adapter.DNSRouter](e.ctx)
	if dns == nil {
		return false
	}
	m.current.Store(nextMode)
	dns.ClearCache()
	return true
}
