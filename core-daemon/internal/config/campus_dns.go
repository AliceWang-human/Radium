package config

import (
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/override"
	M "github.com/sagernet/sing/common/metadata"
)

const nodeBootstrapTag = "dns-node-bootstrap"

// Only assign the opt-in bootstrap resolver to a generated first-hop
// outbound. Never put it in DNS rules, the default resolver, or the direct
// outbound. Custom DNS and opaque/overridden configs keep their semantics.
func applyCampusBootstrap(root map[string]any, settings model.AppSettings, profiles []model.ProxyProfile) {
	if !settings.CampusBootstrapEnabled || strings.EqualFold(strings.TrimSpace(settings.OutboundMode), "DIRECT") ||
		strings.TrimSpace(settings.DirectDns) != defaultDirectDns || strings.TrimSpace(settings.RemoteDns) != defaultRemoteDns {
		return
	}
	if raw := strings.TrimSpace(settings.OverrideJson); raw != "" {
		var cfg override.Config
		if json.Unmarshal([]byte(raw), &cfg) != nil || cfg.Enabled && (cfg.DirectDns != "" || cfg.RemoteDns != "" || cfg.JsonMergePatch != "" || len(cfg.Hosts) != 0) {
			return
		}
	}
	route, _ := root["route"].(map[string]any)
	resolver := route["default_domain_resolver"]
	if obj, ok := resolver.(map[string]any); ok {
		resolver = obj["server"]
	}
	if resolver != "dns-direct" {
		return
	}
	eligible := make(map[string]bool)
	register := func(server string, custom bool) {
		host := strings.ToLower(strings.TrimSuffix(server, "."))
		if !strings.Contains(host, ".") || !M.IsDomainName(host) || isIpLiteral(host) {
			return
		}
		// A custom resolver on any profile wins for the same name.
		if _, known := eligible[host]; !known || custom {
			eligible[host] = !custom
		}
	}
	for _, p := range profiles {
		c := p.Config
		if c.Protocol == model.ProtocolCustom {
			continue
		}
		custom := strings.TrimSpace(c.ServerDns) != "" || len(c.ServerDnsFallbacks) != 0
		register(c.Server, custom)
		if c.Protocol == model.ProtocolWireGuard {
			for _, peer := range c.WgAdditionalPeers {
				register(peer.Address, custom)
			}
		}
	}
	strategy := domainStrategyValue(settings.ServerDomainStrategy)
	hosts := map[string]bool{}
	attach := func(ob map[string]any, names []string) {
		if ob["domain_resolver"] != nil || ob["detour"] != nil || ob["type"] == "direct" || len(names) == 0 {
			return
		}
		// WireGuard has one resolver for all peers. Never attach it when
		// even one domain peer is outside the opt-in set.
		for i, server := range names {
			host := strings.ToLower(strings.TrimSuffix(server, "."))
			if !eligible[host] {
				return
			}
			names[i] = host
		}
		for _, host := range names {
			hosts[host] = true
		}
		ob["domain_resolver"] = nodeBootstrapTag
		if strategy != "" {
			ob["domain_resolver"] = map[string]any{"server": nodeBootstrapTag, "strategy": strategy}
		}
	}
	outbounds, _ := root["outbounds"].([]any)
	for _, raw := range outbounds {
		ob, _ := raw.(map[string]any)
		server, _ := ob["server"].(string)
		attach(ob, []string{server})
	}
	endpoints, _ := root["endpoints"].([]any)
	for _, raw := range endpoints {
		ep, _ := raw.(map[string]any)
		server, _ := ep["server"].(string)
		switch ep["type"] {
		case "wireguard", "amneziawg":
			peers, _ := ep["peers"].([]any)
			var names []string
			for _, raw := range peers {
				peer, _ := raw.(map[string]any)
				address, _ := peer["address"].(string)
				if !isIpLiteral(address) {
					names = append(names, address)
				}
			}
			attach(ep, names)
		case "openvpn-client":
			attach(ep, []string{server})
		case "openconnect":
			if gateway, err := url.Parse(server); err == nil {
				attach(ep, []string{gateway.Hostname()})
			}
		}
	}
	if len(hosts) == 0 {
		return
	}
	domains := make([]string, 0, len(hosts))
	for host := range hosts {
		domains = append(domains, host)
	}
	sort.Strings(domains)
	dns := root["dns"].(map[string]any)
	dns["servers"] = append(dns["servers"].([]any), map[string]any{
		"type": "hacbox-node-bootstrap", "tag": nodeBootstrapTag, "domains": domains,
	})
}
