package config

import (
	"encoding/json"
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
	for _, p := range profiles {
		c := p.Config
		host := strings.ToLower(strings.TrimSuffix(c.Server, "."))
		if c.Protocol == model.ProtocolCustom || !strings.Contains(host, ".") || !M.IsDomainName(host) || isIpLiteral(host) {
			continue
		}
		// If multiple profiles share a hostname, a custom resolver on
		// any of them takes precedence over the compatibility option.
		if _, exists := eligible[host]; !exists {
			eligible[host] = true
		}
		if strings.TrimSpace(c.ServerDns) != "" || len(c.ServerDnsFallbacks) != 0 {
			eligible[host] = false
		}
	}
	strategy := domainStrategyValue(settings.ServerDomainStrategy)
	hosts := map[string]bool{}
	outbounds, _ := root["outbounds"].([]any)
	for _, raw := range outbounds {
		ob, _ := raw.(map[string]any)
		server, _ := ob["server"].(string)
		host := strings.ToLower(strings.TrimSuffix(server, "."))
		if !eligible[host] || ob["domain_resolver"] != nil || ob["detour"] != nil || ob["type"] == "direct" {
			continue
		}
		hosts[host] = true
		ob["domain_resolver"] = nodeBootstrapTag
		if strategy != "" {
			ob["domain_resolver"] = map[string]any{"server": nodeBootstrapTag, "strategy": strategy}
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
