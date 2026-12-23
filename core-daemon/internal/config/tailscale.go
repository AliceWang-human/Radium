package config

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

const (
	TailscaleEndpointTag = "tailscale"
	TailscaleDNSTag      = "dns-tailscale"
)

func NormalizeTailscaleConfig(cfg model.TailscaleConfig) model.TailscaleConfig {
	out := cfg
	out.Hostname = strings.TrimSpace(out.Hostname)
	out.ControlUrl = strings.TrimSpace(out.ControlUrl)
	out.AuthKey = strings.TrimSpace(out.AuthKey)
	out.ExitNode = strings.TrimSpace(out.ExitNode)
	if strings.EqualFold(strings.TrimSpace(out.DetourMode), "PROXY") {
		out.DetourMode = "PROXY"
	} else {
		out.DetourMode = "DIRECT"
	}
	return out
}

func ValidateTailscaleConfig(cfg model.TailscaleConfig) error {
	norm := NormalizeTailscaleConfig(cfg)
	if norm.ControlUrl != "" {
		u, err := url.Parse(norm.ControlUrl)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
			return fmt.Errorf("invalid Tailscale control URL: must be a valid http:// or https:// URL")
		}
	}
	return nil
}

func ResolveTailscaleEndpointTag(usedLower map[string]bool) string {
	if !usedLower[TailscaleEndpointTag] {
		return TailscaleEndpointTag
	}
	base := "__hacbox_tailscale"
	if !usedLower[base] {
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s_%d", base, i)
		if !usedLower[cand] {
			return cand
		}
	}
}

func ResolveTailscaleDNSTag(usedLower map[string]bool) string {
	if !usedLower[TailscaleDNSTag] {
		return TailscaleDNSTag
	}
	base := "__hacbox_dns_tailscale"
	if !usedLower[base] {
		return base
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s_%d", base, i)
		if !usedLower[cand] {
			return cand
		}
	}
}

func BuildTailscaleEndpoint(cfg model.TailscaleConfig, detourTag string) (map[string]any, error) {
	return BuildTailscaleEndpointWithTag(cfg, detourTag, TailscaleEndpointTag)
}

func BuildTailscaleEndpointWithTag(cfg model.TailscaleConfig, detourTag, endpointTag string) (map[string]any, error) {
	norm := NormalizeTailscaleConfig(cfg)
	if err := ValidateTailscaleConfig(norm); err != nil {
		return nil, err
	}
	tag := strings.TrimSpace(endpointTag)
	if tag == "" {
		tag = TailscaleEndpointTag
	}
	ep := map[string]any{
		"type":            "tailscale",
		"tag":             tag,
		"state_directory": "tailscale",
		"udp_timeout":     "5m",
	}
	if norm.Hostname != "" {
		ep["hostname"] = norm.Hostname
	}
	if norm.ControlUrl != "" {
		ep["control_url"] = norm.ControlUrl
	}
	if norm.AuthKey != "" {
		ep["auth_key"] = norm.AuthKey
	}
	if norm.Ephemeral {
		ep["ephemeral"] = true
	}
	if norm.AcceptRoutes {
		ep["accept_routes"] = true
	}
	if norm.ExitNode != "" {
		ep["exit_node"] = norm.ExitNode
	}
	if norm.ExitNodeAllowLanAccess {
		ep["exit_node_allow_lan_access"] = true
	}
	detour := strings.TrimSpace(detourTag)
	if norm.DetourMode == "PROXY" &&
		detour != "" &&
		!strings.EqualFold(detour, "direct") &&
		!strings.EqualFold(detour, tag) {
		ep["detour"] = detour
	}
	return ep, nil
}

func TailscaleDNSServer() map[string]any {
	return TailscaleDNSServerWithTags(TailscaleDNSTag, TailscaleEndpointTag)
}

func TailscaleDNSServerWithTags(dnsTag, endpointTag string) map[string]any {
	if strings.TrimSpace(dnsTag) == "" {
		dnsTag = TailscaleDNSTag
	}
	if strings.TrimSpace(endpointTag) == "" {
		endpointTag = TailscaleEndpointTag
	}
	return map[string]any{
		"type":                     "tailscale",
		"tag":                      dnsTag,
		"endpoint":                 endpointTag,
		"accept_default_resolvers": false,
		"accept_search_domain":     true,
	}
}

func TailscaleDNSRule() map[string]any {
	return TailscaleDNSRuleWithTag(TailscaleDNSTag)
}

func TailscaleDNSRuleWithTag(dnsTag string) map[string]any {
	if strings.TrimSpace(dnsTag) == "" {
		dnsTag = TailscaleDNSTag
	}
	return map[string]any{
		"preferred_by": dnsTag,
		"action":       "route",
		"server":       dnsTag,
	}
}

func buildTailscaleRouteRules(endpointTag string) []any {
	return []any{
		// sing-box rewrites connections to this device's Tailscale IPs to loopback.
		// Deliver them locally even in global mode or with LAN bypass disabled.
		map[string]any{
			"inbound":  []string{endpointTag},
			"ip_cidr":  []string{"127.0.0.1/32", "::1/128"},
			"action":   "route",
			"outbound": "direct",
		},
		map[string]any{
			"preferred_by": endpointTag,
			"action":       "route",
			"outbound":     endpointTag,
		},
	}
}
