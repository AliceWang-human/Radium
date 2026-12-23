package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/dnsaddress"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

const defaultDirectDns = "https://223.5.5.5/dns-query"
const defaultRemoteDns = "https://1.1.1.1/dns-query"

func buildSelfProcessRegex(selfExecPath string) string {
	p := strings.TrimSpace(selfExecPath)
	if p == "" {
		if exe, err := os.Executable(); err == nil {
			p = exe
		}
	}
	if p == "" {
		return ""
	}
	if realP, err := filepath.EvalSymlinks(p); err == nil && realP != "" {
		p = realP
	}
	escaped := regexp.QuoteMeta(p)
	if runtime.GOOS == "windows" {
		return "(?i)^" + escaped + "$"
	}
	return "^" + escaped + "$"
}

func CompilePerAppEntryRegex(entry model.PerAppEntry) (regexPattern string, processName string) {
	pat := strings.TrimSpace(entry.Pattern)
	execPath := strings.TrimSpace(entry.ExecPath)
	switch entry.MatchMode {
	case model.MatchModeProcessName:
		if pat == "" && execPath != "" {
			pat = filepath.Base(execPath)
		}
		if pat == "" {
			return "", ""
		}
		if runtime.GOOS == "windows" {
			// Windows process_name in sing-box is case-sensitive; compile case-insensitive basename regex instead
			return `(?i)(^|[\\/])` + regexp.QuoteMeta(pat) + `$`, ""
		}
		return "", pat
	case model.MatchModeRegex:
		if pat == "" {
			return "", ""
		}
		if _, err := regexp.Compile(pat); err != nil {
			return "", ""
		}
		return pat, ""
	case model.MatchModeBundlePrefix:
		base := pat
		if base == "" {
			base = execPath
		}
		// Stop at the outer bundle, never at a directory like Team.apps.
		if idx := strings.Index(base, ".app/"); idx > 0 {
			base = base[:idx+len(".app")]
		}
		base = strings.TrimRight(base, "/\\")
		if base == "" {
			return "", ""
		}
		return "^" + regexp.QuoteMeta(base) + "(/|$)", ""
	case model.MatchModeDirPrefix:
		dir := pat
		if dir == "" && execPath != "" {
			dir = filepath.Dir(execPath)
		}
		dir = strings.TrimRight(dir, "/\\")
		if dir == "" {
			return "", ""
		}
		if runtime.GOOS == "windows" {
			return "(?i)^" + regexp.QuoteMeta(dir) + `(\\|$)`, ""
		}
		return "^" + regexp.QuoteMeta(dir) + `(/|$)`, ""
	default: // exact_path
		target := pat
		if target == "" {
			target = execPath
		}
		if target == "" {
			return "", ""
		}
		if runtime.GOOS == "windows" {
			return "(?i)^" + regexp.QuoteMeta(target) + "$", ""
		}
		return "^" + regexp.QuoteMeta(target) + "$", ""
	}
}

func buildPerAppRouteRules(settings model.AppSettings) []any {
	var regexes []string
	var names []string
	seenRegex := make(map[string]bool)
	seenName := make(map[string]bool)

	for _, entry := range settings.PerAppEntries {
		if !entry.Enabled {
			continue
		}
		rx, pn := CompilePerAppEntryRegex(entry)
		if rx != "" && !seenRegex[rx] {
			seenRegex[rx] = true
			regexes = append(regexes, rx)
		}
		if pn != "" && !seenName[pn] {
			seenName[pn] = true
			names = append(names, pn)
		}
	}

	if len(regexes) == 0 && len(names) == 0 {
		// The bypass and allow lists are independent. An empty slot has no effect.
		return nil
	}

	selected := make([]any, 0, 2)
	if len(regexes) > 0 {
		selected = append(selected, map[string]any{"process_path_regex": regexes})
	}
	if len(names) > 0 {
		selected = append(selected, map[string]any{"process_name": names})
	}

	// Keep the inbound outside the inversion so explicit mixed-in requests
	// always follow the normal route, even with TUN and system proxy both on.
	return []any{map[string]any{
		"type": "logical",
		"mode": "and",
		"rules": []any{
			map[string]any{"inbound": []string{"tun-in"}},
			map[string]any{
				"type":   "logical",
				"mode":   "or",
				"rules":  selected,
				"invert": !settings.PerAppBypassMode,
			},
		},
		"action":   "route",
		"outbound": "direct",
	}}
}

func BuildUrlTestConfig(cfg model.ProxyConfig, settings model.AppSettings) (string, error) {
	return BuildBatchUrlTestConfig([]model.ProxyProfile{{ID: 1, Config: cfg}}, settings)
}

func BuildBatchUrlTestConfig(profiles []model.ProxyProfile, settings model.AppSettings) (string, error) {
	serverStrat := domainStrategyValue(settings.ServerDomainStrategy)
	extraNodeDns := map[string][]string{}
	dnsIdx := 0
	dnsByURL := map[string]string{}
	var endpoints []any
	var outbounds []any

	for _, p := range profiles {
		tag := fmt.Sprintf("node-%d", p.ID)
		c := p.Config
		if c.Protocol == model.ProtocolCustom {
			continue
		}
		var nodeDnsTag string
		if servers := topology.NodeDNSResolvers(c.ServerDns, c.ServerDnsFallbacks); len(servers) > 0 && !isIpLiteral(c.Server) {
			dnsAddr := strings.Join(servers, "\x00")
			if existing, ok := dnsByURL[dnsAddr]; ok {
				nodeDnsTag = existing
			} else {
				nodeDnsTag = fmt.Sprintf("dns-node-%d", dnsIdx)
				dnsIdx++
				dnsByURL[dnsAddr] = nodeDnsTag
				extraNodeDns[nodeDnsTag] = servers
			}
		}
		if c.Protocol == model.ProtocolWireGuard || c.Protocol == model.ProtocolOpenVPN || c.Protocol == model.ProtocolOpenConnect {
			var ep map[string]any
			if c.Protocol == model.ProtocolWireGuard {
				ep = buildWireGuardEndpoint(c, tag)
			} else if c.Protocol == model.ProtocolOpenConnect {
				ep = topology.BuildOpenConnectEndpoint(c.TopologyConfig(), tag, "")
			} else {
				ep = buildOpenVPNEndpoint(c, tag)
			}
			if nodeDnsTag != "" {
				if serverStrat != "" {
					ep["domain_resolver"] = map[string]any{
						"server":   nodeDnsTag,
						"strategy": serverStrat,
					}
				} else {
					ep["domain_resolver"] = nodeDnsTag
				}
			}
			endpoints = append(endpoints, ep)
		} else {
			outbounds = append(outbounds, buildProxyOutbound(c, tag, nodeDnsTag, serverStrat))
		}
	}
	outbounds = append(outbounds, map[string]any{
		"type": "direct",
		"tag":  "direct",
	})

	defaultRes := any("dns-direct")
	if serverStrat != "" {
		defaultRes = map[string]any{
			"server":   "dns-direct",
			"strategy": serverStrat,
		}
	}

	dns, err := buildDnsObject(settings, nil, false, false, nil, extraNodeDns, false, false)
	if err != nil {
		return "", err
	}
	root := map[string]any{
		"log": map[string]any{
			"level":     "error",
			"timestamp": false,
		},
		"dns":       dns,
		"outbounds": outbounds,
		"route": map[string]any{
			"auto_detect_interface":   false,
			"default_domain_resolver": defaultRes,
			"final":                   "direct",
		},
	}
	if len(endpoints) > 0 {
		root["endpoints"] = endpoints
	}

	applyCampusBootstrap(root, settings, profiles)
	raw, err := json.Marshal(root)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func buildDnsObject(
	settings model.AppSettings,
	rules []model.RoutingRule,
	includeRemote bool,
	preferDualStack bool,
	availableRuleSets map[string]bool,
	extraNodeDnsServers map[string][]string,
	suppressHttpsSvcb bool,
	enableOptimistic bool,
) (map[string]any, error) {
	return buildDnsObjectWithDetour(
		settings,
		rules,
		includeRemote,
		preferDualStack,
		availableRuleSets,
		extraNodeDnsServers,
		suppressHttpsSvcb,
		enableOptimistic,
		"proxy",
	)
}

func runtimeClientInbounds(tunEnabled bool) []string {
	if tunEnabled {
		return []string{"tun-in", "mixed-in"}
	}
	return []string{"mixed-in"}
}

func buildDnsObjectWithDetour(
	settings model.AppSettings,
	rules []model.RoutingRule,
	includeRemote bool,
	preferDualStack bool,
	availableRuleSets map[string]bool,
	extraNodeDnsServers map[string][]string,
	suppressHttpsSvcb bool,
	enableOptimistic bool,
	proxyDetourTag string,
) (map[string]any, error) {
	ipv6Enabled := !strings.EqualFold(settings.Ipv6Mode, "DISABLE")
	return buildDnsObjectWithOptions(
		settings,
		rules,
		includeRemote,
		preferDualStack,
		availableRuleSets,
		extraNodeDnsServers,
		suppressHttpsSvcb,
		enableOptimistic,
		proxyDetourTag,
		ipv6Enabled,
		ipv6Enabled,
		nil,
		false,
	)
}

func buildDnsObjectWithOptions(
	settings model.AppSettings,
	rules []model.RoutingRule,
	includeRemote bool,
	preferDualStack bool,
	availableRuleSets map[string]bool,
	extraNodeDnsServers map[string][]string,
	suppressHttpsSvcb bool,
	enableOptimistic bool,
	proxyDetourTag string,
	tunIPv6 bool,
	directIPv6 bool,
	clientInbounds []string,
	includeTailscale bool,
) (map[string]any, error) {
	tsEpTag := ""
	tsDnsTag := ""
	if includeTailscale {
		tsEpTag = TailscaleEndpointTag
		tsDnsTag = TailscaleDNSTag
	}
	return buildDnsObjectWithTailscaleTags(
		settings,
		rules,
		includeRemote,
		preferDualStack,
		availableRuleSets,
		extraNodeDnsServers,
		suppressHttpsSvcb,
		enableOptimistic,
		proxyDetourTag,
		tunIPv6,
		directIPv6,
		clientInbounds,
		tsEpTag,
		tsDnsTag,
	)
}

func buildDnsObjectWithTailscaleTags(
	settings model.AppSettings,
	rules []model.RoutingRule,
	includeRemote bool,
	preferDualStack bool,
	availableRuleSets map[string]bool,
	extraNodeDnsServers map[string][]string,
	suppressHttpsSvcb bool,
	enableOptimistic bool,
	proxyDetourTag string,
	tunIPv6 bool,
	directIPv6 bool,
	clientInbounds []string,
	tailscaleEndpointTag string,
	tailscaleDnsTag string,
) (map[string]any, error) {
	includeTailscale := strings.TrimSpace(tailscaleEndpointTag) != ""
	if includeTailscale && strings.TrimSpace(tailscaleDnsTag) == "" {
		tailscaleDnsTag = TailscaleDNSTag
	}
	if strings.TrimSpace(proxyDetourTag) == "" {
		proxyDetourTag = "proxy"
	}
	useFakeIp := includeRemote &&
		settings.EnableFakeDns &&
		settings.TunEnabled &&
		!strings.EqualFold(settings.OutboundMode, "DIRECT")

	servers := []any{}
	addServer := func(raw, tag, detour, resolver string) error {
		obj, err := dnsaddress.Server(raw, tag, detour, resolver)
		if err != nil {
			return fmt.Errorf("%s: %w", tag, err)
		}
		servers = append(servers, obj)
		return nil
	}
	addFactory := func(raw, tag, detour, resolver string) error {
		backup := ""
		switch {
		case tag == "dns-direct" && strings.TrimSpace(raw) == defaultDirectDns:
			backup = "https://223.6.6.6/dns-query"
		case tag == "dns-remote" && strings.TrimSpace(raw) == defaultRemoteDns:
			backup = "https://1.0.0.1/dns-query"
		default:
			return addServer(raw, tag, detour, resolver)
		}
		members := []string{tag + "-doh-0", tag + "-doh-1"}
		for i, addr := range []string{raw, backup} {
			if err := addServer(addr, members[i], detour, resolver); err != nil {
				return err
			}
		}
		servers = append(servers, map[string]any{"type": "hacbox-doh-fallback", "tag": tag, "servers": members})
		return nil
	}
	// Only absent legacy settings receive defaults. Invalid explicit addresses
	// must never cause a query to go to another resolver.
	if includeRemote {
		if settings.RemoteDns == "" {
			settings.RemoteDns = model.DefaultAppSettings().RemoteDns
		}
		if err := addFactory(settings.RemoteDns, "dns-remote", proxyDetourTag, "dns-local"); err != nil {
			return nil, err
		}
	}
	if settings.DirectDns == "" {
		settings.DirectDns = model.DefaultAppSettings().DirectDns
	}
	if err := addFactory(settings.DirectDns, "dns-direct", "", "dns-local"); err != nil {
		return nil, err
	}
	if len(extraNodeDnsServers) > 0 {
		extraTags := make([]string, 0, len(extraNodeDnsServers))
		for tag := range extraNodeDnsServers {
			extraTags = append(extraTags, tag)
		}
		sort.Strings(extraTags)
		for _, tag := range extraTags {
			addresses := extraNodeDnsServers[tag]
			if len(addresses) == 0 {
				continue
			}
			if len(addresses) == 1 {
				if err := addServer(addresses[0], tag, "", "dns-direct"); err != nil {
					return nil, err
				}
				continue
			}
			var members []string
			for i, address := range addresses {
				member := fmt.Sprintf("%s-doh-%d", tag, i)
				members = append(members, member)
				if err := addServer(address, member, "", "dns-direct"); err != nil {
					return nil, err
				}
			}
			servers = append(servers, map[string]any{
				"type":    "hacbox-doh-fallback",
				"tag":     tag,
				"servers": members,
			})
		}
	}
	servers = append(servers, map[string]any{
		"type": "local",
		"tag":  "dns-local",
	})
	if includeTailscale {
		servers = append(servers, TailscaleDNSServerWithTags(tailscaleDnsTag, tailscaleEndpointTag))
	}
	if useFakeIp {
		fip := map[string]any{
			"type":        "fakeip",
			"tag":         "dns-fakeip",
			"inet4_range": "198.18.0.0/15",
		}
		// The FakeIP pool and all AAAA matchers must follow the same effective TUN policy.
		if tunIPv6 {
			fip["inet6_range"] = "fc00::/18"
		}
		servers = append(servers, fip)
	}

	queryTypes := []string{"A"}
	if tunIPv6 {
		queryTypes = append(queryTypes, "AAAA")
	}
	directEvalQueryTypes := []string{"A"}
	if directIPv6 {
		directEvalQueryTypes = append(directEvalQueryTypes, "AAAA")
	}

	dnsRules := []any{}
	addClientQuerySuppression := func(qTypes, ruleSets, domains, suffixes, keywords []string) {
		if len(clientInbounds) == 0 || len(qTypes) == 0 {
			return
		}
		obj := map[string]any{
			"inbound":    clientInbounds,
			"query_type": qTypes,
			"action":     "predefined",
			"rcode":      "NOERROR",
		}
		if len(ruleSets) > 0 {
			obj["rule_set"] = ruleSets
		}
		if len(domains) > 0 {
			obj["domain"] = domains
		}
		if len(suffixes) > 0 {
			obj["domain_suffix"] = suffixes
		}
		if len(keywords) > 0 {
			obj["domain_keyword"] = keywords
		}
		dnsRules = append(dnsRules, obj)
	}
	addHttpsSvcbSuppression := func(ruleSets, domains, suffixes, keywords []string) {
		obj := map[string]any{
			"query_type": []string{"HTTPS", "SVCB"},
			"action":     "predefined",
			"rcode":      "NOERROR",
		}
		if len(ruleSets) > 0 {
			obj["rule_set"] = ruleSets
		}
		if len(domains) > 0 {
			obj["domain"] = domains
		}
		if len(suffixes) > 0 {
			obj["domain_suffix"] = suffixes
		}
		if len(keywords) > 0 {
			obj["domain_keyword"] = keywords
		}
		dnsRules = append(dnsRules, obj)
	}

	directIsLocal := strings.EqualFold(strings.TrimSpace(settings.DirectDns), "local")
	appendDirectDnsRules := func(matchers map[string]any, preferLocalAnyIP bool) {
		cloneMatchers := func() map[string]any {
			m := make(map[string]any, len(matchers)+4)
			for mk, mv := range matchers {
				m[mk] = mv
			}
			return m
		}
		if !directIsLocal && (preferLocalAnyIP || settings.BypassLanInCore) {
			evalRule := cloneMatchers()
			evalRule["query_type"] = directEvalQueryTypes
			evalRule["action"] = "evaluate"
			evalRule["server"] = "dns-local"
			if preferLocalAnyIP {
				evalRule["timeout"] = "1s"
			} else {
				evalRule["timeout"] = "500ms"
			}
			dnsRules = append(dnsRules, evalRule)

			respMatch := map[string]any{
				"match_response": true,
			}
			if preferLocalAnyIP {
				respMatch["response_rcode"] = "NOERROR"
				respMatch["ip_accept_any"] = true
			} else {
				respMatch["ip_is_private"] = true
			}
			if len(matchers) > 0 {
				dnsRules = append(dnsRules, map[string]any{
					"type": "logical",
					"mode": "and",
					"rules": []any{
						cloneMatchers(),
						respMatch,
					},
					"action": "respond",
				})
			} else {
				respMatch["action"] = "respond"
				dnsRules = append(dnsRules, respMatch)
			}
		}
		if len(matchers) > 0 {
			fallback := cloneMatchers()
			fallback["server"] = "dns-direct"
			dnsRules = append(dnsRules, fallback)
		}
	}

	if includeRemote {
		if !tunIPv6 && len(clientInbounds) > 0 {
			addClientQuerySuppression([]string{"AAAA"}, nil, nil, nil, nil)
		}
		if includeTailscale {
			dnsRules = append(dnsRules, TailscaleDNSRuleWithTag(tailscaleDnsTag))
		}
		isRuleMode := settings.EnableDnsRouting && strings.EqualFold(settings.OutboundMode, "RULE")
		if isRuleMode {
			for _, r := range rules {
				// A DNS query may be made by the system resolver on behalf of
				// multiple processes. Only connection routing has the process
				// context. A positive DNS matcher also cannot express inversion.
				// Query transport and port also differ from the connection's.
				if !r.Enabled || r.Invert || hasProcessMatcher(r) || len(SplitTokens(r.Packages)) > 0 ||
					len(SplitTokens(r.Ports)) > 0 || len(ruleNetworks(r.Network)) > 0 {
					continue
				}
				isBlock := strings.EqualFold(r.Outbound, "block")
				isDirect := strings.EqualFold(r.Outbound, "direct")

				var domainRuleSets []string
				for _, rawTag := range SplitTokens(r.RuleSets) {
					tag := strings.ToLower(strings.TrimSpace(rawTag))
					if availableRuleSets[tag] && !strings.HasPrefix(tag, "geoip-") {
						domainRuleSets = append(domainRuleSets, tag)
					}
				}
				d := SplitTokens(r.Domains)
				s := SplitTokens(r.DomainSuffixes)
				k := SplitTokens(r.DomainKeywords)

				if isBlock {
					if len(domainRuleSets) > 0 {
						dnsRules = append(dnsRules, map[string]any{
							"rule_set": domainRuleSets,
							"action":   "predefined",
							"rcode":    "NOERROR",
						})
					}
					if len(d) > 0 || len(s) > 0 || len(k) > 0 {
						item := map[string]any{
							"action": "predefined",
							"rcode":  "NOERROR",
						}
						if len(d) > 0 {
							item["domain"] = d
						}
						if len(s) > 0 {
							item["domain_suffix"] = s
						}
						if len(k) > 0 {
							item["domain_keyword"] = k
						}
						dnsRules = append(dnsRules, item)
					}
					continue
				}

				targetServer := "dns-remote"
				if isDirect {
					targetServer = "dns-direct"
				} else if useFakeIp {
					targetServer = "dns-fakeip"
				}
				isUserManualDirect := isDirect &&
					r.OriginGroupId == 0 &&
					len(SplitTokens(r.RuleSets)) == 0

				if len(domainRuleSets) > 0 {
					if !isDirect && suppressHttpsSvcb {
						addHttpsSvcbSuppression(domainRuleSets, nil, nil, nil)
					} else if isDirect && !directIPv6 {
						qTypes := []string{"HTTPS", "SVCB"}
						if tunIPv6 {
							qTypes = []string{"AAAA", "HTTPS", "SVCB"}
						}
						addClientQuerySuppression(qTypes, domainRuleSets, nil, nil, nil)
					}
					if isDirect {
						appendDirectDnsRules(map[string]any{"rule_set": domainRuleSets}, false)
					} else {
						item := map[string]any{
							"rule_set": domainRuleSets,
							"server":   targetServer,
						}
						if targetServer == "dns-fakeip" {
							item["query_type"] = queryTypes
						}
						dnsRules = append(dnsRules, item)
					}
				}

				if len(d) > 0 || len(s) > 0 || len(k) > 0 {
					if !isDirect && suppressHttpsSvcb {
						addHttpsSvcbSuppression(nil, d, s, k)
					} else if isDirect && !directIPv6 {
						qTypes := []string{"HTTPS", "SVCB"}
						if tunIPv6 {
							qTypes = []string{"AAAA", "HTTPS", "SVCB"}
						}
						addClientQuerySuppression(qTypes, nil, d, s, k)
					}
					matchers := map[string]any{}
					if len(d) > 0 {
						matchers["domain"] = d
					}
					if len(s) > 0 {
						matchers["domain_suffix"] = s
					}
					if len(k) > 0 {
						matchers["domain_keyword"] = k
					}
					if isDirect {
						appendDirectDnsRules(matchers, isUserManualDirect)
					} else {
						matchers["server"] = targetServer
						if targetServer == "dns-fakeip" {
							matchers["query_type"] = queryTypes
						}
						dnsRules = append(dnsRules, matchers)
					}
				}
			}

			// Evaluate unlisted/gray domains via dns-direct (2s cap) and keep real IP if private or geoip-cn
			hasGeoIpCn := availableRuleSets["geoip-cn"]
			matchPrivate := settings.BypassLanInCore
			if hasGeoIpCn || matchPrivate {
				dnsRules = append(dnsRules, map[string]any{
					"query_type": directEvalQueryTypes,
					"action":     "evaluate",
					"server":     "dns-direct",
					"timeout":    "2s",
				})
				if matchPrivate {
					dnsRules = append(dnsRules, map[string]any{
						"match_response": true,
						"ip_is_private":  true,
						"action":         "respond",
					})
				}
				if hasGeoIpCn {
					dnsRules = append(dnsRules, map[string]any{
						"match_response": true,
						"rule_set":       []string{"geoip-cn"},
						"action":         "respond",
					})
				}
				if directIPv6 {
					dnsRules = append(dnsRules, map[string]any{
						"type": "logical",
						"mode": "and",
						"rules": []any{
							map[string]any{"query_type": []string{"AAAA"}},
							map[string]any{"match_response": true, "response_rcode": "NOERROR"},
							map[string]any{"match_response": true, "ip_accept_any": true, "invert": true},
						},
						"action": "respond",
					})
				}
			}
		}

		if suppressHttpsSvcb {
			addHttpsSvcbSuppression(nil, nil, nil, nil)
		}
		if useFakeIp {
			dnsRules = append(dnsRules, map[string]any{
				"query_type": queryTypes,
				"server":     "dns-fakeip",
			})
		}
	} else {
		if !directIPv6 && len(clientInbounds) > 0 {
			addClientQuerySuppression([]string{"AAAA", "HTTPS", "SVCB"}, nil, nil, nil, nil)
		}
		if includeTailscale {
			dnsRules = append(dnsRules, TailscaleDNSRuleWithTag(tailscaleDnsTag))
		}
		if !directIsLocal && settings.BypassLanInCore {
			appendDirectDnsRules(nil, false)
		}
	}

	finalServer := "dns-remote"
	if !includeRemote || strings.EqualFold(settings.OutboundMode, "DIRECT") {
		finalServer = "dns-direct"
	}

	globalStrategy := ipv6DnsStrategy(settings.Ipv6Mode)
	if !includeRemote && preferDualStack {
		globalStrategy = "prefer_ipv4"
	} else if strings.EqualFold(settings.OutboundMode, "DIRECT") {
		if ds := domainStrategyValue(settings.DirectDnsStrategy); ds != "" {
			globalStrategy = ds
		}
	} else {
		if rs := domainStrategyValue(settings.RemoteDnsStrategy); rs != "" {
			globalStrategy = rs
		}
	}

	dnsObj := map[string]any{
		"servers":  servers,
		"final":    finalServer,
		"strategy": globalStrategy,
		// sing-box defaults to 10s per query (constant.DNSTimeout). When the
		// proxy node is dead, dns-remote is reached through it, so every
		// uncached lookup stalls the full 10s and the whole machine feels
		// frozen. 5s matches mihomo's default DNS timeout and still leaves
		// ample room for a cold DoH handshake through a healthy node. The
		// evaluate rules above keep their own tighter caps (500ms-2s).
		"timeout": "5s",
	}
	if len(dnsRules) > 0 {
		dnsObj["rules"] = dnsRules
	}
	// Reverse mapping only helps TUN, where connections arrive by IP and a
	// remembered DNS answer can restore the domain for routing. In system-
	// proxy mode the domain already arrives in CONNECT, so the mapping is
	// pure overhead, and sing-box documents that macOS system DNS caching
	// can make it map an IP to the wrong domain. Keep it TUN-only; TUN
	// behaviour (including FakeIP) is unchanged.
	if includeRemote && settings.TunEnabled {
		dnsObj["reverse_mapping"] = true
	}
	if enableOptimistic {
		dnsObj["optimistic"] = true
	}
	return dnsObj, nil
}

func buildWireGuardEndpoint(c model.ProxyConfig, tag string) map[string]any {
	return topology.BuildWireGuardEndpoint(c.TopologyConfig(), tag, "")
}

func buildOpenVPNEndpoint(c model.ProxyConfig, tag string) map[string]any {
	return topology.BuildOpenVPNEndpoint(c.TopologyConfig(), tag, "")
}

func buildProxyOutbound(c model.ProxyConfig, tag, domainResolverTag, domainResolverStrategy string) map[string]any {
	return topology.BuildProxyOutbound(c.TopologyConfig(), string(c.Protocol), tag, domainResolverTag, domainResolverStrategy, "")
}

func buildRouteRules(r model.RoutingRule, availableRuleSets map[string]bool) []any {
	return buildRouteRulesWithDirectResolve(r, availableRuleSets, "", false)
}

// buildRouteRulesWithDirectResolve emits route rules for r, interleaving a pre-route `resolve`
// action (without a hardcoded `server`) immediately before each direct-bound domain/rule-set route
// rule so connections arriving as hostnames (e.g. HTTP/SOCKS5 mixed-in System Proxy) run through
// `dns.rules` (enabling local split-horizon DNS for campus/intranet hosts) once and only once.
func buildRouteRulesWithDirectResolve(
	r model.RoutingRule,
	availableRuleSets map[string]bool,
	directStrategy string,
	emitDirectResolve bool,
) []any {
	if isAndroidOnlyPackageRule(r) {
		return nil
	}
	domains := SplitTokens(r.Domains)
	suffixes := SplitTokens(r.DomainSuffixes)
	keywords := SplitTokens(r.DomainKeywords)
	cidrs := SplitTokens(r.IpCidrs)
	requestedRuleSets := SplitTokens(r.RuleSets)
	var ruleSets []string
	var domainRuleSets []string
	for _, rawTag := range requestedRuleSets {
		tag := strings.ToLower(strings.TrimSpace(rawTag))
		if availableRuleSets[tag] {
			ruleSets = append(ruleSets, tag)
			if !strings.HasPrefix(tag, "geoip-") {
				domainRuleSets = append(domainRuleSets, tag)
			}
		}
	}
	var ports []int
	for _, p := range SplitTokens(r.Ports) {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
			ports = append(ports, n)
		}
	}
	procNames := SplitTokens(r.ProcessNames)
	procPaths := SplitTokens(r.ProcessPaths)
	procRegexes := SplitTokens(r.ProcessPathRegexes)
	networks := ruleNetworks(r.Network)

	hasManualDomains := len(domains) > 0 || len(suffixes) > 0 || len(keywords) > 0
	hasManual := hasManualDomains || len(cidrs) > 0
	hasRS := len(ruleSets) > 0
	hasFilters := len(ports) > 0 || len(procNames) > 0 || len(procPaths) > 0 || len(procRegexes) > 0 || len(networks) > 0
	if !hasManual && !hasRS && !hasFilters {
		return nil
	}

	isDirect := strings.EqualFold(strings.TrimSpace(r.Outbound), "direct")
	applyFilters := func(obj map[string]any) {
		if len(ports) > 0 {
			obj["port"] = ports
		}
		if len(procNames) > 0 {
			obj["process_name"] = procNames
		}
		if len(procPaths) > 0 {
			obj["process_path"] = procPaths
		}
		if len(procRegexes) > 0 {
			obj["process_path_regex"] = procRegexes
		}
		if len(networks) == 1 {
			obj["network"] = networks[0]
		} else if len(networks) > 1 {
			obj["network"] = networks
		}
		if r.Invert {
			obj["invert"] = true
		}
	}
	applyCommon := func(obj map[string]any) {
		applyFilters(obj)
		if strings.EqualFold(r.Outbound, "block") {
			obj["action"] = "reject"
			if !r.AllowDrop {
				obj["no_drop"] = true
			}
			if r.RejectMethod != "" {
				obj["method"] = r.RejectMethod
			}
		} else {
			obj["action"] = "route"
			ob := strings.TrimSpace(r.Outbound)
			if ob == "" {
				ob = "direct"
			}
			obj["outbound"] = ob
		}
	}
	applyResolve := func(obj map[string]any) {
		applyFilters(obj)
		obj["action"] = "resolve"
		if directStrategy != "" {
			obj["strategy"] = directStrategy
		}
	}

	var out []any
	if hasRS {
		if emitDirectResolve && isDirect && len(domainRuleSets) > 0 {
			resObj := map[string]any{"rule_set": domainRuleSets}
			applyResolve(resObj)
			out = append(out, resObj)
		}
		obj := map[string]any{"rule_set": ruleSets}
		applyCommon(obj)
		out = append(out, obj)
	}
	if hasManual {
		if emitDirectResolve && isDirect && hasManualDomains {
			resObj := map[string]any{}
			if len(domains) > 0 {
				resObj["domain"] = domains
			}
			if len(suffixes) > 0 {
				resObj["domain_suffix"] = suffixes
			}
			if len(keywords) > 0 {
				resObj["domain_keyword"] = keywords
			}
			applyResolve(resObj)
			out = append(out, resObj)
		}
		obj := map[string]any{}
		if len(domains) > 0 {
			obj["domain"] = domains
		}
		if len(suffixes) > 0 {
			obj["domain_suffix"] = suffixes
		}
		if len(keywords) > 0 {
			obj["domain_keyword"] = keywords
		}
		if len(cidrs) > 0 {
			obj["ip_cidr"] = cidrs
		}
		applyCommon(obj)
		out = append(out, obj)
	}
	// Never silently drop missing rule_set constraints and emit a broadened filters-only rule
	// (e.g. process_name + missing rule_set must NOT become process_name-only direct).
	if len(requestedRuleSets) == 0 && !hasRS && !hasManual && hasFilters {
		obj := map[string]any{}
		applyCommon(obj)
		out = append(out, obj)
	}
	return out
}

func resolveEffectiveRuleOutbound(rawOutbound string, outboundMap map[string]string, primaryTag string) string {
	trimmed := strings.TrimSpace(rawOutbound)
	if trimmed == "" || strings.EqualFold(trimmed, "direct") {
		return "direct"
	}
	if strings.EqualFold(trimmed, "block") {
		return "block"
	}
	if outboundMap != nil {
		if mapped, ok := outboundMap[trimmed]; ok && mapped != "" {
			return mapped
		}
	}
	if strings.EqualFold(trimmed, "proxy") {
		if primaryTag != "" {
			return primaryTag
		}
		return "proxy"
	}
	return trimmed
}

// isGlobalQuicBlockRule returns true only for an unconstrained global UDP:443 block rule,
// ensuring app-specific, process-specific, domain-specific, or IP-specific UDP:443 block rules
// are never widened into a global QUIC block in GLOBAL mode.
func isGlobalQuicBlockRule(r model.RoutingRule) bool {
	return r.Enabled && !r.Invert &&
		strings.EqualFold(r.Outbound, "block") &&
		strings.EqualFold(strings.TrimSpace(r.Network), "udp") &&
		containsToken(SplitTokens(r.Ports), "443") &&
		len(SplitTokens(r.Domains)) == 0 &&
		len(SplitTokens(r.DomainSuffixes)) == 0 &&
		len(SplitTokens(r.DomainKeywords)) == 0 &&
		len(SplitTokens(r.IpCidrs)) == 0 &&
		len(SplitTokens(r.RuleSets)) == 0 &&
		len(SplitTokens(r.Packages)) == 0 && !hasProcessMatcher(r)
}

func ruleNetworks(raw string) []string {
	var networks []string
	for _, network := range SplitTokens(strings.ToLower(raw)) {
		switch network {
		case "tcp", "udp", "icmp":
			networks = append(networks, network)
		}
	}
	return networks
}

func hasProcessMatcher(r model.RoutingRule) bool {
	return len(SplitTokens(r.ProcessNames)) > 0 ||
		len(SplitTokens(r.ProcessPaths)) > 0 ||
		len(SplitTokens(r.ProcessPathRegexes)) > 0
}

// isAndroidOnlyPackageRule reports whether a synced rule constrains Android packages without
// any desktop process matcher; desktop cannot enforce Android package names, so applying its
// other fields alone would silently broaden the rule.
func isAndroidOnlyPackageRule(r model.RoutingRule) bool {
	return len(SplitTokens(r.Packages)) > 0 && !hasProcessMatcher(r)
}

func parsedPortSet(raw string) map[int]struct{} {
	tokens := SplitTokens(raw)
	if len(tokens) == 0 {
		return nil
	}
	out := make(map[int]struct{}, len(tokens))
	for _, p := range tokens {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
			out[n] = struct{}{}
		}
	}
	return out
}

func tokenSetLower(raw string) map[string]struct{} {
	tokens := SplitTokens(raw)
	if len(tokens) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(tokens))
	for _, t := range tokens {
		out[strings.ToLower(t)] = struct{}{}
	}
	return out
}

func setsIntersect[T comparable](a, b map[T]struct{}) bool {
	for k := range a {
		if _, ok := b[k]; ok {
			return true
		}
	}
	return false
}

// rulesCanOverlap conservatively checks whether traffic matched by a could also match a later rule b.
// Provably disjoint constraints (mutually exclusive TCP vs UDP, disjoint explicit port sets, or
// disjoint explicit process-name sets) return false; all other cases conservatively return true.
func rulesCanOverlap(a, b model.RoutingRule) bool {
	if a.Invert || b.Invert {
		return true
	}
	netA := strings.ToLower(strings.TrimSpace(a.Network))
	netB := strings.ToLower(strings.TrimSpace(b.Network))
	if (netA == "tcp" || netA == "udp") && (netB == "tcp" || netB == "udp") && netA != netB {
		return false
	}
	portsA := parsedPortSet(a.Ports)
	portsB := parsedPortSet(b.Ports)
	if len(portsA) > 0 && len(portsB) > 0 && !setsIntersect(portsA, portsB) {
		return false
	}
	if len(SplitTokens(a.ProcessPaths)) == 0 && len(SplitTokens(a.ProcessPathRegexes)) == 0 &&
		len(SplitTokens(b.ProcessPaths)) == 0 && len(SplitTokens(b.ProcessPathRegexes)) == 0 {
		procA := tokenSetLower(a.ProcessNames)
		procB := tokenSetLower(b.ProcessNames)
		if len(procA) > 0 && len(procB) > 0 && !setsIntersect(procA, procB) {
			return false
		}
	}
	return true
}

// validateRuleSetDependencies validates missing rule-set tags referenced by enabled rules.
// Whenever skipping an enabled non-direct rule (proxy, block, or policy group) can alter its
// effective outbound — either because finalOutbound differs OR because a lower-priority active
// rule that can overlap its traffic would capture it with a different outbound — reject the
// candidate config so traffic can never silently leak or bypass policy.
func validateRuleSetDependencies(
	enabledRules []model.RoutingRule,
	availableRuleSets map[string]bool,
	finalOutbound string,
	primaryTag string,
	outboundMap map[string]string,
) ([]string, error) {
	finalOut := resolveEffectiveRuleOutbound(finalOutbound, outboundMap, primaryTag)
	var warnings []string
	for i, r := range enabledRules {
		if !r.Enabled || isAndroidOnlyPackageRule(r) {
			continue
		}
		requested := SplitTokens(r.RuleSets)
		if len(requested) == 0 {
			continue
		}
		// The editor can add a rule set to an imported negated rule. Negating
		// two separate address branches would invert their union incorrectly.
		if r.Invert && (len(SplitTokens(r.Domains)) > 0 || len(SplitTokens(r.DomainSuffixes)) > 0 ||
			len(SplitTokens(r.DomainKeywords)) > 0 || len(SplitTokens(r.IpCidrs)) > 0) {
			return nil, fmt.Errorf("inverted rule %q cannot combine rule sets and address matchers", r.Name)
		}
		var missing []string
		seenMissing := make(map[string]bool)
		for _, rawTag := range requested {
			tag := strings.ToLower(strings.TrimSpace(rawTag))
			if tag == "" || availableRuleSets[tag] || seenMissing[tag] {
				continue
			}
			seenMissing[tag] = true
			missing = append(missing, tag)
		}
		if len(missing) == 0 {
			continue
		}
		label := strings.TrimSpace(r.Name)
		if label == "" {
			label = fmt.Sprintf("#%d", r.ID)
		}
		if r.Invert {
			return nil, fmt.Errorf("missing required rule-set(s) [%s] for inverted rule %q", strings.Join(missing, ", "), label)
		}
		ruleOut := resolveEffectiveRuleOutbound(r.Outbound, outboundMap, primaryTag)
		if !strings.EqualFold(ruleOut, "direct") {
			canAlterOutbound := !strings.EqualFold(ruleOut, finalOut)
			if !canAlterOutbound {
				for j := i + 1; j < len(enabledRules); j++ {
					later := enabledRules[j]
					if !later.Enabled || isAndroidOnlyPackageRule(later) {
						continue
					}
					laterOut := resolveEffectiveRuleOutbound(later.Outbound, outboundMap, primaryTag)
					if strings.EqualFold(laterOut, ruleOut) {
						continue
					}
					if !rulesCanOverlap(r, later) {
						continue
					}
					if len(buildRouteRules(later, availableRuleSets)) > 0 {
						canAlterOutbound = true
						break
					}
				}
			}
			if canAlterOutbound {
				return nil, fmt.Errorf(
					"missing required rule-set(s) [%s] for rule %q; download the rule-set or disable the rule",
					strings.Join(missing, ", "),
					label,
				)
			}
		}
		warnings = append(warnings, fmt.Sprintf("rule %q skipped missing rule-set(s): %s", label, strings.Join(missing, ", ")))
	}
	return warnings, nil
}

func SplitTokens(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ';'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func containsToken(tokens []string, target string) bool {
	for _, t := range tokens {
		if t == target {
			return true
		}
	}
	return false
}

func domainStrategyValue(opt string) string {
	switch strings.ToUpper(strings.TrimSpace(opt)) {
	case "PREFER_IPV4":
		return "prefer_ipv4"
	case "PREFER_IPV6":
		return "prefer_ipv6"
	case "IPV4_ONLY":
		return "ipv4_only"
	case "IPV6_ONLY":
		return "ipv6_only"
	default:
		return ""
	}
}

func ipv6DnsStrategy(mode string) string {
	switch strings.ToUpper(strings.TrimSpace(mode)) {
	case "DISABLE":
		return "ipv4_only"
	case "PREFER":
		return "prefer_ipv6"
	case "ONLY":
		return "ipv6_only"
	default:
		return "prefer_ipv4"
	}
}

func isIpLiteral(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" {
		return false
	}
	if strings.Contains(h, ":") {
		for _, r := range h {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') || r == ':' || r == '.') {
				return false
			}
		}
		return true
	}
	parts := strings.Split(h, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
