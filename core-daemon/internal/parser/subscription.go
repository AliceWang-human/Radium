package parser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/subscription"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

const (
	DefaultSubscriptionUA = subscription.DefaultUserAgent
	fallbackClashUA       = "clash-verge/v2.0.0"
	fallbackNekoBoxUA     = "NekoBox/Android/1.3.8 (Prefer ClashMeta Format)"
	fallbackSingBoxUA     = "sing-box/1.14.6"
	fallbackV2RayNUA      = "v2rayN/7.0"
)

func NormalizeStoredUserAgent(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	if lower == "hacbox/1.0 sing-box/1.14" ||
		strings.Contains(lower, "clash-verge/v2.2.3 mihomo/1.19 sing-box/") ||
		(strings.HasPrefix(lower, "hacbox/") && strings.Contains(lower, "prefer clashmeta format") && strings.Contains(lower, "sing-box/")) {
		return ""
	}
	return trimmed
}

type SubscriptionUserInfo struct {
	HasTotal, HasExpire, HasUpload, HasDownload bool
	Upload                                      int64
	Download                                    int64
	Total                                       int64
	ExpireMs                                    int64
}

type SubscriptionFetchResult struct {
	Title        string
	UserInfo     SubscriptionUserInfo
	Proxies      []ParsedProxy
	Warnings     []ImportIssue
	RawBody      string
	HasProviders bool // parse and resolve children even for a nodes-only URL
}

func FetchSubscription(ctx context.Context, rawURL string, proxyPort int) (*SubscriptionFetchResult, error) {
	return FetchSubscriptionWithOptions(ctx, rawURL, proxyPort, "", false)
}

func FetchSubscriptionWithOptions(
	ctx context.Context,
	rawURL string,
	proxyPort int,
	preferredUserAgent string,
	allowFullConfig bool,
) (*SubscriptionFetchResult, error) {
	return FetchSubscriptionForGroup(ctx, rawURL, proxyPort, preferredUserAgent, allowFullConfig, false)
}

// FetchSubscriptionForGroup keeps trying alternate User-Agents when a
// refresh would otherwise replace existing policies with a plain node list.
func FetchSubscriptionForGroup(
	ctx context.Context,
	rawURL string,
	proxyPort int,
	preferredUserAgent string,
	allowFullConfig, requirePolicies bool,
) (*SubscriptionFetchResult, error) {
	return FetchSubscriptionVia(ctx, rawURL, subscription.Route{ProxyPort: proxyPort}, preferredUserAgent, allowFullConfig, requirePolicies)
}

var ErrSubscriptionDownload = errors.New("subscription download failed")

func FetchSubscriptionVia(ctx context.Context, rawURL string, route subscription.Route, preferredUserAgent string, allowFullConfig, requirePolicies bool) (*SubscriptionFetchResult, error) {
	transport := route.Transport()
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		Timeout:   12 * time.Second,
	}

	cleanedPreferred := NormalizeStoredUserAgent(preferredUserAgent)
	candidates := []string{
		cleanedPreferred,
		DefaultSubscriptionUA,
		fallbackClashUA,
		fallbackNekoBoxUA,
		fallbackSingBoxUA,
		fallbackV2RayNUA,
	}
	seenUA := make(map[string]bool, len(candidates))
	userAgents := make([]string, 0, len(candidates))
	for _, ua := range candidates {
		if ua == "" || seenUA[ua] {
			continue
		}
		seenUA[ua] = true
		userAgents = append(userAgents, ua)
	}

	var lastErr error
	for _, ua := range userAgents {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSpace(rawURL), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", ua)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = errors.Join(ErrSubscriptionDownload, err)
			// Transport/DNS/timeout errors will not be cured by rotating User-Agent; fail fast
			// so the caller can immediately try proxy/direct fallback or surface the error.
			break
		}
		const maxBody = 16 << 20
		bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("%w: subscription HTTP %d", ErrSubscriptionDownload, resp.StatusCode)
			continue
		}
		if readErr != nil {
			lastErr = errors.Join(ErrSubscriptionDownload, readErr)
			continue
		}
		if len(bodyBytes) > maxBody {
			return nil, fmt.Errorf("subscription exceeds the size limit")
		}
		rawBody := subscription.DecodeEnvelope(string(bodyBytes))
		if requirePolicies {
			bundle, err := subscription.ParseFullConfig(rawBody)
			if rawBody != "" && err != nil && err != subscription.ErrNotFullConfig {
				// A malformed policy must not silently switch to another UA's
				// document or lose the location of the offending rule.
				return nil, InvalidDocument(rawBody, err)
			}
			// Keep the original document for review even if every rule was
			// unmappable. Trying another UA here would hide the conversion loss.
			if !bundle.HasFullConfig() && (bundle == nil || !bundle.BlocksFullImport) {
				lastErr = fmt.Errorf("subscription returned nodes without policies; existing configuration preserved")
				continue
			}
		}
		// Always reject routing-only sing-box JSON skeletons during network subscription fetch
		// (both NODES_ONLY and FULL_CONFIG) so fallback User-Agents are tried instead of saving
		// a placeholder CUSTOM node.
		report := inspectDecoded(rawBody, true)
		if report.Issue != "" && report.Issue != NoNodes && report.Issue != EmptyText {
			return nil, report.Issue
		}
		proxies := report.Nodes
		// A Clash feed may consist entirely of provider URLs. Keep it on
		// the structured path even when no routes were requested. Check a
		// real top-level mapping rather than matching a comment or label.
		hasProviders := false
		if strings.Contains(rawBody, "proxy-providers") {
			var doc struct {
				Providers map[string]any `yaml:"proxy-providers"`
			}
			hasProviders = subscription.DecodeClash(rawBody, &doc) == nil && len(doc.Providers) > 0
		}
		if len(proxies) == 0 && !hasProviders && !(allowFullConfig && looksLikeFullSubscriptionPayload(rawBody)) {
			lastErr = report.Issue
			continue
		}
		if len(proxies) > 0 && !hasProviders {
			var incompatible error
			for _, node := range proxies {
				incompatible = topology.CompatibilityError(node.Config)
				if incompatible == nil {
					break
				}
			}
			if incompatible != nil {
				lastErr = fmt.Errorf("no compatible subscription nodes: %w", incompatible)
				continue
			}
		}
		title := extractSubscriptionTitle(resp.Header, rawURL)
		userInfo := ParseUserInfoHeader(resp.Header.Get("Subscription-Userinfo"))
		return &SubscriptionFetchResult{
			Title:        title,
			UserInfo:     userInfo,
			Proxies:      proxies,
			Warnings:     report.Warnings,
			RawBody:      rawBody,
			HasProviders: hasProviders,
		}, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("failed to fetch subscription")
}

func looksLikeFullSubscriptionPayload(raw string) bool {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "{") {
		if IsRoutingOnlySingBoxJSON(trimmed) || IsRejectedOnlySingBoxJSON(trimmed) {
			return false
		}
		return strings.Contains(trimmed, `"outbounds"`) || strings.Contains(trimmed, `"endpoints"`)
	}
	return strings.Contains(trimmed, "proxy-providers:") ||
		strings.Contains(trimmed, "proxy-groups:") ||
		strings.Contains(trimmed, "proxies:")
}

func ParseUserInfoHeader(raw string) SubscriptionUserInfo {
	var info SubscriptionUserInfo
	for _, part := range strings.Split(raw, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || n < 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "upload":
			info.HasUpload = true
			info.Upload = n
		case "download":
			info.HasDownload = true
			info.Download = n
		case "total":
			info.HasTotal = true
			info.Total = n
		case "expire":
			info.HasExpire = true
			if n > 0 && n < 10_000_000_000 {
				info.ExpireMs = n * 1000
			} else {
				info.ExpireMs = n
			}
		}
	}
	return info
}

func extractSubscriptionTitle(h http.Header, rawURL string) string {
	if v := strings.TrimSpace(h.Get("Profile-Title")); v != "" {
		if strings.HasPrefix(v, "base64:") {
			if dec, err := subscription.DecodeBase64(strings.TrimPrefix(v, "base64:")); err == nil && strings.TrimSpace(dec) != "" {
				return strings.TrimSpace(dec)
			}
		}
		return v
	}
	if cd := h.Get("Content-Disposition"); cd != "" {
		reUTF8 := regexp.MustCompile(`(?i)filename\*=UTF-8''([^;\r\n]+)`)
		if m := reUTF8.FindStringSubmatch(cd); len(m) == 2 {
			if dec := subscription.PercentDecode(m[1]); dec != "" {
				return trimSubExt(dec)
			}
		}
		rePlain := regexp.MustCompile(`(?i)filename="?([^";\r\n]+)"?`)
		if m := rePlain.FindStringSubmatch(cd); len(m) == 2 {
			if dec := subscription.PercentDecode(m[1]); dec != "" {
				return trimSubExt(dec)
			}
		}
	}
	if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
		return u.Hostname()
	}
	return "Subscription"
}

func trimSubExt(s string) string {
	for _, ext := range []string{".yaml", ".yml", ".json", ".txt", ".conf"} {
		if strings.HasSuffix(strings.ToLower(s), ext) {
			return s[:len(s)-len(ext)]
		}
	}
	return s
}

func ParseSubscriptionContent(raw string) []ParsedProxy {
	return ParseSubscriptionContentWithOptions(raw, false)
}

func ParseSubscriptionContentWithOptions(raw string, nodesOnly bool) []ParsedProxy {
	return InspectContent(raw, nodesOnly).Nodes
}

// Surface unsafe conversions to the network refresh path before it can
// request a different format and silently replace the saved configuration.
func parseSubscriptionContent(raw string, nodesOnly bool) ([]ParsedProxy, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if trimmed == "" {
		return nil, nil
	}
	var out []ParsedProxy

	// 1. JSON (sing-box config, V2Ray config/array, or SIP008 array)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if res, err := parseJSONPayload(trimmed, nodesOnly); err != nil {
			return nil, err
		} else if len(res) > 0 {
			return deduplicateNames(res), nil
		}
	}

	// 2. WireGuard INI .conf
	if strings.Contains(trimmed, "[Interface]") && strings.Contains(trimmed, "[Peer]") {
		if wg, ok := parseWireGuardConf(trimmed); ok {
			return []ParsedProxy{*wg}, nil
		}
		return nil, fmt.Errorf("invalid WireGuard interface or peer configuration")
	}

	// 2b. OpenVPN .ovpn config
	if looksLikeOpenVPNConf(trimmed) {
		if ovpn, ok := parseOpenVPNConf(trimmed); ok {
			return []ParsedProxy{*ovpn}, nil
		}
	}

	// 3. Clash / Mihomo YAML
	if strings.Contains(trimmed, "proxies:") {
		if res, err := parseClashYAML(trimmed); err != nil {
			return nil, err
		} else if len(res) > 0 {
			return deduplicateNames(res), nil
		}
	}

	// 4. Plain multi-line share links
	for _, line := range strings.Split(trimmed, "\n") {
		if p, ok := ParseShareLink(line); ok {
			out = append(out, *p)
		}
	}
	if len(out) > 0 {
		return deduplicateNames(out), nil
	}

	// 5. Base64-encoded share links, Clash YAML, or JSON
	if dec, err := subscription.DecodeBase64(trimmed); err == nil && strings.TrimSpace(dec) != "" && dec != trimmed {
		cleanDec := strings.TrimSpace(strings.TrimPrefix(dec, "\uFEFF"))
		if strings.HasPrefix(cleanDec, "{") || strings.HasPrefix(cleanDec, "[") {
			if res, err := parseJSONPayload(cleanDec, nodesOnly); err != nil {
				return nil, err
			} else if len(res) > 0 {
				return deduplicateNames(res), nil
			}
		}
		if strings.Contains(cleanDec, "proxies:") {
			if res, err := parseClashYAML(cleanDec); err != nil {
				return nil, err
			} else if len(res) > 0 {
				return deduplicateNames(res), nil
			}
		}
		for _, line := range strings.Split(cleanDec, "\n") {
			if p, ok := ParseShareLink(line); ok {
				out = append(out, *p)
			}
		}
		if len(out) > 0 {
			return deduplicateNames(out), nil
		}
	}

	return nil, nil
}

type jsonExtractResult struct {
	peerError        error
	proxies          []ParsedProxy
	rejectedKnown    int
	hasUnknownCustom bool
}

func isRoutingSingBoxOutboundType(t string) bool {
	switch t {
	case "direct", "block", "dns", "selector", "urltest", "fallback":
		return true
	default:
		return false
	}
}

func isKnownSingBoxOutboundType(t string) bool {
	switch t {
	case "vless", "vmess", "shadowsocks", "trojan", "hysteria2", "hysteria",
		"anytls", "shadowtls", "ssh", "snell", "tuic", "naive",
		"shadowsocksr", "ssr", "juicity", "mieru", "trusttunnel", "masque",
		"socks", "http":
		return true
	default:
		return false
	}
}

func extractOutboundsFromJSONDocWithMeta(doc map[string]any) jsonExtractResult {
	var res jsonExtractResult
	if eps, ok := doc["endpoints"].([]any); ok {
		for _, epRaw := range eps {
			ep, ok := epRaw.(map[string]any)
			if !ok {
				continue
			}
			epType := strings.ToLower(strings.TrimSpace(strVal(ep["type"])))
			switch epType {
			case "openconnect":
				if p, ok := subscription.ParseOpenConnect(ep); ok {
					res.proxies = append(res.proxies, ParsedProxy{Name: p.Name, Config: p.Config})
				} else {
					res.rejectedKnown++
				}
			case "wireguard", "amneziawg":
				p, err := subscription.ParseSingBoxWireGuardEndpoint(ep)
				if err != nil {
					return jsonExtractResult{peerError: err, rejectedKnown: 1}
				}
				if p != nil {
					res.proxies = append(res.proxies, ParsedProxy{Name: p.Name, Config: p.Config})
				} else {
					res.rejectedKnown++
				}
			case "openvpn-client":
				if p, ok := subscription.ParseSingBoxOpenVPNEndpoint(ep); ok {
					res.proxies = append(res.proxies, ParsedProxy{Name: p.Name, Config: p.Config})
				} else {
					res.rejectedKnown++
				}
			default:
				if epType != "" {
					res.hasUnknownCustom = true
				}
			}
		}
	}
	if obs, ok := doc["outbounds"].([]any); ok {
		for _, obRaw := range obs {
			ob, ok := obRaw.(map[string]any)
			if !ok {
				continue
			}
			obType := strings.ToLower(strings.TrimSpace(strVal(ob["type"])))
			if isRoutingSingBoxOutboundType(obType) {
				continue
			}
			if p, ok := subscription.ParseSingBoxOutbound(ob, true); ok {
				res.proxies = append(res.proxies, ParsedProxy{Name: p.Name, Config: p.Config})
				continue
			}
			if v2Nodes := parseV2RayOutbound(ob); len(v2Nodes) > 0 {
				res.proxies = append(res.proxies, v2Nodes...)
				continue
			}
			if isKnownSingBoxOutboundType(obType) {
				res.rejectedKnown++
			} else if obType != "" {
				res.hasUnknownCustom = true
			}
		}
	}
	return res
}

func extractOutboundsFromJSONDoc(doc map[string]any) []ParsedProxy {
	return extractOutboundsFromJSONDocWithMeta(doc).proxies
}

func hasOnlyRoutingOutbounds(doc map[string]any) bool {
	obs, ok := doc["outbounds"].([]any)
	if !ok {
		return false
	}
	if eps, ok := doc["endpoints"].([]any); ok && len(eps) > 0 {
		return false
	}
	for _, obRaw := range obs {
		ob, ok := obRaw.(map[string]any)
		if !ok {
			return false
		}
		if !isRoutingSingBoxOutboundType(strings.ToLower(strings.TrimSpace(strVal(ob["type"])))) {
			return false
		}
	}
	return true
}

func IsRoutingOnlySingBoxJSON(raw string) bool {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if !strings.HasPrefix(trimmed, "{") {
		return false
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return false
	}
	if len(extractOutboundsFromJSONDoc(doc)) > 0 {
		return false
	}
	return hasOnlyRoutingOutbounds(doc)
}

// IsRejectedOnlySingBoxJSON reports whether raw is a sing-box JSON document containing
// zero valid nodes because recognized protocol entries failed validation.
func IsRejectedOnlySingBoxJSON(raw string) bool {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if !strings.HasPrefix(trimmed, "{") {
		return false
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return false
	}
	res := extractOutboundsFromJSONDocWithMeta(doc)
	return len(res.proxies) == 0 && res.rejectedKnown > 0
}

func parseJSONPayload(trimmed string, nodesOnly bool) ([]ParsedProxy, error) {
	// Array of V2Ray/sing-box configs (e.g. 3x-ui /json/) or SIP008 Shadowsocks array
	if strings.HasPrefix(trimmed, "[") {
		var arr []map[string]any
		if err := json.Unmarshal([]byte(trimmed), &arr); err == nil {
			var out []ParsedProxy
			for _, item := range arr {
				if item["outbounds"] != nil || item["endpoints"] != nil {
					res := extractOutboundsFromJSONDocWithMeta(item)
					if res.peerError != nil {
						return nil, res.peerError
					}
					out = append(out, res.proxies...)
					continue
				}
				if ttNode, ok := parseTrustTunnelSubscriptionJSON(item); ok {
					out = append(out, *ttNode)
					continue
				}
				server := strVal(item["server"])
				port := intVal(item["server_port"], 0)
				method := strVal(item["method"])
				pass := strVal(item["password"])
				if server == "" || port <= 0 || method == "" {
					continue
				}
				cfg := model.DefaultProxyConfig()
				cfg.Protocol = model.ProtocolShadowsocks
				cfg.Server = server
				cfg.ServerPort = port
				cfg.Method = topology.SSCipher(method)
				cfg.Password = pass
				cfg.Plugin = topology.SSPlugin(strVal(item["plugin"]))
				cfg.PluginOpts = topology.SSPluginOptions(cfg.Plugin, strVal(item["plugin_opts"]))
				name := firstNonEmpty(strVal(item["remarks"]), fmt.Sprintf("SS %s:%d", server, port))
				out = append(out, ParsedProxy{Name: name, Config: cfg})
			}
			return out, nil
		}
	}
	// sing-box or V2Ray / Xray config JSON
	var doc map[string]any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return nil, nil
	}
	// SIP008 wraps the legacy server array in a versioned object.
	if servers, ok := doc["servers"].([]any); ok && doc["outbounds"] == nil && doc["endpoints"] == nil {
		raw, _ := json.Marshal(servers)
		if nodes, err := parseJSONPayload(string(raw), nodesOnly); err != nil || len(nodes) > 0 {
			return nodes, err
		}
	}
	extracted := extractOutboundsFromJSONDocWithMeta(doc)
	if extracted.peerError != nil {
		return nil, extracted.peerError
	}
	if len(extracted.proxies) > 0 {
		return extracted.proxies, nil
	}
	if ttNode, ok := parseTrustTunnelSubscriptionJSON(doc); ok {
		return []ParsedProxy{*ttNode}, nil
	}
	if isIncompatibleV2RayJSON(doc) {
		return nil, nil
	}
	// Never bypass protocol validation by wrapping rejected known proxy/endpoint definitions as CUSTOM.
	if extracted.rejectedKnown > 0 {
		return nil, nil
	}
	// A subscription server may return only routing skeletons for one User-Agent and real nodes for another.
	if nodesOnly && hasOnlyRoutingOutbounds(doc) {
		return nil, nil
	}
	// Only wrap as Custom sing-box when the JSON actually uses sing-box schema (never V2Ray/Xray config JSON).
	if doc["inbounds"] != nil || doc["outbounds"] != nil || doc["endpoints"] != nil {
		cfg := model.DefaultProxyConfig()
		if err := model.ValidateCustomJSON(trimmed); err != nil {
			return nil, err
		}
		cfg.Protocol = model.ProtocolCustom
		cfg.RawSingBoxJson = trimmed
		return []ParsedProxy{{Name: "Custom sing-box", Config: cfg}}, nil
	}
	return nil, nil
}

// isIncompatibleV2RayJSON detects V2Ray / Xray full config JSONs (e.g. log.loglevel, routing,
// protocol-keyed outbounds/inbounds) that sing-box rejects if stored verbatim as ProtocolCustom.
func isIncompatibleV2RayJSON(doc map[string]any) bool {
	if logMap, ok := doc["log"].(map[string]any); ok {
		if _, hasLogLevel := logMap["loglevel"]; hasLogLevel {
			return true
		}
	}
	if _, hasRouting := doc["routing"]; hasRouting {
		if _, hasRoute := doc["route"]; !hasRoute {
			return true
		}
	}
	for _, key := range []string{"outbounds", "inbounds"} {
		if arr, ok := doc[key].([]any); ok {
			for _, elem := range arr {
				m, ok := elem.(map[string]any)
				if !ok {
					continue
				}
				if strVal(m["protocol"]) != "" && strVal(m["type"]) == "" {
					return true
				}
			}
		}
	}
	return false
}

// parseV2RayOutbound extracts individual proxy nodes from V2Ray / Xray JSON outbounds
// (vless, vmess, trojan, shadowsocks, socks, http) along with streamSettings TLS/Reality/transport.
func parseV2RayOutbound(ob map[string]any) []ParsedProxy {
	proto := strings.ToLower(strVal(ob["protocol"]))
	switch proto {
	case "", "freedom", "blackhole", "dns", "loopback", "direct", "block":
		return nil
	}
	settings, _ := ob["settings"].(map[string]any)
	if settings == nil {
		return nil
	}
	tag := strVal(ob["tag"])
	stream, _ := ob["streamSettings"].(map[string]any)

	applyStream := func(cfg *model.ProxyConfig) {
		if stream == nil {
			return
		}
		sec := strings.ToLower(strVal(stream["security"]))
		switch sec {
		case "tls":
			cfg.TlsEnabled = true
			if tlsMap, ok := stream["tlsSettings"].(map[string]any); ok {
				cfg.Sni = firstNonEmpty(strVal(tlsMap["serverName"]), cfg.Sni)
				cfg.AllowInsecure = boolVal(tlsMap["allowInsecure"])
				if alpn := anyToStringSlice(tlsMap["alpn"]); len(alpn) > 0 {
					cfg.Alpn = alpn
				}
				cfg.UtlsFingerprint = firstNonEmpty(strVal(tlsMap["fingerprint"]), cfg.UtlsFingerprint)
			}
		case "reality":
			cfg.TlsEnabled = true
			cfg.RealityEnabled = true
			if realMap, ok := stream["realitySettings"].(map[string]any); ok {
				cfg.Sni = firstNonEmpty(strVal(realMap["serverName"]), cfg.Sni)
				cfg.UtlsFingerprint = firstNonEmpty(strVal(realMap["fingerprint"]), cfg.UtlsFingerprint)
				cfg.RealityPublicKey = strVal(realMap["publicKey"])
				cfg.RealityShortId = strVal(realMap["shortId"])
			}
		}

		netType := strings.ToLower(strVal(stream["network"]))
		cfg.Transport = subscription.NormalizeTransport(netType)
		switch cfg.Transport {
		case "ws":
			if wsMap, ok := stream["wsSettings"].(map[string]any); ok {
				cfg.TransportPath = strVal(wsMap["path"])
				cfg.WsEarlyData = intVal(wsMap["maxEarlyData"], 0)
				cfg.WsEarlyDataHeader = strVal(wsMap["earlyDataHeaderName"])
				if h := strVal(wsMap["host"]); h != "" {
					cfg.TransportHost = h
				} else if hdrs, ok := wsMap["headers"].(map[string]any); ok {
					cfg.TransportHost = firstNonEmpty(strVal(hdrs["Host"]), strVal(hdrs["host"]))
				}
			}
		case "grpc":
			if grpcMap, ok := stream["grpcSettings"].(map[string]any); ok {
				cfg.GrpcServiceName = strVal(grpcMap["serviceName"])
			}
		case "httpupgrade":
			if upMap, ok := stream["httpupgradeSettings"].(map[string]any); ok {
				cfg.TransportPath = strVal(upMap["path"])
				cfg.TransportHost = strVal(upMap["host"])
			}
		case "http":
			if httpMap, ok := stream["httpSettings"].(map[string]any); ok {
				cfg.TransportPath = strVal(httpMap["path"])
				if hs := anyToStringSlice(httpMap["host"]); len(hs) > 0 {
					cfg.TransportHost = hs[0]
				}
			}
		case "xhttp":
			xMap, _ := stream["xhttpSettings"].(map[string]any)
			if xMap == nil {
				xMap, _ = stream["splithttpSettings"].(map[string]any)
			}
			if xMap != nil {
				cfg.TransportPath = strVal(xMap["path"])
				cfg.TransportHost = strVal(xMap["host"])
				cfg.XhttpMode = strVal(xMap["mode"])
				cfg.XhttpExtra = subscription.TransportExtra(xMap)
			}
		}
	}

	var out []ParsedProxy
	switch proto {
	case "vless", "vmess":
		vnext, _ := settings["vnext"].([]any)
		for _, vnRaw := range vnext {
			vn, ok := vnRaw.(map[string]any)
			if !ok {
				continue
			}
			server := strVal(vn["address"])
			port := intVal(vn["port"], 443)
			if server == "" {
				continue
			}
			users, _ := vn["users"].([]any)
			for _, uRaw := range users {
				u, ok := uRaw.(map[string]any)
				if !ok {
					continue
				}
				uuid := strVal(u["id"])
				if uuid == "" {
					continue
				}
				cfg := model.DefaultProxyConfig()
				cfg.Server = server
				cfg.ServerPort = port
				cfg.UUID = uuid
				if proto == "vless" {
					cfg.Protocol = model.ProtocolVLESS
					cfg.Flow = subscription.NormalizeLinkFlow(strVal(u["flow"]))
					cfg.VlessEncryption = strVal(u["encryption"])
					cfg.PacketEncoding = "xudp"
				} else {
					cfg.Protocol = model.ProtocolVMESS
					cfg.Security = firstNonEmpty(strVal(u["security"]), "auto")
					cfg.AlterID = intVal(u["alterId"], 0)
				}
				applyStream(&cfg)
				name := firstNonEmpty(tag, fmt.Sprintf("%s %s:%d", strings.ToUpper(proto), server, port))
				out = append(out, ParsedProxy{Name: name, Config: cfg})
			}
		}
	case "trojan", "shadowsocks", "socks", "http":
		servers, _ := settings["servers"].([]any)
		for _, srvRaw := range servers {
			srv, ok := srvRaw.(map[string]any)
			if !ok {
				continue
			}
			server := strVal(srv["address"])
			port := intVal(srv["port"], 443)
			if server == "" {
				continue
			}
			cfg := model.DefaultProxyConfig()
			cfg.Server = server
			cfg.ServerPort = port
			switch proto {
			case "trojan":
				cfg.Protocol = model.ProtocolTrojan
				cfg.Password = strVal(srv["password"])
				if cfg.Password == "" {
					continue
				}
				cfg.TlsEnabled = true
			case "shadowsocks":
				cfg.Protocol = model.ProtocolShadowsocks
				cfg.Method = topology.SSCipher(strVal(srv["method"]))
				cfg.Password = strVal(srv["password"])
			case "socks":
				cfg.Protocol = model.ProtocolSOCKS5
				if us, ok := srv["users"].([]any); ok && len(us) > 0 {
					if u, ok := us[0].(map[string]any); ok {
						cfg.Username = strVal(u["user"])
						cfg.Password = strVal(u["pass"])
					}
				}
			case "http":
				cfg.Protocol = model.ProtocolHTTP
				if us, ok := srv["users"].([]any); ok && len(us) > 0 {
					if u, ok := us[0].(map[string]any); ok {
						cfg.Username = strVal(u["user"])
						cfg.Password = strVal(u["pass"])
					}
				}
			}
			applyStream(&cfg)
			name := firstNonEmpty(tag, fmt.Sprintf("%s %s:%d", strings.ToUpper(proto), server, port))
			out = append(out, ParsedProxy{Name: name, Config: cfg})
		}
	}
	return out
}

func parseTrustTunnelSubscriptionJSON(doc map[string]any) (*ParsedProxy, bool) {
	if doc == nil {
		return nil, false
	}
	if doc["outbounds"] != nil || doc["inbounds"] != nil || doc["endpoints"] != nil || doc["servers"] != nil {
		return nil, false
	}
	hasMarker := false
	for _, k := range []string{
		"upstream_protocol", "skip_verification", "has_ipv6", "custom_sni",
		"tls_profile", "anti_dpi", "version", "dns_upstreams",
		"client_random_prefix", "client_random_auth_key",
	} {
		if _, ok := doc[k]; ok {
			hasMarker = true
			break
		}
	}
	if !hasMarker {
		return nil, false
	}
	if verRaw, exists := doc["version"]; exists && verRaw != nil {
		switch v := verRaw.(type) {
		case float64:
			if v < 0 || v != float64(int(v)) {
				return nil, false
			}
		case int:
			if v < 0 {
				return nil, false
			}
		default:
			return nil, false
		}
	}

	hostname := strings.TrimSpace(strVal(doc["hostname"]))
	username, userOK := doc["username"].(string)
	password, passOK := doc["password"].(string)
	rawAddr := strings.TrimSpace(strVal(doc["address"]))
	if rawAddr == "" {
		if addrs := anyToStringSlice(doc["addresses"]); len(addrs) > 0 {
			rawAddr = strings.TrimSpace(addrs[0])
		}
	}
	if !userOK || !passOK || hostname == "" || rawAddr == "" || username == "" || password == "" {
		return nil, false
	}

	server := hostname
	port := 443
	if h, pStr, err := net.SplitHostPort(rawAddr); err == nil {
		h = strings.TrimSpace(h)
		if h == "" {
			return nil, false
		}
		p, pErr := strconv.Atoi(strings.TrimSpace(pStr))
		if pErr != nil || p < 1 || p > 65535 {
			return nil, false
		}
		server = h
		port = p
	} else if strings.HasPrefix(rawAddr, "[") && strings.HasSuffix(rawAddr, "]") && len(rawAddr) > 2 {
		server = strings.TrimSpace(rawAddr[1 : len(rawAddr)-1])
		if server == "" {
			return nil, false
		}
	} else {
		if strings.Contains(rawAddr, ":") {
			return nil, false
		}
		server = rawAddr
	}

	upstreamQuic := false
	switch strings.ToLower(strings.TrimSpace(strVal(doc["upstream_protocol"]))) {
	case "", "http2", "h2":
		upstreamQuic = false
	case "http3", "h3":
		upstreamQuic = true
	default:
		return nil, false
	}

	tlsFp := ""
	switch strings.ToLower(strings.TrimSpace(strVal(doc["tls_profile"]))) {
	case "":
		tlsFp = ""
	case "chrome", "chrome_canary":
		tlsFp = "chrome"
	case "safari":
		tlsFp = "safari"
	case "firefox":
		tlsFp = "firefox"
	case "okhttp":
		tlsFp = "android"
	case "openssl", "boringssl":
		tlsFp = ""
	default:
		return nil, false
	}

	tlsCertPEM := ""
	if certRaw, exists := doc["certificate"]; exists && certRaw != nil {
		rawCertStr, isStr := certRaw.(string)
		if !isStr {
			return nil, false
		}
		if rawCert := strings.TrimSpace(rawCertStr); rawCert != "" {
			pemChain, ok := subscription.ParseTrustTunnelCertificate(rawCert)
			if !ok {
				return nil, false
			}
			tlsCertPEM = pemChain
		}
	}

	customSni := strings.TrimSpace(strVal(doc["custom_sni"]))
	displayName := strings.TrimSpace(strVal(doc["name"]))
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolTrustTunnel
	cfg.Server = server
	cfg.ServerPort = port
	cfg.Username = username
	cfg.Password = password
	cfg.TrustTunnelQuic = upstreamQuic
	cfg.CongestionControl = "bbr"
	cfg.TlsEnabled = true
	cfg.Sni = firstNonEmpty(customSni, hostname, server)
	cfg.TlsCertificate = tlsCertPEM
	cfg.UtlsFingerprint = tlsFp
	cfg.AllowInsecure = boolVal(doc["skip_verification"])
	name := firstNonEmpty(displayName, hostname, fmt.Sprintf("TrustTunnel %s:%d", server, port))
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseWireGuardConf(raw string) (*ParsedProxy, bool) {
	cfg := model.DefaultProxyConfig()
	seenAmnezia := make(map[string]struct{})
	section := ""
	var peers []any
	var peer map[string]any
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			section = strings.ToLower(t)
			if section == "[peer]" {
				peer = make(map[string]any)
				peers = append(peers, peer)
			}
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v, _, _ = strings.Cut(v, "#")
		v = strings.TrimSpace(v)
		switch section {
		case "[interface]":
			switch k {
			case "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4":
				if _, dup := seenAmnezia[k]; dup {
					return nil, false
				}
				seenAmnezia[k] = struct{}{}
				if v == "" {
					return nil, false
				}
				if cfg.WgAmnezia == nil {
					cfg.WgAmnezia = make(map[string]string)
				}
				cfg.WgAmnezia[k] = v
			case "i1", "i2", "i3", "i4", "i5":
				if _, dup := seenAmnezia[k]; dup {
					return nil, false
				}
				seenAmnezia[k] = struct{}{}
				if v == "" {
					continue
				}
				if cfg.WgAmnezia == nil {
					cfg.WgAmnezia = make(map[string]string)
				}
				cfg.WgAmnezia[k] = v
			case "privatekey":
				cfg.WgPrivateKey = v
			case "address":
				cfg.WgLocalAddresses = subscription.SplitCSV(v)
			case "mtu":
				if m, err := strconv.Atoi(v); err == nil && m >= 1280 {
					cfg.WgMtu = m
				}
			}
		case "[peer]":
			switch k {
			case "publickey":
				peer["public_key"] = v
			case "presharedkey":
				peer["pre_shared_key"] = v
			case "endpoint":
				host, port, err := subscription.SplitHostPort(v)
				if err != nil {
					return nil, false
				}
				peer["address"], peer["port"] = host, subscription.PortOrDefault(port, 0)
			case "allowedips":
				ips, _ := peer["allowed_ips"].([]string)
				peer["allowed_ips"] = append(ips, subscription.SplitCSV(v)...)
			case "persistentkeepalive":
				if strings.EqualFold(v, "off") {
					v = "0"
				}
				n, err := strconv.ParseUint(v, 10, 16)
				if err != nil {
					return nil, false
				}
				peer["persistent_keepalive_interval"] = n
			default:
				return nil, false
			}
		}
	}
	if len(cfg.WgAmnezia) > 0 && len(peers) != 1 {
		return nil, false
	}
	// Only legacy single-peer .conf files may omit AllowedIPs.
	_, explicit := peer["allowed_ips"]
	if len(peers) == 1 && !explicit {
		peer["allowed_ips"] = []string{"0.0.0.0/0", "::/0"}
	}
	p, err := subscription.ParseSingBoxWireGuardEndpoint(map[string]any{
		"peers": peers, "private_key": cfg.WgPrivateKey, "address": cfg.WgLocalAddresses, "mtu": cfg.WgMtu,
	})
	if err != nil || p == nil {
		return nil, false
	}
	if !explicit && len(peers) == 1 {
		p.Config.WgAllowedIPs = nil
	}
	p.Config.WgAmnezia = cfg.WgAmnezia
	return &ParsedProxy{Name: p.Name, Config: p.Config}, true
}

func looksLikeOpenVPNConf(raw string) bool {
	hasRemote := false
	hasOvpnMarker := false
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		lower := strings.ToLower(t)
		if strings.HasPrefix(lower, "remote ") {
			hasRemote = true
		}
		if lower == "client" || lower == "tls-client" || strings.HasPrefix(lower, "dev ") || strings.HasPrefix(lower, "proto ") ||
			strings.HasPrefix(lower, "peer-fingerprint ") || strings.HasPrefix(lower, "<peer-fingerprint>") ||
			strings.HasPrefix(lower, "<ca>") || strings.HasPrefix(lower, "<secret>") ||
			strings.HasPrefix(lower, "<tls-crypt>") || strings.HasPrefix(lower, "<tls-crypt-v2>") ||
			strings.HasPrefix(lower, "<tls-auth>") || strings.HasPrefix(lower, "<auth-user-pass>") {
			hasOvpnMarker = true
		}
	}
	return hasRemote && hasOvpnMarker
}

func parseOpenVPNConf(raw string) (*ParsedProxy, bool) {
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolOpenVPN
	cfg.OvpnMode = "tls"
	cfg.OvpnNetwork = "udp"
	cfg.ServerPort = 1194

	extractBlockRaw := func(tag string) string {
		openTag := "<" + tag + ">"
		closeTag := "</" + tag + ">"
		lower := strings.ToLower(raw)
		start := strings.Index(lower, openTag)
		if start < 0 {
			return ""
		}
		end := strings.Index(lower[start+len(openTag):], closeTag)
		if end < 0 {
			return ""
		}
		return raw[start+len(openTag) : start+len(openTag)+end]
	}
	extractBlock := func(tag string) string {
		return strings.TrimSpace(extractBlockRaw(tag))
	}

	cfg.OvpnCaCert = extractBlock("ca")
	cfg.OvpnClientCert = extractBlock("cert")
	cfg.OvpnClientKey = extractBlock("key")
	cfg.OvpnStaticKey = extractBlock("secret")
	if authBlock := strings.Trim(extractBlockRaw("auth-user-pass"), "\r\n"); authBlock != "" {
		lines := strings.Split(strings.ReplaceAll(authBlock, "\r\n", "\n"), "\n")
		if len(lines) >= 1 && strings.TrimSpace(lines[0]) != "" {
			cfg.Username = strings.TrimSpace(lines[0])
		}
		if len(lines) >= 2 {
			cfg.Password = strings.TrimRight(lines[1], "\r")
		}
	}
	if fpBlock := extractBlock("peer-fingerprint"); fpBlock != "" {
		for _, fpLine := range strings.Split(strings.ReplaceAll(fpBlock, "\r\n", "\n"), "\n") {
			fp := strings.TrimSpace(fpLine)
			if fp == "" || strings.HasPrefix(fp, "#") || strings.HasPrefix(fp, ";") {
				continue
			}
			if norm := topology.NormalizeOpenVPNPeerFingerprint(fp); norm != "" {
				cfg.OvpnPeerFingerprints = append(cfg.OvpnPeerFingerprints, norm)
			}
		}
	}
	if tc2 := extractBlock("tls-crypt-v2"); tc2 != "" {
		cfg.OvpnTlsCryptType = "tls_crypt_v2"
		cfg.OvpnTlsCryptKey = tc2
	} else if tc := extractBlock("tls-crypt"); tc != "" {
		cfg.OvpnTlsCryptType = "tls_crypt"
		cfg.OvpnTlsCryptKey = tc
	} else if ta := extractBlock("tls-auth"); ta != "" {
		cfg.OvpnTlsCryptType = "tls_auth"
		cfg.OvpnTlsCryptKey = ta
	}
	if cfg.OvpnStaticKey != "" && cfg.OvpnCaCert == "" && len(cfg.OvpnPeerFingerprints) == 0 {
		cfg.OvpnMode = "static_key"
	}

	inBlock := false
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		if strings.HasPrefix(t, "<") && strings.HasSuffix(t, ">") {
			inBlock = !strings.HasPrefix(t, "</")
			continue
		}
		if inBlock {
			continue
		}
		fields := strings.Fields(t)
		if len(fields) == 0 {
			continue
		}
		cmd := strings.ToLower(fields[0])
		switch cmd {
		case "remote":
			if len(fields) >= 2 && cfg.Server == "" {
				cfg.Server = fields[1]
				if len(fields) >= 3 {
					cfg.ServerPort = subscription.PortOrDefault(fields[2], cfg.ServerPort)
				}
				if len(fields) >= 4 {
					cfg.OvpnNetwork = normalizeOvpnProto(fields[3])
				}
			}
		case "port":
			if len(fields) >= 2 {
				cfg.ServerPort = subscription.PortOrDefault(fields[1], cfg.ServerPort)
			}
		case "proto":
			if len(fields) >= 2 {
				cfg.OvpnNetwork = normalizeOvpnProto(fields[1])
			}
		case "cipher":
			if len(fields) >= 2 {
				cfg.OvpnCipher = fields[1]
			}
		case "data-ciphers", "ncp-ciphers":
			if len(fields) >= 2 {
				var list []string
				for _, c := range strings.Split(fields[1], ":") {
					if s := strings.TrimSpace(c); s != "" {
						list = append(list, s)
					}
				}
				if len(list) > 0 {
					cfg.OvpnDataCiphers = list
				}
			}
		case "auth":
			if len(fields) >= 2 {
				cfg.OvpnAuth = fields[1]
			}
		case "key-direction":
			if len(fields) >= 2 {
				switch strings.ToLower(fields[1]) {
				case "0", "server":
					cfg.OvpnKeyDirection = "server"
				case "1", "client":
					cfg.OvpnKeyDirection = "client"
				}
			}
		case "verify-x509-name":
			if len(fields) >= 2 {
				cfg.Sni = strings.Trim(fields[1], "\"'")
			}
		case "peer-fingerprint":
			for _, fp := range fields[1:] {
				if strings.HasPrefix(fp, "#") || strings.HasPrefix(fp, ";") {
					break
				}
				if norm := topology.NormalizeOpenVPNPeerFingerprint(fp); norm != "" {
					cfg.OvpnPeerFingerprints = append(cfg.OvpnPeerFingerprints, norm)
				}
			}
		case "tun-mtu":
			if len(fields) >= 2 {
				if m, err := strconv.Atoi(fields[1]); err == nil && m >= 576 {
					cfg.OvpnMtu = m
				}
			}
		case "ifconfig":
			if len(fields) >= 2 {
				ip := fields[1]
				if !strings.Contains(ip, "/") {
					ip += "/32"
				}
				cfg.OvpnLocalAddresses = []string{ip}
			}
		}
	}
	cfg.OvpnPeerFingerprints = topology.NormalizeOpenVPNPeerFingerprints(cfg.OvpnPeerFingerprints)
	if cfg.OvpnStaticKey != "" && cfg.OvpnCaCert == "" && len(cfg.OvpnPeerFingerprints) == 0 {
		cfg.OvpnMode = "static_key"
	} else {
		cfg.OvpnMode = "tls"
	}
	if cfg.Server == "" {
		return nil, false
	}
	return &ParsedProxy{Name: fmt.Sprintf("OpenVPN %s:%d", cfg.Server, cfg.ServerPort), Config: cfg}, true
}

func normalizeOvpnProto(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tcp", "tcp-client", "tcp-server":
		return "tcp"
	case "tcp4", "tcp4-client":
		return "tcp4"
	case "tcp6", "tcp6-client":
		return "tcp6"
	case "udp4", "udp4-client":
		return "udp4"
	case "udp6", "udp6-client":
		return "udp6"
	default:
		return "udp"
	}
}

type clashDoc struct {
	Proxies []map[string]any `yaml:"proxies"`
	DNS     struct {
		ProxyServerNameserver       any            `yaml:"proxy-server-nameserver"`
		ProxyServerNameserverPolicy map[string]any `yaml:"proxy-server-nameserver-policy"`
		NameserverPolicy            map[string]any `yaml:"nameserver-policy"`
	} `yaml:"dns"`
}

func parseClashYAML(raw string) ([]ParsedProxy, error) {
	var doc clashDoc
	if err := subscription.DecodeClash(raw, &doc); err != nil || len(doc.Proxies) == 0 {
		return nil, nil
	}
	dnsCfg := subscription.NewClashDNSConfig(
		doc.DNS.ProxyServerNameserver,
		doc.DNS.ProxyServerNameserverPolicy,
		doc.DNS.NameserverPolicy,
	)
	var out []ParsedProxy
	for _, m := range doc.Proxies {
		p, err := subscription.ParseClashNode(m, dnsCfg, true)
		if err != nil {
			return nil, err
		}
		if p != nil {
			out = append(out, ParsedProxy{Name: p.Name, Config: p.Config})
		}
	}
	return out, nil
}

func boolVal(v any) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return subscription.IsTruthy(x)
	case int:
		return x != 0
	default:
		return false
	}
}

func anyToStringSlice(v any) []string {
	if v == nil {
		return nil
	}
	switch x := v.(type) {
	case string:
		return subscription.SplitCSV(x)
	case []any:
		var out []string
		for _, item := range x {
			if s := strVal(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return x
	}
	return nil
}

func deduplicateNames(items []ParsedProxy) []ParsedProxy {
	counts := make(map[string]int, len(items))
	out := make([]ParsedProxy, len(items))
	for i, it := range items {
		base := strings.TrimSpace(it.Name)
		if base == "" {
			base = fmt.Sprintf("Node %d", i+1)
		}
		c := counts[base]
		counts[base] = c + 1
		if c > 0 {
			it.Name = fmt.Sprintf("%s (%d)", base, c+1)
		} else {
			it.Name = base
		}
		out[i] = it
	}
	return out
}
