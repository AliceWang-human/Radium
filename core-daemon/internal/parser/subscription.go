package parser

import (
	"context"
	"encoding/json"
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
	DefaultSubscriptionUA = "HacBox/0.2.5 (Prefer ClashMeta Format; clash-verge; mihomo)"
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
	Title    string
	UserInfo SubscriptionUserInfo
	Proxies  []ParsedProxy
	RawBody  string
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
	transport := &http.Transport{
		Proxy: nil,
	}
	defer transport.CloseIdleConnections()
	if proxyPort > 0 {
		if pu, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", proxyPort)); err == nil {
			transport.Proxy = http.ProxyURL(pu)
		}
	}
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
			lastErr = err
			// Transport/DNS/timeout errors will not be cured by rotating User-Agent; fail fast
			// so the caller can immediately try proxy/direct fallback or surface the error.
			break
		}
		const maxBody = 16 << 20
		bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("subscription HTTP %d", resp.StatusCode)
			continue
		}
		if readErr != nil {
			lastErr = readErr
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
				return nil, err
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
		proxies, err := parseSubscriptionContent(rawBody, true)
		if err != nil {
			return nil, err
		}
		if len(proxies) == 0 && !(allowFullConfig && looksLikeFullSubscriptionPayload(rawBody)) {
			lastErr = fmt.Errorf("no valid proxy nodes found in subscription")
			continue
		}
		if len(proxies) > 0 && !(allowFullConfig && strings.Contains(rawBody, "proxy-providers:")) {
			var incompatible error
			for _, node := range proxies {
				incompatible = topology.CompatibilityError(node.Config.TopologyConfig())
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
			Title:    title,
			UserInfo: userInfo,
			Proxies:  proxies,
			RawBody:  rawBody,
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
			if dec, err := decodeBase64Flexible(strings.TrimPrefix(v, "base64:")); err == nil && strings.TrimSpace(dec) != "" {
				return strings.TrimSpace(dec)
			}
		}
		return v
	}
	if cd := h.Get("Content-Disposition"); cd != "" {
		reUTF8 := regexp.MustCompile(`(?i)filename\*=UTF-8''([^;\r\n]+)`)
		if m := reUTF8.FindStringSubmatch(cd); len(m) == 2 {
			if dec := percentDecode(m[1]); dec != "" {
				return trimSubExt(dec)
			}
		}
		rePlain := regexp.MustCompile(`(?i)filename="?([^";\r\n]+)"?`)
		if m := rePlain.FindStringSubmatch(cd); len(m) == 2 {
			if dec := percentDecode(m[1]); dec != "" {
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
	nodes, _ := parseSubscriptionContent(raw, nodesOnly)
	return nodes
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
	if dec, err := decodeBase64Flexible(trimmed); err == nil && strings.TrimSpace(dec) != "" && dec != trimmed {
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
					c := p.Config
					cfg := model.DefaultProxyConfig()
					cfg.Protocol = model.ProtocolOpenConnect
					cfg.Server, cfg.ServerPort = c.Server, c.ServerPort
					cfg.Username, cfg.Password = c.Username, c.Password
					cfg.Sni, cfg.AllowInsecure = c.Sni, c.AllowInsecure
					cfg.OcPath, cfg.OcFlavor, cfg.OcAuthGroup = c.OcPath, c.OcFlavor, c.OcAuthGroup
					cfg.OcCookie, cfg.OcNoUdp = c.OcCookie, c.OcNoUdp
					cfg.OcFingerprint, cfg.OcCa = c.OcFingerprint, c.OcCa
					cfg.OcCertificate, cfg.OcKey = c.OcCertificate, c.OcKey
					res.proxies = append(res.proxies, ParsedProxy{Name: p.Name, Config: cfg})
				} else {
					res.rejectedKnown++
				}
			case "wireguard", "amneziawg":
				p, err := subscription.ParseSingBoxWireGuardEndpoint(ep)
				if err != nil {
					return jsonExtractResult{peerError: err, rejectedKnown: 1}
				}
				if p != nil {
					res.proxies = append(res.proxies, ParsedProxy{Name: p.Name, Config: model.FromTopologyConfig(p.Config)})
				} else {
					res.rejectedKnown++
				}
			case "openvpn-client":
				if p, ok := parseSingBoxOpenVPN(ep); ok {
					res.proxies = append(res.proxies, *p)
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
			if p, ok := parseSingBoxOutbound(ob); ok {
				res.proxies = append(res.proxies, *p)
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
				cfg.Method = normalizeSsCipher(method)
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
					cfg.Flow = normalizeVlessFlow(strVal(u["flow"]))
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
				cfg.Method = normalizeSsCipher(strVal(srv["method"]))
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
			pemChain, ok := parseStrictCertPEMOrDER(rawCert)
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

func parseSingBoxOpenVPN(ep map[string]any) (*ParsedProxy, bool) {
	server := strings.TrimSpace(strVal(ep["server"]))
	port := intVal(ep["server_port"], 1194)
	if server == "" {
		if servers, ok := ep["servers"].([]any); ok && len(servers) > 0 {
			if first, ok := servers[0].(map[string]any); ok {
				server = strings.TrimSpace(strVal(first["server"]))
				port = intVal(first["server_port"], 1194)
			}
		}
	}
	if server == "" {
		return nil, false
	}
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolOpenVPN
	cfg.Server = server
	cfg.ServerPort = port
	cfg.OvpnMode = firstNonEmpty(strVal(ep["mode"]), "tls")
	cfg.OvpnNetwork = firstNonEmpty(strVal(ep["network"]), "udp")
	cfg.Username = strVal(ep["username"])
	cfg.Password = strVal(ep["password"])
	cfg.OvpnStaticKey = strings.Join(anyToStringSlice(ep["static_key"]), "\n")
	cfg.OvpnKeyDirection = strVal(ep["key_direction"])
	cfg.OvpnCipher = strVal(ep["cipher"])
	cfg.OvpnDataCiphers = anyToStringSlice(ep["data_ciphers"])
	cfg.OvpnAuth = strVal(ep["auth"])
	cfg.OvpnLocalAddresses = anyToStringSlice(ep["address"])
	cfg.OvpnMtu = intVal(ep["mtu"], 0)
	if tlsMap, ok := ep["tls"].(map[string]any); ok {
		cfg.Sni = strVal(tlsMap["server_name"])
		cfg.OvpnCaCert = strings.Join(anyToStringSlice(tlsMap["certificate"]), "\n")
		cfg.OvpnPeerFingerprints = topology.NormalizeOpenVPNPeerFingerprints(anyToStringSlice(tlsMap["peer_fingerprint"]))
		cfg.OvpnClientCert = strings.Join(anyToStringSlice(tlsMap["client_certificate"]), "\n")
		cfg.OvpnClientKey = strings.Join(anyToStringSlice(tlsMap["client_key"]), "\n")
		if strings.EqualFold(strVal(tlsMap["certificate_profile"]), "insecure") {
			cfg.AllowInsecure = true
		}
		if cw, ok := tlsMap["control_wrap"].(map[string]any); ok {
			cfg.OvpnTlsCryptType = strVal(cw["type"])
			cfg.OvpnTlsCryptKey = strings.Join(anyToStringSlice(cw["key"]), "\n")
			if dir := strVal(cw["direction"]); dir != "" {
				cfg.OvpnKeyDirection = dir
			}
		}
	}
	name := firstNonEmpty(strVal(ep["tag"]), fmt.Sprintf("OpenVPN %s:%d", server, port))
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseSingBoxOutbound(ob map[string]any) (*ParsedProxy, bool) {
	t := strings.ToLower(strVal(ob["type"]))
	switch t {
	case "direct", "block", "dns", "selector", "urltest", "":
		return nil, false
	}
	server := strVal(ob["server"])
	port := intVal(ob["server_port"], 0)
	realm, hasRealm := ob["realm"].(map[string]any)
	if t == "hysteria2" && hasRealm {
		server, port = subscription.GatewayAddress(strVal(realm["server_url"]))
	}
	if t == "hysteria2" && !hasRealm && port <= 0 {
		port = subscription.Hysteria2DisplayPort(ob["server_ports"])
	}
	if port <= 0 && t == "mieru" {
		port = parseFirstPortFromPortsSpec(strVal(ob["port_range"]))
	}
	if port <= 0 {
		if t == "masque" {
			port = 2408
		} else {
			port = 443
		}
	}
	if server == "" {
		return nil, false
	}
	cfg := model.DefaultProxyConfig()
	cfg.Server = server
	cfg.ServerPort = port
	cfg.TCPOnly = subscription.SingBoxTCPOnly(ob["network"])
	name := firstNonEmpty(strVal(ob["tag"]), fmt.Sprintf("%s %s:%d", strings.ToUpper(t), server, port))

	switch t {
	case "vless":
		cfg.Protocol = model.ProtocolVLESS
		cfg.VlessEncryption = strVal(ob["encryption"])
		cfg.UUID = strVal(ob["uuid"])
		cfg.Flow = normalizeVlessFlow(strVal(ob["flow"]))
		cfg.PacketEncoding = firstNonEmpty(strVal(ob["packet_encoding"]), "xudp")
	case "vmess":
		cfg.Protocol = model.ProtocolVMESS
		cfg.UUID = strVal(ob["uuid"])
		cfg.Security = firstNonEmpty(strVal(ob["security"]), "auto")
		cfg.AlterID = intVal(ob["alter_id"], 0)
	case "shadowsocks":
		cfg.Protocol = model.ProtocolShadowsocks
		cfg.Method = normalizeSsCipher(strVal(ob["method"]))
		cfg.Password = strVal(ob["password"])
		cfg.Plugin = topology.SSPlugin(strVal(ob["plugin"]))
		cfg.PluginOpts = topology.SSPluginOptions(cfg.Plugin, strVal(ob["plugin_opts"]))
		cfg.SsUotVersion = subscription.UOTVersion(ob["udp_over_tcp"])
	case "trojan":
		cfg.Protocol = model.ProtocolTrojan
		cfg.Password = strVal(ob["password"])
		cfg.TlsEnabled = true
	case "hysteria2":
		cfg.Protocol = model.ProtocolHysteria2
		cfg.RealmUrl = strVal(realm["server_url"])
		cfg.RealmId = strVal(realm["realm_id"])
		cfg.RealmToken = strVal(realm["token"])
		cfg.RealmStun = anyToStringSlice(realm["stun_servers"])
		cfg.RealmIpVersion = intVal(realm["ip_version"], 0)
		cfg.Password = strVal(ob["password"])
		cfg.UpMbps = intVal(ob["up_mbps"], 0)
		cfg.DownMbps = intVal(ob["down_mbps"], 0)
		cfg.ServerPorts = anyToStringSlice(ob["server_ports"])
		cfg.HopInterval = strVal(ob["hop_interval"])
		if upper := strVal(ob["hop_interval_max"]); upper != "" && cfg.HopInterval != "" {
			cfg.HopInterval += "-" + upper
		}
		cfg.TlsEnabled = true
		if obfs, ok := ob["obfs"].(map[string]any); ok {
			cfg.ObfsType = strVal(obfs["type"])
			cfg.ObfsPassword = strVal(obfs["password"])
		}
	case "hysteria":
		cfg.Protocol = model.ProtocolHysteria
		cfg.Password = firstNonEmpty(strVal(ob["auth_str"]), strVal(ob["auth"]))
		cfg.UpMbps = intVal(ob["up_mbps"], parseMbps(strVal(ob["up"])))
		cfg.DownMbps = intVal(ob["down_mbps"], parseMbps(strVal(ob["down"])))
		if cfg.UpMbps <= 0 {
			cfg.UpMbps = 50
		}
		if cfg.DownMbps <= 0 {
			cfg.DownMbps = 100
		}
		cfg.ObfsPassword = strVal(ob["obfs"])
		cfg.ServerPorts = anyToStringSlice(ob["server_ports"])
		cfg.HopInterval = strVal(ob["hop_interval"])
		if upper := strVal(ob["hop_interval_max"]); upper != "" && cfg.HopInterval != "" {
			cfg.HopInterval += "-" + upper
		}
		cfg.TlsEnabled = true
	case "anytls":
		cfg.Protocol = model.ProtocolAnyTLS
		cfg.Password = strVal(ob["password"])
		cfg.IdleSessionCheckInterval = strVal(ob["idle_session_check_interval"])
		cfg.IdleSessionTimeout = strVal(ob["idle_session_timeout"])
		cfg.MinIdleSession = intVal(ob["min_idle_session"], 0)
		cfg.TlsEnabled = true
	case "shadowtls":
		cfg.Protocol = model.ProtocolShadowTLS
		ver := intVal(ob["version"], 3)
		if ver < 1 || ver > 3 {
			ver = 3
		}
		cfg.ProtocolVersion = ver
		cfg.Password = strVal(ob["password"])
		cfg.TlsEnabled = true
	case "ssh":
		cfg.Protocol = model.ProtocolSSH
		cfg.Username = firstNonEmpty(strVal(ob["user"]), "root")
		cfg.Password = strVal(ob["password"])
		if pks := anyToStringSlice(ob["private_key"]); len(pks) > 0 {
			cfg.SshPrivateKey = strings.Join(pks, "\n")
		}
		cfg.SshPrivateKeyPassphrase = strVal(ob["private_key_passphrase"])
		cfg.SshHostKey = anyToStringSlice(ob["host_key"])
		cfg.SshClientVersion = strVal(ob["client_version"])
	case "snell":
		cfg.Protocol = model.ProtocolSnell
		ver := 4
		if intVal(ob["version"], 4) == 6 {
			ver = 6
		}
		cfg.ProtocolVersion = ver
		cfg.Password = strVal(ob["psk"])
		cfg.SnellUserKey = strVal(ob["userkey"])
		cfg.SnellReuse = boolVal(ob["reuse"])
		cfg.ObfsType = strVal(ob["obfs_mode"])
		cfg.TransportHost = strVal(ob["obfs_host"])
		cfg.SnellMode = strVal(ob["mode"])
	case "tuic":
		cfg.Protocol = model.ProtocolTUIC
		cfg.UUID = strVal(ob["uuid"])
		cfg.Password = strVal(ob["password"])
		cfg.CongestionControl = firstNonEmpty(strVal(ob["congestion_control"]), "bbr")
		cfg.UdpRelayMode = firstNonEmpty(strVal(ob["udp_relay_mode"]), "native")
		cfg.ZeroRttHandshake = boolVal(ob["zero_rtt_handshake"])
		cfg.TlsEnabled = true
	case "naive":
		cfg.Protocol = model.ProtocolNaive
		cfg.Username = strVal(ob["username"])
		cfg.Password = strVal(ob["password"])
		cfg.NaiveQuic = boolVal(ob["quic"])
		cfg.NaiveInsecureConcurrency = intVal(ob["insecure_concurrency"], 0)
		if uotMap, ok := ob["udp_over_tcp"].(map[string]any); ok {
			cfg.NaiveUot = boolVal(uotMap["enabled"])
		} else if boolVal(ob["udp_over_tcp"]) {
			cfg.NaiveUot = true
		}
		cfg.TlsEnabled = true
	case "shadowsocksr", "ssr":
		cfg.Protocol = model.ProtocolShadowsocksR
		cfg.Method = firstNonEmpty(strVal(ob["method"]), "aes-256-cfb")
		cfg.Password = strVal(ob["password"])
		cfg.SsrProtocol = firstNonEmpty(strVal(ob["protocol"]), "origin")
		cfg.SsrProtocolParam = strVal(ob["protocol_param"])
		cfg.SsrObfs = firstNonEmpty(strVal(ob["obfs"]), "plain")
		cfg.SsrObfsParam = strVal(ob["obfs_param"])
	case "juicity":
		cfg.Protocol = model.ProtocolJuicity
		cfg.UUID = strVal(ob["uuid"])
		cfg.Password = strVal(ob["password"])
		cfg.CongestionControl = firstNonEmpty(strVal(ob["congestion_control"]), "bbr")
		cfg.JuicityPinnedCertSha256 = strVal(ob["pinned_certchain_sha256"])
		cfg.TlsEnabled = true
	case "mieru":
		cfg.Protocol = model.ProtocolMieru
		cfg.MieruPortRange = strVal(ob["port_range"])
		cfg.MieruTransport = firstNonEmpty(strings.ToUpper(strVal(ob["transport"])), "TCP")
		cfg.Username = strVal(ob["username"])
		cfg.Password = strVal(ob["password"])
		cfg.MieruMultiplexing = strVal(ob["multiplexing"])
		cfg.MieruHandshakeMode = strVal(ob["handshake_mode"])
		cfg.MieruTrafficPattern = strVal(ob["traffic_pattern"])
		cfg.MieruMtu = intVal(ob["mtu"], 0)
		if dMap, ok := ob["dialer"].(map[string]any); ok {
			cfg.MieruDialerProtocol = strings.ToLower(strings.TrimSpace(strVal(dMap["protocol"])))
			cfg.MieruDialerHost = strings.TrimSpace(strVal(dMap["host"]))
			cfg.MieruDialerPort = intVal(dMap["port"], 0)
			cfg.MieruDialerUdpAssociate = boolVal(dMap["socks5_udp_associate"])
			cfg.MieruDialerUsername = strVal(dMap["username"])
			cfg.MieruDialerPassword = strVal(dMap["password"])
		}
	case "trusttunnel":
		cfg.Protocol = model.ProtocolTrustTunnel
		cfg.Username = strVal(ob["username"])
		cfg.Password = strVal(ob["password"])
		cfg.TrustTunnelQuic = boolVal(ob["quic"])
		cfg.TrustTunnelHealthCheck = boolVal(ob["health_check"])
		cfg.CongestionControl = firstNonEmpty(strVal(ob["congestion_control"]), "bbr")
		cfg.TlsEnabled = true
	case "masque":
		cfg.Protocol = model.ProtocolMasque
		cfg.MasquePrivateKey = strVal(ob["private_key"])
		cfg.MasquePublicKey = strVal(ob["public_key"])
		cfg.MasqueLocalAddresses = anyToStringSlice(ob["local_address"])
		cfg.MasqueUri = firstNonEmpty(strVal(ob["uri"]), "https://cloudflareaccess.com")
		cfg.MasqueMtu = intVal(ob["mtu"], 1280)
		cfg.CongestionControl = firstNonEmpty(strVal(ob["congestion_control"]), "bbr")
		cfg.TlsEnabled = true
	case "socks":
		cfg.Protocol = model.ProtocolSOCKS5
		cfg.SocksVersion = firstNonEmpty(strVal(ob["version"]), "5")
		cfg.Username = strVal(ob["username"])
		cfg.Password = strVal(ob["password"])
	case "http":
		cfg.Protocol = model.ProtocolHTTP
		cfg.Username = strVal(ob["username"])
		cfg.Password = strVal(ob["password"])
	default:
		return nil, false
	}

	if tlsMap, ok := ob["tls"].(map[string]any); ok && boolVal(tlsMap["enabled"]) {
		cfg.TlsEnabled = true
		cfg.Sni = strVal(tlsMap["server_name"])
		cfg.AllowInsecure = boolVal(tlsMap["insecure"])
		cfg.TlsCertificate = strings.Join(anyToStringSlice(tlsMap["certificate"]), "\n")
		cfg.Alpn = anyToStringSlice(tlsMap["alpn"])
		if utlsMap, ok := tlsMap["utls"].(map[string]any); ok && boolVal(utlsMap["enabled"]) {
			cfg.UtlsFingerprint = strVal(utlsMap["fingerprint"])
		}
		if realMap, ok := tlsMap["reality"].(map[string]any); ok && boolVal(realMap["enabled"]) {
			cfg.RealityEnabled = true
			cfg.RealityPublicKey = strVal(realMap["public_key"])
			cfg.RealityShortId = strVal(realMap["short_id"])
		}
		if echMap, ok := tlsMap["ech"].(map[string]any); ok && boolVal(echMap["enabled"]) {
			cfg.EchEnabled = true
			if cfgs := anyToStringSlice(echMap["config"]); len(cfgs) > 0 {
				cfg.EchConfig = strings.Join(cfgs, "\n")
			}
			cfg.EchQueryServerName = strVal(echMap["query_server_name"])
		}
	}
	if muxMap, ok := ob["multiplex"].(map[string]any); ok && boolVal(muxMap["enabled"]) {
		cfg.MuxEnabled = true
		cfg.MuxProtocol = firstNonEmpty(strVal(muxMap["protocol"]), "h2mux")
		cfg.MuxMaxConnections = intVal(muxMap["max_connections"], 0)
		cfg.MuxMinStreams = intVal(muxMap["min_streams"], 0)
		cfg.MuxMaxStreams = intVal(muxMap["max_streams"], 0)
		cfg.MuxPadding = boolVal(muxMap["padding"])
	}
	if trMap, ok := ob["transport"].(map[string]any); ok {
		cfg.Transport = subscription.NormalizeTransport(strVal(trMap["type"]))
		cfg.TransportPath = strVal(trMap["path"])
		cfg.WsEarlyData = intVal(trMap["max_early_data"], 0)
		cfg.WsEarlyDataHeader = strVal(trMap["early_data_header_name"])
		cfg.GrpcServiceName = strVal(trMap["service_name"])
		cfg.XhttpMode = strVal(trMap["mode"])
		cfg.XhttpExtra = subscription.TransportExtra(trMap)
		cfg.HttpMethod = strVal(trMap["method"])
		cfg.TransportHost, cfg.TransportHeaders = subscription.TransportHeaders(trMap["headers"])
		if hosts := anyToStringSlice(trMap["host"]); len(hosts) > 0 {
			cfg.TransportHost = hosts[0]
		}
	}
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
				cfg.WgLocalAddresses = splitCSV(v)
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
				host, port, err := splitHostPort(v)
				if err != nil {
					return nil, false
				}
				peer["address"], peer["port"] = host, parsePortOrDefault(port, 0)
			case "allowedips":
				ips, _ := peer["allowed_ips"].([]string)
				peer["allowed_ips"] = append(ips, splitCSV(v)...)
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
	return &ParsedProxy{Name: p.Name, Config: model.FromTopologyConfig(p.Config)}, true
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
					cfg.ServerPort = parsePortOrDefault(fields[2], cfg.ServerPort)
				}
				if len(fields) >= 4 {
					cfg.OvpnNetwork = normalizeOvpnProto(fields[3])
				}
			}
		case "port":
			if len(fields) >= 2 {
				cfg.ServerPort = parsePortOrDefault(fields[1], cfg.ServerPort)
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
		p, err := parseClashProxyMap(m, dnsCfg)
		if err != nil {
			return nil, err
		}
		if p != nil {
			out = append(out, *p)
		}
	}
	return out, nil
}

func parseClashProxyMap(m map[string]any, dnsCfg subscription.ClashDNSConfig) (*ParsedProxy, error) {
	t := strings.ToLower(strings.TrimSpace(strVal(m["type"])))
	if t == "wireguard" {
		node, err := subscription.ParseClashWireGuard(m, dnsCfg)
		if err != nil || node == nil {
			return nil, err
		}
		return &ParsedProxy{Name: node.Name, Config: model.FromTopologyConfig(node.Config)}, nil
	}
	server := strVal(m["server"])
	port := intVal(m["port"], 0)
	if port <= 0 {
		port = parseFirstPortFromPortsSpec(firstNonEmpty(strVal(m["ports"]), strVal(m["port-range"])))
	}
	if server == "" || port <= 0 {
		return nil, nil
	}
	name := firstNonEmpty(strVal(m["name"]), fmt.Sprintf("%s %s:%d", strings.ToUpper(t), server, port))
	cfg := model.DefaultProxyConfig()
	cfg.Server = server
	cfg.ServerPort = port
	cfg.TCPOnly = subscription.ClashTCPOnly(m["udp"])
	cfg.ServerDns, cfg.ServerDnsFallbacks = dnsCfg.Resolvers(server)
	cfg.AllowInsecure = boolVal(m["skip-cert-verify"])
	cfg.UtlsFingerprint = strVal(m["client-fingerprint"])
	cfg.Alpn = anyToStringSlice(m["alpn"])

	switch t {
	case "vless":
		cfg.Protocol = model.ProtocolVLESS
		cfg.VlessEncryption = strVal(m["encryption"])
		cfg.UUID = strVal(m["uuid"])
		cfg.Flow = normalizeVlessFlow(strVal(m["flow"]))
		cfg.PacketEncoding = firstNonEmpty(strVal(m["packet-encoding"]), "xudp")
		cfg.TlsEnabled = boolVal(m["tls"])
		cfg.Sni = firstNonEmpty(strVal(m["servername"]), strVal(m["sni"]))
		if ro, ok := m["reality-opts"].(map[string]any); ok {
			cfg.RealityEnabled = true
			cfg.TlsEnabled = true
			cfg.RealityPublicKey = strVal(ro["public-key"])
			cfg.RealityShortId = strVal(ro["short-id"])
		}
		applyClashTransport(&cfg, m)
	case "vmess":
		cfg.Protocol = model.ProtocolVMESS
		cfg.UUID = strVal(m["uuid"])
		cfg.AlterID = intVal(m["alterId"], 0)
		cfg.Security = firstNonEmpty(strVal(m["cipher"]), "auto")
		cfg.TlsEnabled = boolVal(m["tls"])
		cfg.Sni = firstNonEmpty(strVal(m["servername"]), strVal(m["sni"]))
		if ro, ok := m["reality-opts"].(map[string]any); ok {
			cfg.RealityEnabled = true
			cfg.TlsEnabled = true
			cfg.RealityPublicKey = strVal(ro["public-key"])
			cfg.RealityShortId = strVal(ro["short-id"])
		}
		applyClashTransport(&cfg, m)
	case "ss", "shadowsocks":
		cfg.Protocol = model.ProtocolShadowsocks
		cfg.Method = normalizeSsCipher(strVal(m["cipher"]))
		cfg.Password = strVal(m["password"])
		cfg.Plugin, cfg.PluginOpts = subscription.ClashPlugin(m)
		cfg.SsUotVersion = subscription.ClashUOTVersion(m["udp-over-tcp"], m["udp-over-tcp-version"])
	case "trojan":
		cfg.Protocol = model.ProtocolTrojan
		cfg.Password = strVal(m["password"])
		cfg.TlsEnabled = true
		cfg.Sni = firstNonEmpty(strVal(m["sni"]), strVal(m["servername"]))
		if ro, ok := m["reality-opts"].(map[string]any); ok {
			cfg.RealityEnabled = true
			cfg.RealityPublicKey = strVal(ro["public-key"])
			cfg.RealityShortId = strVal(ro["short-id"])
		}
		applyClashTransport(&cfg, m)
	case "hysteria2", "hy2":
		cfg.Protocol = model.ProtocolHysteria2
		cfg.Password = strVal(m["password"])
		cfg.TlsEnabled = true
		cfg.Sni = firstNonEmpty(strVal(m["sni"]), strVal(m["servername"]))
		cfg.ObfsType = strVal(m["obfs"])
		cfg.ObfsPassword = strVal(m["obfs-password"])
		cfg.UpMbps = parseMbps(strVal(m["up"]))
		cfg.DownMbps = parseMbps(strVal(m["down"]))
		if ps := strVal(m["ports"]); ps != "" {
			cfg.ServerPorts = splitCSV(ps)
		}
		cfg.HopInterval = strVal(m["hop-interval"])
	case "hysteria":
		cfg.Protocol = model.ProtocolHysteria
		cfg.Password = firstNonEmpty(strVal(m["auth-str"]), strVal(m["auth_str"]), strVal(m["auth"]))
		cfg.TlsEnabled = true
		cfg.Sni = firstNonEmpty(strVal(m["sni"]), strVal(m["servername"]))
		cfg.ObfsPassword = strVal(m["obfs"])
		cfg.UpMbps = parseMbps(firstNonEmpty(strVal(m["up"]), strVal(m["up-speed"])))
		cfg.DownMbps = parseMbps(firstNonEmpty(strVal(m["down"]), strVal(m["down-speed"])))
		if cfg.UpMbps <= 0 {
			cfg.UpMbps = 50
		}
		if cfg.DownMbps <= 0 {
			cfg.DownMbps = 100
		}
		if ps := strVal(m["ports"]); ps != "" {
			cfg.ServerPorts = splitCSV(ps)
		}
		cfg.HopInterval = strVal(m["hop-interval"])
	case "anytls":
		cfg.Protocol = model.ProtocolAnyTLS
		cfg.Password = strVal(m["password"])
		cfg.TlsEnabled = true
		cfg.Sni = firstNonEmpty(strVal(m["sni"]), strVal(m["servername"]))
		cfg.IdleSessionCheckInterval = strVal(m["idle-session-check-interval"])
		cfg.IdleSessionTimeout = strVal(m["idle-session-timeout"])
		cfg.MinIdleSession = intVal(m["min-idle-session"], 0)
	case "shadowtls", "shadow-tls":
		cfg.Protocol = model.ProtocolShadowTLS
		ver := intVal(m["version"], 3)
		if ver < 1 || ver > 3 {
			ver = 3
		}
		cfg.ProtocolVersion = ver
		cfg.Password = strVal(m["password"])
		cfg.TlsEnabled = true
		cfg.Sni = firstNonEmpty(strVal(m["sni"]), strVal(m["servername"]))
	case "ssh":
		cfg.Protocol = model.ProtocolSSH
		cfg.Username = firstNonEmpty(strVal(m["username"]), strVal(m["user"]), "root")
		cfg.Password = strVal(m["password"])
		cfg.SshPrivateKey = firstNonEmpty(strVal(m["private-key"]), strVal(m["private_key"]))
		cfg.SshPrivateKeyPassphrase = firstNonEmpty(strVal(m["private-key-passphrase"]), strVal(m["private_key_passphrase"]))
		cfg.SshHostKey = anyToStringSlice(m["host-key"])
		cfg.SshClientVersion = strVal(m["client-version"])
	case "snell":
		cfg.Protocol = model.ProtocolSnell
		ver := 4
		if intVal(m["version"], 4) == 6 {
			ver = 6
		}
		cfg.ProtocolVersion = ver
		cfg.Password = strVal(m["psk"])
		cfg.SnellUserKey = strVal(m["userkey"])
		cfg.SnellReuse = boolVal(m["reuse"])
		if obfsOpts, ok := m["obfs-opts"].(map[string]any); ok {
			cfg.ObfsType = strVal(obfsOpts["mode"])
			cfg.TransportHost = strVal(obfsOpts["host"])
		}
		cfg.SnellMode = strVal(m["mode"])
	case "tuic":
		cfg.Protocol = model.ProtocolTUIC
		cfg.UUID = strVal(m["uuid"])
		cfg.Password = strVal(m["password"])
		cfg.TlsEnabled = true
		cfg.Sni = firstNonEmpty(strVal(m["sni"]), strVal(m["servername"]))
		cfg.CongestionControl = firstNonEmpty(strVal(m["congestion-controller"]), strVal(m["congestion-control"]), "bbr")
		cfg.UdpRelayMode = firstNonEmpty(strVal(m["udp-relay-mode"]), "native")
		cfg.ZeroRttHandshake = boolVal(m["reduce-rtt"])
	case "naive":
		cfg.Protocol = model.ProtocolNaive
		cfg.Username = strVal(m["username"])
		cfg.Password = strVal(m["password"])
		cfg.NaiveQuic = boolVal(m["quic"])
		cfg.NaiveUot = boolVal(m["udp"]) || boolVal(m["udp-over-tcp"])
		cfg.NaiveInsecureConcurrency = intVal(m["insecure-concurrency"], 0)
		cfg.TlsEnabled = true
		cfg.Sni = firstNonEmpty(strVal(m["sni"]), strVal(m["servername"]))
	case "ssr", "shadowsocksr":
		cfg.Protocol = model.ProtocolShadowsocksR
		cfg.Method = firstNonEmpty(strVal(m["cipher"]), strVal(m["method"]), "aes-256-cfb")
		cfg.Password = strVal(m["password"])
		cfg.SsrProtocol = firstNonEmpty(strVal(m["protocol"]), "origin")
		cfg.SsrProtocolParam = strVal(m["protocol-param"])
		cfg.SsrObfs = firstNonEmpty(strVal(m["obfs"]), "plain")
		cfg.SsrObfsParam = strVal(m["obfs-param"])
	case "juicity":
		cfg.Protocol = model.ProtocolJuicity
		cfg.UUID = strVal(m["uuid"])
		cfg.Password = strVal(m["password"])
		cfg.CongestionControl = firstNonEmpty(strVal(m["congestion-control"]), "bbr")
		cfg.JuicityPinnedCertSha256 = strVal(m["pinned-certchain-sha256"])
		cfg.TlsEnabled = true
		cfg.Sni = firstNonEmpty(strVal(m["sni"]), strVal(m["servername"]))
	case "mieru":
		cfg.Protocol = model.ProtocolMieru
		cfg.MieruPortRange = strVal(m["port-range"])
		cfg.MieruTransport = firstNonEmpty(strings.ToUpper(strVal(m["transport"])), "TCP")
		cfg.Username = strVal(m["username"])
		cfg.Password = strVal(m["password"])
		cfg.MieruMultiplexing = strVal(m["multiplexing"])
		cfg.MieruHandshakeMode = strVal(m["handshake-mode"])
		cfg.MieruTrafficPattern = strVal(m["traffic-pattern"])
		cfg.MieruMtu = intVal(m["mtu"], 0)
	case "trusttunnel":
		cfg.Protocol = model.ProtocolTrustTunnel
		cfg.Username = strVal(m["username"])
		cfg.Password = strVal(m["password"])
		cfg.TrustTunnelQuic = boolVal(m["quic"])
		cfg.TrustTunnelHealthCheck = boolVal(m["health-check"])
		cfg.CongestionControl = firstNonEmpty(strVal(m["quic-congestion-controller"]), strVal(m["congestion-control"]), "bbr")
		cfg.TlsEnabled = true
		cfg.Sni = firstNonEmpty(strVal(m["sni"]), strVal(m["servername"]))
	case "masque":
		cfg.Protocol = model.ProtocolMasque
		cfg.MasquePrivateKey = firstNonEmpty(strVal(m["private-key"]), strVal(m["private_key"]))
		cfg.MasquePublicKey = firstNonEmpty(strVal(m["public-key"]), strVal(m["public_key"]))
		cfg.MasqueUri = firstNonEmpty(strVal(m["uri"]), "https://cloudflareaccess.com")
		cfg.MasqueMtu = intVal(m["mtu"], 1280)
		cfg.CongestionControl = firstNonEmpty(strVal(m["congestion-control"]), "bbr")
		cfg.TlsEnabled = true
		cfg.Sni = firstNonEmpty(strVal(m["sni"]), strVal(m["servername"]))
		var addrs []string
		if ip := strVal(m["ip"]); ip != "" {
			if !strings.Contains(ip, "/") {
				ip += "/32"
			}
			addrs = append(addrs, ip)
		}
		if ipv6 := strVal(m["ipv6"]); ipv6 != "" {
			if !strings.Contains(ipv6, "/") {
				ipv6 += "/128"
			}
			addrs = append(addrs, ipv6)
		}
		if la := anyToStringSlice(m["local-address"]); len(la) > 0 {
			addrs = append(addrs, la...)
		}
		if len(addrs) > 0 {
			cfg.MasqueLocalAddresses = addrs
		}
	case "socks5", "socks4", "socks4a", "socks":
		cfg.Protocol = model.ProtocolSOCKS5
		switch t {
		case "socks4":
			cfg.SocksVersion = "4"
		case "socks4a":
			cfg.SocksVersion = "4a"
		default:
			cfg.SocksVersion = firstNonEmpty(strVal(m["version"]), "5")
		}
		cfg.Username = strVal(m["username"])
		cfg.Password = strVal(m["password"])
	case "http":
		cfg.Protocol = model.ProtocolHTTP
		cfg.Username = strVal(m["username"])
		cfg.Password = strVal(m["password"])
		cfg.TlsEnabled = boolVal(m["tls"])
		cfg.Sni = firstNonEmpty(strVal(m["sni"]), strVal(m["servername"]))
	default:
		return nil, nil
	}

	if smux, ok := m["smux"].(map[string]any); ok && boolVal(smux["enabled"]) {
		cfg.MuxEnabled = true
		cfg.MuxProtocol = firstNonEmpty(strVal(smux["protocol"]), "h2mux")
		cfg.MuxMaxConnections = intVal(smux["max-connections"], 0)
		cfg.MuxMinStreams = intVal(smux["min-streams"], 0)
		cfg.MuxMaxStreams = intVal(smux["max-streams"], 0)
		cfg.MuxPadding = boolVal(smux["padding"])
	}
	if echOpts, ok := m["ech-opts"].(map[string]any); ok && (boolVal(echOpts["enable"]) || boolVal(echOpts["enabled"])) {
		cfg.EchEnabled = true
		cfg.EchConfig = strVal(echOpts["config"])
		cfg.EchQueryServerName = strVal(echOpts["query-server-name"])
	}
	return &ParsedProxy{Name: name, Config: cfg}, nil
}

func applyClashTransport(cfg *model.ProxyConfig, m map[string]any) {
	var tr topology.ProxyConfig
	subscription.ApplyClashTransport(&tr, m)
	cfg.Transport = tr.Transport
	cfg.TransportPath = tr.TransportPath
	cfg.TransportHost = tr.TransportHost
	cfg.TransportHeaders = tr.TransportHeaders
	cfg.HttpMethod = tr.HttpMethod
	cfg.WsEarlyData = tr.WsEarlyData
	cfg.WsEarlyDataHeader = tr.WsEarlyDataHeader
	cfg.GrpcServiceName = tr.GrpcServiceName
	cfg.XhttpMode = tr.XhttpMode
	cfg.XhttpExtra = tr.XhttpExtra
}

func extractClashXhttpExtra(xo map[string]any) string {
	return subscription.NormalizeClashXhttpExtra(xo)
}

func parseFirstPortFromPortsSpec(spec string) int {
	for _, tok := range strings.Split(spec, ",") {
		part := strings.TrimSpace(strings.Split(tok, "-")[0])
		if n, err := strconv.Atoi(part); err == nil && n > 0 && n <= 65535 {
			return n
		}
	}
	return 0
}

func jsonOrStringVal(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(raw)
}

func boolVal(v any) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return isTruthy(x)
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
		return splitCSV(x)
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
