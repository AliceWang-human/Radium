package subscription

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/hacrubin/hacbox/core-shared/topology"
)

// ParseProviderLink handles common subscription URIs for both desktop imports
// and remote proxy-providers. Never treat arbitrary HTTP links as provider nodes.
func ParseProviderLink(raw string) (*ParsedProxy, bool) {
	line := strings.TrimSpace(raw)
	lower := strings.ToLower(line)
	switch {
	case strings.HasPrefix(lower, "vless://"):
		return parseVless(line)
	case strings.HasPrefix(lower, "vmess://"):
		return parseVmess(line)
	case strings.HasPrefix(lower, "ss://"):
		return parseShadowsocks(line)
	case strings.HasPrefix(lower, "trojan://"):
		return parseTrojan(line)
	case strings.HasPrefix(lower, "hysteria2+realm://"), strings.HasPrefix(lower, "hysteria2+realm+http://"):
		return parseHysteria2(line)
	case strings.HasPrefix(lower, "hysteria2://"), strings.HasPrefix(lower, "hy2://"):
		return parseHysteria2(line)
	case strings.HasPrefix(lower, "hysteria://"), strings.HasPrefix(lower, "hy://"):
		return parseHysteria(line)
	case strings.HasPrefix(lower, "tuic://"):
		return parseTuic(line)
	case strings.HasPrefix(lower, "anytls://"):
		return parseAnyTLS(line)
	case strings.HasPrefix(lower, "openconnect://"):
		return parseOpenConnectLink(line)
	case strings.HasPrefix(lower, "shadowtls://"):
		return parseShadowTLS(line)
	case strings.HasPrefix(lower, "ssh://"):
		return parseSSH(line)
	case strings.HasPrefix(lower, "snell://"):
		return parseSnell(line)
	case strings.HasPrefix(lower, "wireguard://"), strings.HasPrefix(lower, "wg://"):
		return parseWireGuard(line)
	case strings.HasPrefix(lower, "naive+https://"), strings.HasPrefix(lower, "naive+quic://"), strings.HasPrefix(lower, "naive://"):
		return parseNaive(line)
	case strings.HasPrefix(lower, "ssr://"):
		return parseShadowsocksR(line)
	case strings.HasPrefix(lower, "juicity://"):
		return parseJuicity(line)
	case strings.HasPrefix(lower, "mierus://"), strings.HasPrefix(lower, "mieru://"):
		return parseMieru(line)
	case strings.HasPrefix(lower, "trusttunnel://"), strings.HasPrefix(lower, "tt://"):
		return parseTrustTunnel(line)
	case strings.HasPrefix(lower, "masque://"):
		return parseMasque(line)
	case strings.HasPrefix(lower, "openvpn://"), strings.HasPrefix(lower, "ovpn://"):
		return parseOpenVPNLink(line)
	case strings.HasPrefix(lower, "socks5://"), strings.HasPrefix(lower, "socks5h://"), strings.HasPrefix(lower, "socks4a://"), strings.HasPrefix(lower, "socks4://"), strings.HasPrefix(lower, "socks://"):
		return parseSocks(line)
	}
	return nil, false
}

// ShareName decodes the original escape sequences once. URL.Fragment has
// already been unescaped, so applying QueryUnescape to it would change an
// encoded plus into a space and a literal "%20" into another space.
func ShareName(u *url.URL) string {
	return PercentDecode(u.EscapedFragment())
}

func readLinkTransport(cfg *topology.ProxyConfig, q url.Values) {
	cfg.Transport = NormalizeTransport(firstNonEmpty(q.Get("type"), q.Get("net"), q.Get("network"), "tcp"))
	cfg.TransportPath = q.Get("path")
	cfg.WsEarlyData, _ = strconv.Atoi(q.Get("ed"))
	if cfg.WsEarlyData < 0 {
		cfg.WsEarlyData = 0
	}
	cfg.WsEarlyDataHeader = q.Get("eh")
	if cfg.WsEarlyData > 0 && !q.Has("eh") {
		cfg.WsEarlyDataHeader = "Sec-WebSocket-Protocol"
	}
	cfg.TransportHost = q.Get("host")
	cfg.GrpcServiceName = firstNonEmpty(q.Get("serviceName"), q.Get("service_name"))
	cfg.XhttpMode = q.Get("mode")
	cfg.XhttpExtra = q.Get("extra")
}

func parseVless(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	uuid := ""
	if u.User != nil {
		uuid = u.User.Username()
	}
	if uuid == "" {
		return nil, false
	}
	port := PortOrDefault(u.Port(), 443)
	q := u.Query()
	sec := strings.ToLower(q.Get("security"))
	isReality := sec == "reality"
	isTls := sec == "tls" || sec == "xtls" || isReality
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("VLESS %s:%d", u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "VLESS"
	cfg.VlessEncryption = q.Get("encryption")
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.UUID = uuid
	cfg.Flow = NormalizeLinkFlow(q.Get("flow"))
	cfg.PacketEncoding = firstNonEmpty(q.Get("packetEncoding"), "xudp")
	readLinkTransport(&cfg, q)
	cfg.TlsEnabled = isTls
	cfg.Sni = firstNonEmpty(q.Get("sni"), q.Get("peer"))
	cfg.Alpn = SplitCSV(q.Get("alpn"))
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("allowInsecure"), q.Get("insecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	cfg.UtlsFingerprint = firstNonEmpty(q.Get("fp"), q.Get("fingerprint"))
	cfg.RealityEnabled = isReality
	cfg.RealityPublicKey = firstNonEmpty(q.Get("pbk"), q.Get("publicKey"))
	cfg.RealityShortId = firstNonEmpty(q.Get("sid"), q.Get("shortId"))
	if ech := strings.TrimSpace(q.Get("ech")); ech != "" {
		cfg.EchEnabled = true
		cfg.EchConfig = ech
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseVmess(line string) (*ParsedProxy, bool) {
	body := strings.TrimSpace(line[len("vmess://"):])
	if decoded, err := DecodeBase64(body); err == nil && strings.HasPrefix(strings.TrimSpace(decoded), "{") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(decoded), &obj); err != nil {
			return nil, false
		}
		server := strVal(obj["add"])
		uuid := strVal(obj["id"])
		port := intVal(obj["port"], 443)
		if server == "" || uuid == "" {
			return nil, false
		}
		tlsRaw := strings.ToLower(strVal(obj["tls"]))
		isReality := tlsRaw == "reality"
		isTls := isReality || tlsRaw == "tls" || tlsRaw == "1" || tlsRaw == "true"
		name := strVal(obj["ps"])
		if name == "" {
			name = fmt.Sprintf("VMess %s:%d", server, port)
		}
		cfg := topology.NodeDefaults()
		cfg.Protocol = "VMESS"
		cfg.Server = server
		cfg.ServerPort = port
		cfg.UUID = uuid
		cfg.AlterID = intVal(obj["aid"], 0)
		cfg.Security = firstNonEmpty(strVal(obj["scy"]), strVal(obj["security"]), "auto")
		cfg.Transport = NormalizeTransport(firstNonEmpty(strVal(obj["net"]), "tcp"))
		cfg.TransportPath = strVal(obj["path"])
		cfg.WsEarlyData = intVal(obj["ed"], 0)
		if cfg.WsEarlyData < 0 {
			cfg.WsEarlyData = 0
		}
		cfg.WsEarlyDataHeader = strVal(obj["eh"])
		if _, hasEh := obj["eh"]; !hasEh && cfg.WsEarlyData > 0 {
			cfg.WsEarlyDataHeader = "Sec-WebSocket-Protocol"
		}
		cfg.TransportHost = strVal(obj["host"])
		if cfg.Transport == "grpc" {
			cfg.GrpcServiceName = firstNonEmpty(strVal(obj["path"]), strVal(obj["serviceName"]))
		}
		cfg.XhttpMode = strVal(obj["mode"])
		cfg.XhttpExtra = linkJSONValue(obj["extra"])
		cfg.TlsEnabled = isTls
		cfg.Sni = firstNonEmpty(strVal(obj["sni"]), strVal(obj["host"]))
		cfg.Alpn = SplitCSV(strVal(obj["alpn"]))
		cfg.UtlsFingerprint = strVal(obj["fp"])
		if isReality {
			cfg.RealityEnabled = true
			cfg.RealityPublicKey = strVal(obj["pbk"])
			cfg.RealityShortId = strVal(obj["sid"])
		}
		cfg.AllowInsecure = resolveAllowInsecure(strVal(obj["skip-cert-verify"]), strVal(obj["allowInsecure"]), strVal(obj["insecure"]), strVal(obj["allow_insecure"]))
		if ech := strings.TrimSpace(strVal(obj["ech"])); ech != "" {
			cfg.EchEnabled = true
			cfg.EchConfig = ech
		}
		return &ParsedProxy{Name: name, Config: cfg}, true
	}
	// Fallback URI-style vmess://uuid@host:port
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" || u.User == nil {
		return nil, false
	}
	q := u.Query()
	port := PortOrDefault(u.Port(), 443)
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("VMess %s:%d", u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "VMESS"
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.UUID = u.User.Username()
	cfg.Security = firstNonEmpty(q.Get("encryption"), "auto")
	readLinkTransport(&cfg, q)
	isReality := strings.EqualFold(q.Get("security"), "reality") || strings.EqualFold(q.Get("tls"), "reality")
	cfg.TlsEnabled = isReality || strings.EqualFold(q.Get("tls"), "tls") || IsTruthy(q.Get("tls")) || strings.EqualFold(q.Get("security"), "tls")
	cfg.Sni = q.Get("sni")
	cfg.Alpn = SplitCSV(q.Get("alpn"))
	cfg.UtlsFingerprint = firstNonEmpty(q.Get("fp"), q.Get("fingerprint"))
	if isReality {
		cfg.RealityEnabled = true
		cfg.RealityPublicKey = q.Get("pbk")
		cfg.RealityShortId = q.Get("sid")
	}
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("allowInsecure"), q.Get("insecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	if ech := strings.TrimSpace(q.Get("ech")); ech != "" {
		cfg.EchEnabled = true
		cfg.EchConfig = ech
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseShadowsocks(line string) (*ParsedProxy, bool) {
	rest := strings.TrimSpace(line[len("ss://"):])
	name := ""
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		name = PercentDecode(rest[idx+1:])
		rest = rest[:idx]
	}
	rawQuery := ""
	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		rawQuery = rest[idx+1:]
		rest = rest[:idx]
	}
	var method, password, host string
	var port int

	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		userPart := rest[:at]
		hostPort := strings.TrimSuffix(rest[at+1:], "/")
		if !strings.Contains(userPart, ":") {
			if dec, err := DecodeBase64(userPart); err == nil {
				userPart = dec
			}
		} else {
			if dec, err := url.PathUnescape(userPart); err == nil {
				userPart = dec
			}
		}
		m, p, ok := strings.Cut(userPart, ":")
		if !ok {
			return nil, false
		}
		method, password = m, p
		h, pStr, err := SplitHostPort(hostPort)
		if err != nil {
			return nil, false
		}
		host = h
		port = PortOrDefault(pStr, 0)
		if port == 0 {
			return nil, false
		}
	} else {
		dec, err := DecodeBase64(rest)
		if err != nil {
			return nil, false
		}
		at := strings.LastIndexByte(dec, '@')
		if at < 0 {
			return nil, false
		}
		m, p, ok := strings.Cut(dec[:at], ":")
		if !ok {
			return nil, false
		}
		method, password = m, p
		h, pStr, err := SplitHostPort(dec[at+1:])
		if err != nil {
			return nil, false
		}
		host = h
		port = PortOrDefault(pStr, 0)
		if port == 0 {
			return nil, false
		}
	}
	if host == "" || method == "" {
		return nil, false
	}
	if name == "" {
		name = fmt.Sprintf("SS %s:%d", host, port)
	}
	// Older exporters leave the SIP003 separators unescaped.
	q, err := url.ParseQuery(strings.ReplaceAll(rawQuery, ";", "%3B"))
	if err != nil {
		return nil, false
	}
	pluginStr := q.Get("plugin")
	plugin, pluginOpts := "", ""
	if pluginStr != "" {
		plugin, pluginOpts, _ = strings.Cut(pluginStr, ";")
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "SHADOWSOCKS"
	cfg.Server = host
	cfg.ServerPort = port
	cfg.Method = normalizeSsCipher(method)
	cfg.Password = password
	cfg.Plugin = topology.SSPlugin(plugin)
	cfg.PluginOpts = topology.SSPluginOptions(cfg.Plugin, pluginOpts)
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseTrojan(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" || u.User == nil {
		return nil, false
	}
	pass := u.User.Username()
	if p, ok := u.User.Password(); ok && p != "" {
		pass = pass + ":" + p
	}
	port := PortOrDefault(u.Port(), 443)
	q := u.Query()
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("Trojan %s:%d", u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "TROJAN"
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.Password = pass
	cfg.TlsEnabled = true
	cfg.Sni = firstNonEmpty(q.Get("sni"), q.Get("peer"))
	cfg.Alpn = SplitCSV(q.Get("alpn"))
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("allowInsecure"), q.Get("insecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	cfg.UtlsFingerprint = firstNonEmpty(q.Get("fp"), q.Get("fingerprint"))
	readLinkTransport(&cfg, q)
	if strings.EqualFold(q.Get("security"), "reality") {
		cfg.RealityEnabled = true
		cfg.RealityPublicKey = q.Get("pbk")
		cfg.RealityShortId = q.Get("sid")
	}
	if ech := strings.TrimSpace(q.Get("ech")); ech != "" {
		cfg.EchEnabled = true
		cfg.EchConfig = ech
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}

// net/url accepts only one numeric port. Keep the full hopping list for sing-box
// and use its first port for the profile's display address.
func splitHysteria2Authority(raw string) (string, []string, bool) {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok || strings.HasPrefix(strings.ToLower(scheme), "hysteria2+realm") {
		return raw, nil, ok
	}
	end := strings.IndexAny(rest, "?#")
	if end < 0 {
		end = len(rest)
	}
	start := strings.LastIndexByte(rest[:end], '@') + 1
	hostPort, _, _ := strings.Cut(rest[start:end], "/")
	host, spec, err := net.SplitHostPort(hostPort)
	if err != nil || !strings.ContainsAny(spec, ",-") {
		return raw, nil, true
	}

	ports := strings.Split(spec, ",")
	for _, entry := range ports {
		lo, hi, ranged := strings.Cut(entry, "-")
		first, err := strconv.ParseUint(lo, 10, 16)
		if err != nil || first == 0 {
			return "", nil, false
		}
		if ranged {
			last, err := strconv.ParseUint(hi, 10, 16)
			if err != nil || last < first {
				return "", nil, false
			}
		}
	}
	port, _, _ := strings.Cut(ports[0], "-")
	return scheme + "://" + rest[:start] + net.JoinHostPort(host, port) + rest[start+len(hostPort):], ports, true
}

func parseHysteria2(line string) (*ParsedProxy, bool) {
	norm, ports, ok := splitHysteria2Authority(line)
	if !ok {
		return nil, false
	}
	u, err := url.Parse(norm)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	pass := ""
	if u.User != nil {
		pass = u.User.Username()
		if p, ok := u.User.Password(); ok && p != "" {
			pass = pass + ":" + p
		}
	}
	port := PortOrDefault(u.Port(), 443)
	q := u.Query()
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("HY2 %s:%d", u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "HYSTERIA2"
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.Password = pass
	cfg.ServerPorts = ports
	cfg.Alpn = SplitCSV(q.Get("alpn"))
	if strings.HasPrefix(u.Scheme, "hysteria2+realm") {
		scheme := "https"
		if strings.HasSuffix(u.Scheme, "+http") {
			scheme = "http"
			cfg.ServerPort = PortOrDefault(u.Port(), 80)
		}
		cfg.RealmUrl = scheme + "://" + u.Host
		cfg.RealmId = strings.TrimPrefix(u.Path, "/")
		if cfg.RealmId == "" {
			return nil, false
		}
		cfg.RealmToken = pass
		cfg.RealmStun = q["stun"]
		cfg.RealmIpVersion, _ = strconv.Atoi(q.Get("ip_version"))
		if cfg.RealmIpVersion < 0 {
			cfg.RealmIpVersion = 0
		}
		cfg.Password = q.Get("auth")
	}
	for k, vals := range q {
		if strings.EqualFold(k, "pinsha256") {
			for _, v := range vals {
				if strings.TrimSpace(v) != "" {
					// Full X.509 DER certificate pinSHA256 is not natively supported by sing-box TLS
					// (which only supports SPKI certificate_public_key_sha256). Reject rather than silently dropping.
					return nil, false
				}
			}
		}
	}
	cfg.TlsEnabled = true
	cfg.Sni = firstNonEmpty(q.Get("sni"), q.Get("peer"))
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("insecure"), q.Get("allowInsecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	cfg.ObfsType = topology.Hysteria2Obfs(q.Get("obfs"))
	cfg.ObfsPassword = firstNonEmpty(q.Get("obfs-password"), q.Get("obfs_password"))
	cfg.UpMbps = parseMbps(firstNonEmpty(q.Get("upmbps"), q.Get("up")))
	cfg.DownMbps = parseMbps(firstNonEmpty(q.Get("downmbps"), q.Get("down")))
	if mp := firstNonEmpty(q.Get("mport"), q.Get("ports")); mp != "" {
		cfg.ServerPorts = SplitCSV(mp)
	}
	cfg.HopInterval = firstNonEmpty(q.Get("hop-interval"), q.Get("hop_interval"))
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseHysteria(line string) (*ParsedProxy, bool) {
	norm := line
	if strings.HasPrefix(strings.ToLower(norm), "hy://") {
		norm = "hysteria://" + norm[len("hy://"):]
	}
	u, err := url.Parse(norm)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	port := PortOrDefault(u.Port(), 443)
	q := u.Query()
	auth := firstNonEmpty(q.Get("auth"), q.Get("auth_str"), q.Get("password"))
	if auth == "" && u.User != nil {
		auth = u.User.Username()
	}
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("HY1 %s:%d", u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "HYSTERIA"
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.Password = auth
	cfg.TlsEnabled = true
	cfg.Sni = firstNonEmpty(q.Get("peer"), q.Get("sni"))
	cfg.Alpn = SplitCSV(q.Get("alpn"))
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("insecure"), q.Get("allowInsecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	cfg.ObfsType = q.Get("obfs")
	cfg.ObfsPassword = firstNonEmpty(q.Get("obfsParam"), q.Get("obfs-password"))
	cfg.UpMbps = parseMbps(firstNonEmpty(q.Get("upmbps"), q.Get("up")))
	cfg.DownMbps = parseMbps(firstNonEmpty(q.Get("downmbps"), q.Get("down")))
	if cfg.UpMbps <= 0 {
		cfg.UpMbps = 50
	}
	if cfg.DownMbps <= 0 {
		cfg.DownMbps = 100
	}
	if mp := firstNonEmpty(q.Get("mport"), q.Get("ports")); mp != "" {
		cfg.ServerPorts = SplitCSV(mp)
	}
	cfg.HopInterval = firstNonEmpty(q.Get("hop-interval"), q.Get("hop_interval"))
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseAnyTLS(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	pass := ""
	if u.User != nil {
		pass = u.User.Username()
		if p, ok := u.User.Password(); ok && p != "" {
			pass = pass + ":" + p
		}
	}
	port := PortOrDefault(u.Port(), 443)
	q := u.Query()
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("AnyTLS %s:%d", u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "ANYTLS"
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.Password = pass
	cfg.TlsEnabled = true
	cfg.Sni = firstNonEmpty(q.Get("sni"), q.Get("peer"))
	cfg.Alpn = SplitCSV(q.Get("alpn"))
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("insecure"), q.Get("allowInsecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	cfg.UtlsFingerprint = firstNonEmpty(q.Get("fp"), q.Get("fingerprint"))
	cfg.IdleSessionCheckInterval = firstNonEmpty(q.Get("idle_session_check_interval"), q.Get("idle-session-check-interval"))
	cfg.IdleSessionTimeout = firstNonEmpty(q.Get("idle_session_timeout"), q.Get("idle-session-timeout"))
	cfg.MinIdleSession = intVal(firstNonEmpty(q.Get("min_idle_session"), q.Get("min-idle-session")), 0)
	if pbk := q.Get("pbk"); pbk != "" {
		cfg.RealityEnabled = true
		cfg.RealityPublicKey = pbk
		cfg.RealityShortId = q.Get("sid")
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseTuic(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" || u.User == nil {
		return nil, false
	}
	uuid := u.User.Username()
	pass, _ := u.User.Password()
	port := PortOrDefault(u.Port(), 443)
	q := u.Query()
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("TUIC %s:%d", u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "TUIC"
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.UUID = uuid
	cfg.Password = pass
	cfg.TlsEnabled = true
	cfg.Sni = q.Get("sni")
	cfg.Alpn = SplitCSV(q.Get("alpn"))
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("allow_insecure"), q.Get("insecure"), q.Get("allowInsecure"), q.Get("skip-cert-verify"))
	cfg.CongestionControl = firstNonEmpty(q.Get("congestion_control"), "bbr")
	cfg.UdpRelayMode = firstNonEmpty(q.Get("udp_relay_mode"), "native")
	cfg.ZeroRttHandshake = IsTruthy(q.Get("reduce_rtt"))
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func DecodeBase64Bytes(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	s = strings.NewReplacer("\r", "", "\n", "", " ", "").Replace(s)
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	sNoPad := strings.TrimRight(s, "=")
	if b, err := base64.RawStdEncoding.DecodeString(sNoPad); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(sNoPad)
}

func DecodeBase64(raw string) (string, error) {
	b, err := DecodeBase64Bytes(raw)
	return string(b), err
}

func PercentDecode(s string) string {
	if s == "" {
		return ""
	}
	if dec, err := url.QueryUnescape(s); err == nil {
		return strings.TrimSpace(dec)
	}
	if dec, err := url.PathUnescape(s); err == nil {
		return strings.TrimSpace(dec)
	}
	return strings.TrimSpace(s)
}

func IsTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// resolveAllowInsecure applies fail-closed precedence across insecure-TLS aliases
// (allowInsecure, insecure, allow_insecure, skip-cert-verify): if any present alias explicitly
// disables insecure mode ("0"/"false"/"no"/"off"), certificate verification is preserved.
func resolveAllowInsecure(values ...string) bool {
	sawTrue := false
	for _, raw := range values {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "":
			continue
		case "0", "false", "no", "off":
			return false
		case "1", "true", "yes", "on":
			sawTrue = true
		}
	}
	return sawTrue
}

func PortOrDefault(raw string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n > 0 && n <= 65535 {
		return n
	}
	return def
}

func SplitHostPort(hp string) (string, string, error) {
	if strings.HasPrefix(hp, "[") {
		return net.SplitHostPort(hp)
	}
	if idx := strings.LastIndexByte(hp, ':'); idx > 0 {
		return hp[:idx], hp[idx+1:], nil
	}
	return hp, "", nil
}

func linkJSONValue(v any) string {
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

func NormalizeLinkFlow(f string) string {
	f = strings.TrimSpace(f)
	if strings.HasPrefix(f, "xtls-rprx-vision") {
		return "xtls-rprx-vision"
	}
	return f
}
