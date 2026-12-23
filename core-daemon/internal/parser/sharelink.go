package parser

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/subscription"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

type ParsedProxy struct {
	Name   string
	Config model.ProxyConfig
}

func ParseShareLink(raw string) (*ParsedProxy, bool) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") {
		return nil, false
	}
	if node, ok := subscription.ParseProviderLink(line); ok {
		return &ParsedProxy{Name: node.Name, Config: model.FromTopologyConfig(node.Config)}, true
	}
	lower := strings.ToLower(line)
	switch {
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
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		// Only treat as proxy link if it has credentials or an explicit non-default port and no subscription path
		return parseHttpProxy(line)
	default:
		return nil, false
	}
}

func parseShadowTLS(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	port := parsePortOrDefault(u.Port(), 443)
	q := u.Query()
	ver := intVal(firstNonEmpty(q.Get("version"), q.Get("v")), 3)
	pass := firstNonEmpty(q.Get("password"), q.Get("pass"))
	sni := firstNonEmpty(q.Get("sni"), q.Get("host"), q.Get("peer"))
	if u.User != nil {
		rawUser := u.User.Username()
		if p, ok := u.User.Password(); ok && p != "" {
			rawUser = rawUser + ":" + p
		}
		if decoded, decErr := decodeBase64Flexible(rawUser); decErr == nil && strings.HasPrefix(strings.TrimSpace(decoded), "{") {
			var obj map[string]any
			if json.Unmarshal([]byte(decoded), &obj) == nil {
				if v := intVal(obj["version"], 0); v >= 1 && v <= 3 {
					ver = v
				}
				if p := strVal(obj["password"]); p != "" {
					pass = p
				}
				if h := firstNonEmpty(strVal(obj["host"]), strVal(obj["sni"])); h != "" && sni == "" {
					sni = h
				}
			}
		} else if pass == "" {
			pass = rawUser
		}
	}
	if ver < 1 || ver > 3 {
		ver = 3
	}
	name := percentDecode(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("ShadowTLS %s:%d", u.Hostname(), port)
	}
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolShadowTLS
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.ProtocolVersion = ver
	cfg.Password = pass
	cfg.TlsEnabled = true
	cfg.Sni = sni
	cfg.Alpn = splitCSV(q.Get("alpn"))
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("insecure"), q.Get("allowInsecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	cfg.UtlsFingerprint = firstNonEmpty(q.Get("fp"), q.Get("fingerprint"))
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseSSH(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	port := parsePortOrDefault(u.Port(), 22)
	q := u.Query()
	user := "root"
	pass := ""
	if u.User != nil {
		if un := u.User.Username(); un != "" {
			user = un
		}
		pass, _ = u.User.Password()
	}
	if p := q.Get("password"); p != "" && pass == "" {
		pass = p
	}
	pk := firstNonEmpty(q.Get("pk"), q.Get("private_key"), q.Get("private-key"))
	if pk != "" && !strings.Contains(pk, "PRIVATE KEY") {
		if decoded, decErr := decodeBase64Flexible(pk); decErr == nil && strings.Contains(decoded, "PRIVATE KEY") {
			pk = decoded
		}
	}
	name := percentDecode(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("SSH %s:%d", u.Hostname(), port)
	}
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolSSH
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.Username = user
	cfg.Password = pass
	cfg.SshPrivateKey = pk
	cfg.SshPrivateKeyPassphrase = firstNonEmpty(q.Get("passphrase"), q.Get("private_key_passphrase"))
	cfg.SshHostKey = splitCSV(firstNonEmpty(q.Get("hk"), q.Get("host_key")))
	cfg.SshClientVersion = firstNonEmpty(q.Get("client_version"), q.Get("client-version"))
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseSnell(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	port := parsePortOrDefault(u.Port(), 443)
	q := u.Query()
	psk := firstNonEmpty(q.Get("psk"), q.Get("password"))
	if psk == "" && u.User != nil {
		psk = u.User.Username()
		if p, ok := u.User.Password(); ok && p != "" {
			psk = psk + ":" + p
		}
	}
	ver := 4
	if intVal(firstNonEmpty(q.Get("version"), q.Get("v")), 4) == 6 {
		ver = 6
	}
	name := percentDecode(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("Snell %s:%d", u.Hostname(), port)
	}
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolSnell
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.ProtocolVersion = ver
	cfg.Password = psk
	cfg.SnellUserKey = firstNonEmpty(q.Get("userkey"), q.Get("user_key"))
	cfg.SnellReuse = isTruthy(q.Get("reuse"))
	cfg.ObfsType = firstNonEmpty(q.Get("obfs"), q.Get("obfs_mode"), q.Get("obfs-mode"))
	cfg.TransportHost = firstNonEmpty(q.Get("obfs-host"), q.Get("obfs_host"), q.Get("host"))
	cfg.SnellMode = q.Get("mode")
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseWireGuard(line string) (*ParsedProxy, bool) {
	norm := line
	if strings.HasPrefix(strings.ToLower(norm), "wg://") {
		norm = "wireguard://" + norm[len("wg://"):]
	}
	u, err := url.Parse(norm)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	priv := ""
	if u.User != nil {
		priv = u.User.Username()
	}
	port := parsePortOrDefault(u.Port(), 51820)
	q := u.Query()
	if priv == "" {
		priv = q.Get("privatekey")
	}
	pub := firstNonEmpty(q.Get("publickey"), q.Get("peer_public_key"))
	if priv == "" || pub == "" {
		return nil, false
	}
	name := percentDecode(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("WG %s:%d", u.Hostname(), port)
	}
	addrs := splitCSV(firstNonEmpty(q.Get("address"), q.Get("ip")))
	if len(addrs) == 0 {
		addrs = []string{"10.0.0.2/32"}
	}
	var reserved []int
	for _, tok := range splitCSV(q.Get("reserved")) {
		n, err := strconv.ParseUint(tok, 10, 8)
		if err != nil {
			return nil, false
		}
		reserved = append(reserved, int(n))
	}
	if len(reserved) != 0 && len(reserved) != 3 {
		return nil, false
	}
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolWireGuard
	for _, key := range []string{"allowedips", "allowed_ips", "allowed-ips"} {
		for _, raw := range q[key] {
			ranges := splitCSV(raw)
			if len(ranges) == 0 {
				return nil, false
			}
			for _, cidr := range ranges {
				if _, err := netip.ParsePrefix(cidr); err != nil {
					return nil, false
				}
				cfg.WgAllowedIPs = append(cfg.WgAllowedIPs, cidr)
			}
		}
	}
	if value := firstNonEmpty(q.Get("keepalive"), q.Get("persistentkeepalive"), q.Get("persistent_keepalive_interval")); value != "" {
		interval, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return nil, false
		}
		cfg.WgPersistentKeepalive = uint16(interval)
	}
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.WgPrivateKey = priv
	if raw := q.Get("amnezia"); raw != "" {
		var rawMap map[string]any
		if err := json.Unmarshal([]byte(raw), &rawMap); err != nil {
			return nil, false
		}
		awgOpts, awgOK := subscription.AmneziaOptionsStrict(rawMap)
		if !awgOK || len(awgOpts) == 0 {
			return nil, false
		}
		cfg.WgAmnezia = awgOpts
	}
	cfg.WgPeerPublicKey = pub
	cfg.WgPreSharedKey = firstNonEmpty(q.Get("presharedkey"), q.Get("psk"))
	cfg.WgLocalAddresses = addrs
	cfg.WgReserved = reserved
	if mtu, err := strconv.Atoi(q.Get("mtu")); err == nil && mtu >= 1280 {
		cfg.WgMtu = mtu
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseNaive(line string) (*ParsedProxy, bool) {
	lower := strings.ToLower(line)
	isQuic := strings.HasPrefix(lower, "naive+quic://")
	normalized := line
	switch {
	case strings.HasPrefix(lower, "naive+https://"):
		normalized = "https://" + line[len("naive+https://"):]
	case strings.HasPrefix(lower, "naive+quic://"):
		normalized = "https://" + line[len("naive+quic://"):]
	case strings.HasPrefix(lower, "naive://"):
		normalized = "https://" + line[len("naive://"):]
	}
	u, err := url.Parse(normalized)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	port := parsePortOrDefault(u.Port(), 443)
	user, pass := "", ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	q := u.Query()
	name := percentDecode(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("Naive %s:%d", u.Hostname(), port)
	}
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolNaive
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.Username = user
	cfg.Password = pass
	cfg.NaiveQuic = isQuic || isTruthy(q.Get("quic"))
	cfg.NaiveUot = !strings.EqualFold(q.Get("uot"), "0") && !strings.EqualFold(q.Get("uot"), "false")
	cfg.TlsEnabled = true
	cfg.Sni = firstNonEmpty(q.Get("sni"), q.Get("peer"), u.Hostname())
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("insecure"), q.Get("allowInsecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	cfg.UtlsFingerprint = firstNonEmpty(q.Get("fp"), q.Get("fingerprint"))
	if ech := strings.TrimSpace(q.Get("ech")); ech != "" {
		cfg.EchEnabled = true
		cfg.EchConfig = ech
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseSocks(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	port := parsePortOrDefault(u.Port(), 1080)
	user, pass := "", ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
		if pass == "" && !strings.Contains(user, ":") {
			if dec, err := decodeBase64Flexible(user); err == nil && strings.Contains(dec, ":") {
				user, pass, _ = strings.Cut(dec, ":")
			}
		}
	}
	ver := "5"
	switch strings.ToLower(u.Scheme) {
	case "socks4":
		ver = "4"
	case "socks4a":
		ver = "4a"
	}
	name := percentDecode(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("SOCKS%s %s:%d", ver, u.Hostname(), port)
	}
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolSOCKS5
	cfg.SocksVersion = ver
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.Username = user
	cfg.Password = pass
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseHttpProxy(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	// Do not accidentally misclassify subscription URLs as HTTP proxies
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return nil, false
	}
	if u.User == nil && u.Port() == "" {
		return nil, false
	}
	isHttps := strings.EqualFold(u.Scheme, "https")
	port := parsePortOrDefault(u.Port(), map[bool]int{true: 443, false: 8080}[isHttps])
	user, pass := "", ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	name := percentDecode(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("HTTP %s:%d", u.Hostname(), port)
	}
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolHTTP
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.Username = user
	cfg.Password = pass
	cfg.TlsEnabled = isHttps
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseShadowsocksR(line string) (*ParsedProxy, bool) {
	rawBody := strings.TrimSpace(line[len("ssr://"):])
	decoded, err := decodeBase64Flexible(rawBody)
	if err != nil || decoded == "" {
		return nil, false
	}
	mainPart := decoded
	queryPart := ""
	if idx := strings.Index(decoded, "/?"); idx >= 0 {
		mainPart = decoded[:idx]
		queryPart = decoded[idx+2:]
	} else if idx := strings.Index(decoded, "?"); idx >= 0 {
		mainPart = decoded[:idx]
		queryPart = decoded[idx+1:]
	}
	// Format: server:port:protocol:method:obfs:base64(password)
	// Handle IPv6 addresses by splitting from the right (5 colons).
	parts := make([]string, 6)
	rem := mainPart
	for i := 5; i >= 1; i-- {
		idx := strings.LastIndex(rem, ":")
		if idx < 0 {
			return nil, false
		}
		parts[i] = rem[idx+1:]
		rem = rem[:idx]
	}
	parts[0] = strings.Trim(rem, "[]")
	server := strings.TrimSpace(parts[0])
	port := parsePortOrDefault(parts[1], 0)
	if server == "" || port <= 0 {
		return nil, false
	}
	pass, err := decodeBase64Flexible(parts[5])
	if err != nil {
		pass = parts[5]
	}
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolShadowsocksR
	cfg.Server = server
	cfg.ServerPort = port
	cfg.SsrProtocol = firstNonEmpty(parts[2], "origin")
	cfg.Method = firstNonEmpty(parts[3], "aes-256-cfb")
	cfg.SsrObfs = firstNonEmpty(parts[4], "plain")
	cfg.Password = pass

	name := ""
	if queryPart != "" {
		if q, err := url.ParseQuery(queryPart); err == nil {
			if op := q.Get("obfsparam"); op != "" {
				if d, err := decodeBase64Flexible(op); err == nil {
					cfg.SsrObfsParam = d
				} else {
					cfg.SsrObfsParam = op
				}
			}
			if pp := q.Get("protoparam"); pp != "" {
				if d, err := decodeBase64Flexible(pp); err == nil {
					cfg.SsrProtocolParam = d
				} else {
					cfg.SsrProtocolParam = pp
				}
			}
			if remStr := q.Get("remarks"); remStr != "" {
				if d, err := decodeBase64Flexible(remStr); err == nil {
					name = strings.TrimSpace(d)
				} else {
					name = strings.TrimSpace(remStr)
				}
			}
		}
	}
	if name == "" {
		name = fmt.Sprintf("SSR %s:%d", server, port)
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseJuicity(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" || u.User == nil {
		return nil, false
	}
	uuid := u.User.Username()
	pass, _ := u.User.Password()
	if uuid == "" {
		return nil, false
	}
	q := u.Query()
	port := parsePortOrDefault(u.Port(), 443)
	name := percentDecode(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("Juicity %s:%d", u.Hostname(), port)
	}
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolJuicity
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.UUID = uuid
	cfg.Password = pass
	cfg.CongestionControl = firstNonEmpty(q.Get("congestion_control"), q.Get("cc"), "bbr")
	cfg.JuicityPinnedCertSha256 = firstNonEmpty(q.Get("pinned_certchain_sha256"), q.Get("pin"))
	cfg.TlsEnabled = true
	cfg.Sni = firstNonEmpty(q.Get("sni"), u.Hostname())
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("allowInsecure"), q.Get("insecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	if alpn := splitCSV(q.Get("alpn")); len(alpn) > 0 {
		cfg.Alpn = alpn
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func readProtoVarint(b []byte, pos int) (uint64, int, bool) {
	var v uint64
	var shift uint
	for pos < len(b) && shift < 64 {
		c := b[pos]
		pos++
		v |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			return v, pos, true
		}
		shift += 7
	}
	return 0, pos, false
}

func skipProtoField(b []byte, pos int, wireType uint64) (int, bool) {
	switch wireType {
	case 0:
		_, next, ok := readProtoVarint(b, pos)
		return next, ok
	case 1:
		if pos+8 > len(b) {
			return 0, false
		}
		return pos + 8, true
	case 2:
		l, next, ok := readProtoVarint(b, pos)
		if !ok || l > uint64(len(b)-next) {
			return 0, false
		}
		return next + int(l), true
	case 5:
		if pos+4 > len(b) {
			return 0, false
		}
		return pos + 4, true
	default:
		return 0, false
	}
}

func parseMieruProtobuf(rawPayload string) (*ParsedProxy, bool) {
	fragName := ""
	if idx := strings.IndexByte(rawPayload, '#'); idx >= 0 {
		fragName = percentDecode(rawPayload[idx+1:])
		rawPayload = rawPayload[:idx]
	}
	data, err := decodeBase64BytesFlexible(rawPayload)
	if err != nil || len(data) == 0 {
		return nil, false
	}
	type pbBinding struct {
		port      int
		portRange string
		protocol  string
	}
	type pbServer struct {
		ip       string
		domain   string
		bindings []pbBinding
	}
	type pbDialer struct {
		set          bool
		protocol     string
		host         string
		port         int
		udpAssociate bool
		username     string
		password     string
	}
	type pbProfile struct {
		name           string
		user           string
		pass           string
		servers        []pbServer
		mtu            int
		multiplexing   string
		handshakeMode  string
		trafficPattern string
		dialer         pbDialer
	}

	parseDialer := func(b []byte) (pbDialer, bool) {
		res := pbDialer{set: true}
		var hasAuth bool
		pos := 0
		for pos < len(b) {
			key, next, ok := readProtoVarint(b, pos)
			if !ok {
				return res, false
			}
			pos = next
			fn, wt := key>>3, key&0x07
			switch {
			case fn == 1 && wt == 0:
				v, n2, ok := readProtoVarint(b, pos)
				if !ok {
					return res, false
				}
				if v != 1 { // Only SOCKS5_PROXY_PROTOCOL (1) is defined/supported by Mieru.
					return res, false
				}
				res.protocol = "socks5"
				pos = n2
			case fn == 2 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return res, false
				}
				res.host = strings.TrimSpace(string(b[n2 : n2+int(l)]))
				pos = n2 + int(l)
			case fn == 3 && wt == 0:
				v, n2, ok := readProtoVarint(b, pos)
				if !ok || v < 1 || v > 65535 {
					return res, false
				}
				res.port = int(v)
				pos = n2
			case fn == 4 && wt == 0:
				v, n2, ok := readProtoVarint(b, pos)
				if !ok || (v != 0 && v != 1) {
					return res, false
				}
				res.udpAssociate = v == 1
				pos = n2
			case fn == 5 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return res, false
				}
				hasAuth = true
				ab := b[n2 : n2+int(l)]
				ap := 0
				for ap < len(ab) {
					ak, an, ok := readProtoVarint(ab, ap)
					if !ok {
						return res, false
					}
					ap = an
					afn, awt := ak>>3, ak&0x07
					if (afn == 1 || afn == 2) && awt == 2 {
						al, an2, ok := readProtoVarint(ab, ap)
						if !ok || al > uint64(len(ab)-an2) {
							return res, false
						}
						sv := string(ab[an2 : an2+int(al)])
						if afn == 1 {
							res.username = sv
						} else {
							res.password = sv
						}
						ap = an2 + int(al)
					} else {
						return res, false
					}
				}
				pos = n2 + int(l)
			default:
				// Fail closed on unknown ClientDialer fields so routing/auth constraints are never silently ignored.
				return res, false
			}
		}
		if res.protocol != "socks5" || res.host == "" || res.port < 1 || res.port > 65535 {
			return res, false
		}
		if hasAuth && (res.username == "" || res.password == "") {
			return res, false
		}
		return res, true
	}

	parseBinding := func(b []byte) (pbBinding, bool) {
		var res pbBinding
		pos := 0
		for pos < len(b) {
			key, next, ok := readProtoVarint(b, pos)
			if !ok {
				return res, false
			}
			pos = next
			fn, wt := key>>3, key&0x07
			switch {
			case fn == 1 && wt == 0:
				v, n2, ok := readProtoVarint(b, pos)
				if !ok {
					return res, false
				}
				res.port = int(v)
				pos = n2
			case fn == 2 && wt == 0:
				v, n2, ok := readProtoVarint(b, pos)
				if !ok {
					return res, false
				}
				switch v {
				case 1:
					res.protocol = "UDP"
				case 2:
					res.protocol = "TCP"
				}
				pos = n2
			case fn == 3 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return res, false
				}
				res.portRange = strings.TrimSpace(string(b[n2 : n2+int(l)]))
				pos = n2 + int(l)
			default:
				n2, ok := skipProtoField(b, pos, wt)
				if !ok {
					return res, false
				}
				pos = n2
			}
		}
		return res, true
	}

	parseServer := func(b []byte) (pbServer, bool) {
		var srv pbServer
		pos := 0
		for pos < len(b) {
			key, next, ok := readProtoVarint(b, pos)
			if !ok {
				return srv, false
			}
			pos = next
			fn, wt := key>>3, key&0x07
			switch {
			case fn == 1 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return srv, false
				}
				srv.ip = strings.TrimSpace(string(b[n2 : n2+int(l)]))
				pos = n2 + int(l)
			case fn == 2 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return srv, false
				}
				srv.domain = strings.TrimSpace(string(b[n2 : n2+int(l)]))
				pos = n2 + int(l)
			case fn == 3 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return srv, false
				}
				binding, ok := parseBinding(b[n2 : n2+int(l)])
				if !ok {
					return srv, false
				}
				srv.bindings = append(srv.bindings, binding)
				pos = n2 + int(l)
			default:
				n2, ok := skipProtoField(b, pos, wt)
				if !ok {
					return srv, false
				}
				pos = n2
			}
		}
		return srv, true
	}

	parseProfile := func(b []byte) (pbProfile, bool) {
		var p pbProfile
		pos := 0
		for pos < len(b) {
			key, next, ok := readProtoVarint(b, pos)
			if !ok {
				return p, false
			}
			pos = next
			fn, wt := key>>3, key&0x07
			switch {
			case fn == 1 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return p, false
				}
				p.name = strings.TrimSpace(string(b[n2 : n2+int(l)]))
				pos = n2 + int(l)
			case fn == 2 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return p, false
				}
				ub := b[n2 : n2+int(l)]
				up := 0
				for up < len(ub) {
					uk, un, ok := readProtoVarint(ub, up)
					if !ok {
						return p, false
					}
					up = un
					ufn, uwt := uk>>3, uk&0x07
					if (ufn == 1 || ufn == 2) && uwt == 2 {
						ul, un2, ok := readProtoVarint(ub, up)
						if !ok || ul > uint64(len(ub)-un2) {
							return p, false
						}
						sv := string(ub[un2 : un2+int(ul)])
						if ufn == 1 {
							p.user = sv
						} else {
							p.pass = sv
						}
						up = un2 + int(ul)
					} else {
						un2, ok := skipProtoField(ub, up, uwt)
						if !ok {
							return p, false
						}
						up = un2
					}
				}
				pos = n2 + int(l)
			case fn == 3 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return p, false
				}
				srv, ok := parseServer(b[n2 : n2+int(l)])
				if !ok {
					return p, false
				}
				p.servers = append(p.servers, srv)
				pos = n2 + int(l)
			case fn == 4 && wt == 0:
				v, n2, ok := readProtoVarint(b, pos)
				if !ok {
					return p, false
				}
				p.mtu = int(v)
				pos = n2
			case fn == 5 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return p, false
				}
				mb := b[n2 : n2+int(l)]
				mp := 0
				for mp < len(mb) {
					mk, mn, ok := readProtoVarint(mb, mp)
					if !ok {
						return p, false
					}
					mp = mn
					mfn, mwt := mk>>3, mk&0x07
					if mfn == 1 && mwt == 0 {
						mv, mn2, ok := readProtoVarint(mb, mp)
						if !ok {
							return p, false
						}
						switch mv {
						case 1:
							p.multiplexing = "MULTIPLEXING_OFF"
						case 2:
							p.multiplexing = "MULTIPLEXING_LOW"
						case 3:
							p.multiplexing = "MULTIPLEXING_MIDDLE"
						case 4:
							p.multiplexing = "MULTIPLEXING_HIGH"
						}
						mp = mn2
					} else {
						mn2, ok := skipProtoField(mb, mp, mwt)
						if !ok {
							return p, false
						}
						mp = mn2
					}
				}
				pos = n2 + int(l)
			case fn == 6 && wt == 0:
				v, n2, ok := readProtoVarint(b, pos)
				if !ok {
					return p, false
				}
				switch v {
				case 1:
					p.handshakeMode = "HANDSHAKE_STANDARD"
				case 2:
					p.handshakeMode = "HANDSHAKE_NO_WAIT"
				}
				pos = n2
			case fn == 7 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return p, false
				}
				if l > 0 {
					p.trafficPattern = base64.StdEncoding.EncodeToString(b[n2 : n2+int(l)])
				}
				pos = n2 + int(l)
			case fn == 8 && wt == 2:
				l, n2, ok := readProtoVarint(b, pos)
				if !ok || l > uint64(len(b)-n2) {
					return p, false
				}
				d, ok := parseDialer(b[n2 : n2+int(l)])
				if !ok {
					return p, false
				}
				p.dialer = d
				pos = n2 + int(l)
			case fn == 8:
				return p, false
			default:
				n2, ok := skipProtoField(b, pos, wt)
				if !ok {
					return p, false
				}
				pos = n2
			}
		}
		return p, true
	}

	var profiles []pbProfile
	activeName := ""
	pos := 0
	for pos < len(data) {
		key, next, ok := readProtoVarint(data, pos)
		if !ok {
			return nil, false
		}
		pos = next
		fn, wt := key>>3, key&0x07
		switch {
		case fn == 1 && wt == 2:
			l, n2, ok := readProtoVarint(data, pos)
			if !ok || l > uint64(len(data)-n2) {
				return nil, false
			}
			p, ok := parseProfile(data[n2 : n2+int(l)])
			if !ok {
				return nil, false
			}
			profiles = append(profiles, p)
			pos = n2 + int(l)
		case fn == 2 && wt == 2:
			l, n2, ok := readProtoVarint(data, pos)
			if !ok || l > uint64(len(data)-n2) {
				return nil, false
			}
			activeName = strings.TrimSpace(string(data[n2 : n2+int(l)]))
			pos = n2 + int(l)
		default:
			n2, ok := skipProtoField(data, pos, wt)
			if !ok {
				return nil, false
			}
			pos = n2
		}
	}
	if len(profiles) == 0 {
		return nil, false
	}
	chosen := profiles[0]
	if activeName != "" {
		foundActive := false
		for _, p := range profiles {
			if p.name == activeName {
				chosen = p
				foundActive = true
				break
			}
		}
		if !foundActive {
			return nil, false
		}
	}
	if chosen.user == "" || chosen.pass == "" || len(chosen.servers) == 0 {
		return nil, false
	}
	srv := chosen.servers[0]
	host := firstNonEmpty(srv.domain, srv.ip)
	if host == "" || len(srv.bindings) == 0 {
		return nil, false
	}
	binding := srv.bindings[0]
	if binding.protocol != "TCP" && binding.protocol != "UDP" {
		return nil, false
	}
	portRange := binding.portRange
	port := binding.port
	if portRange != "" {
		port = parseFirstPortFromPortsSpec(portRange)
	}
	if port < 1 || port > 65535 {
		return nil, false
	}
	transport := binding.protocol
	name := firstNonEmpty(fragName, chosen.name, fmt.Sprintf("Mieru %s:%d", host, port))
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolMieru
	cfg.Server = host
	cfg.ServerPort = port
	cfg.MieruPortRange = portRange
	cfg.MieruTransport = transport
	cfg.Username = chosen.user
	cfg.Password = chosen.pass
	cfg.MieruMultiplexing = chosen.multiplexing
	cfg.MieruHandshakeMode = chosen.handshakeMode
	cfg.MieruTrafficPattern = chosen.trafficPattern
	if chosen.mtu >= 576 {
		cfg.MieruMtu = chosen.mtu
	}
	if chosen.dialer.set {
		cfg.MieruDialerProtocol = chosen.dialer.protocol
		cfg.MieruDialerHost = chosen.dialer.host
		cfg.MieruDialerPort = chosen.dialer.port
		cfg.MieruDialerUdpAssociate = chosen.dialer.udpAssociate
		cfg.MieruDialerUsername = chosen.dialer.username
		cfg.MieruDialerPassword = chosen.dialer.password
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func appendProtoVarint(buf *bytes.Buffer, v uint64) {
	for v >= 0x80 {
		buf.WriteByte(byte(v) | 0x80)
		v >>= 7
	}
	buf.WriteByte(byte(v))
}

func appendProtoVarintField(buf *bytes.Buffer, fieldNum uint64, v uint64) {
	appendProtoVarint(buf, (fieldNum<<3)|0)
	appendProtoVarint(buf, v)
}

func appendProtoBytesField(buf *bytes.Buffer, fieldNum uint64, data []byte) {
	appendProtoVarint(buf, (fieldNum<<3)|2)
	appendProtoVarint(buf, uint64(len(data)))
	buf.Write(data)
}

func encodeMieruProtobufLink(name string, c model.ProxyConfig) string {
	profileName := firstNonEmpty(strings.TrimSpace(name), "default")
	var userBuf bytes.Buffer
	appendProtoBytesField(&userBuf, 1, []byte(c.Username))
	appendProtoBytesField(&userBuf, 2, []byte(c.Password))

	var bindingBuf bytes.Buffer
	if pr := strings.TrimSpace(c.MieruPortRange); pr != "" {
		appendProtoBytesField(&bindingBuf, 3, []byte(pr))
	} else {
		appendProtoVarintField(&bindingBuf, 1, uint64(c.ServerPort))
	}
	if strings.EqualFold(strings.TrimSpace(c.MieruTransport), "UDP") {
		appendProtoVarintField(&bindingBuf, 2, 1)
	} else {
		appendProtoVarintField(&bindingBuf, 2, 2)
	}

	var serverBuf bytes.Buffer
	if net.ParseIP(strings.TrimSpace(c.Server)) != nil {
		appendProtoBytesField(&serverBuf, 1, []byte(strings.TrimSpace(c.Server)))
	} else {
		appendProtoBytesField(&serverBuf, 2, []byte(strings.TrimSpace(c.Server)))
	}
	appendProtoBytesField(&serverBuf, 3, bindingBuf.Bytes())

	var profileBuf bytes.Buffer
	appendProtoBytesField(&profileBuf, 1, []byte(profileName))
	appendProtoBytesField(&profileBuf, 2, userBuf.Bytes())
	appendProtoBytesField(&profileBuf, 3, serverBuf.Bytes())
	if c.MieruMtu >= 576 {
		appendProtoVarintField(&profileBuf, 4, uint64(c.MieruMtu))
	}
	switch strings.ToUpper(strings.TrimSpace(c.MieruMultiplexing)) {
	case "MULTIPLEXING_OFF", "OFF":
		var mb bytes.Buffer
		appendProtoVarintField(&mb, 1, 1)
		appendProtoBytesField(&profileBuf, 5, mb.Bytes())
	case "MULTIPLEXING_LOW", "LOW":
		var mb bytes.Buffer
		appendProtoVarintField(&mb, 1, 2)
		appendProtoBytesField(&profileBuf, 5, mb.Bytes())
	case "MULTIPLEXING_MIDDLE", "MIDDLE", "MEDIUM":
		var mb bytes.Buffer
		appendProtoVarintField(&mb, 1, 3)
		appendProtoBytesField(&profileBuf, 5, mb.Bytes())
	case "MULTIPLEXING_HIGH", "HIGH":
		var mb bytes.Buffer
		appendProtoVarintField(&mb, 1, 4)
		appendProtoBytesField(&profileBuf, 5, mb.Bytes())
	}
	switch strings.ToUpper(strings.TrimSpace(c.MieruHandshakeMode)) {
	case "HANDSHAKE_STANDARD", "STANDARD":
		appendProtoVarintField(&profileBuf, 6, 1)
	case "HANDSHAKE_NO_WAIT", "NO_WAIT":
		appendProtoVarintField(&profileBuf, 6, 2)
	}
	if tp := strings.TrimSpace(c.MieruTrafficPattern); tp != "" {
		if tpBytes, err := decodeBase64BytesFlexible(tp); err == nil && len(tpBytes) > 0 {
			appendProtoBytesField(&profileBuf, 7, tpBytes)
		}
	}
	if strings.TrimSpace(c.MieruDialerHost) != "" || strings.TrimSpace(c.MieruDialerProtocol) != "" {
		var dialerBuf bytes.Buffer
		if strings.EqualFold(strings.TrimSpace(c.MieruDialerProtocol), "socks5") {
			appendProtoVarintField(&dialerBuf, 1, 1)
		}
		if dh := strings.TrimSpace(c.MieruDialerHost); dh != "" {
			appendProtoBytesField(&dialerBuf, 2, []byte(dh))
		}
		if c.MieruDialerPort > 0 {
			appendProtoVarintField(&dialerBuf, 3, uint64(c.MieruDialerPort))
		}
		if c.MieruDialerUdpAssociate {
			appendProtoVarintField(&dialerBuf, 4, 1)
		}
		if c.MieruDialerUsername != "" || c.MieruDialerPassword != "" {
			var authBuf bytes.Buffer
			appendProtoBytesField(&authBuf, 1, []byte(c.MieruDialerUsername))
			appendProtoBytesField(&authBuf, 2, []byte(c.MieruDialerPassword))
			appendProtoBytesField(&dialerBuf, 5, authBuf.Bytes())
		}
		appendProtoBytesField(&profileBuf, 8, dialerBuf.Bytes())
	}

	var cfgBuf bytes.Buffer
	appendProtoBytesField(&cfgBuf, 1, profileBuf.Bytes())
	appendProtoBytesField(&cfgBuf, 2, []byte(profileName))
	return "mieru://" + base64.StdEncoding.EncodeToString(cfgBuf.Bytes())
}

func parseMieru(line string) (*ParsedProxy, bool) {
	if strings.HasPrefix(strings.ToLower(line), "mieru://") && !strings.Contains(line, "@") {
		if parsed, ok := parseMieruProtobuf(line[len("mieru://"):]); ok {
			return parsed, true
		}
	}
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" || u.User == nil {
		return nil, false
	}
	user := u.User.Username()
	pass, _ := u.User.Password()
	if user == "" || pass == "" {
		return nil, false
	}
	q := u.Query()
	ports := q["port"]
	protos := q["protocol"]
	if len(ports) > 0 && len(protos) > 0 && len(ports) != len(protos) && (len(ports) > 1 || len(protos) > 1) {
		return nil, false
	}
	firstPort := u.Port()
	if len(ports) > 0 && strings.TrimSpace(ports[0]) != "" {
		firstPort = strings.TrimSpace(ports[0])
	}
	port := 0
	portRange := firstNonEmpty(q.Get("port-range"), q.Get("port_range"))
	if portRange == "" && strings.Contains(firstPort, "-") {
		portRange = strings.TrimSpace(firstPort)
	}
	if portRange != "" {
		port = parseFirstPortFromPortsSpec(portRange)
	} else {
		port = parsePortOrDefault(firstPort, 0)
	}
	if port < 1 || port > 65535 {
		return nil, false
	}
	firstProto := ""
	if len(protos) > 0 {
		firstProto = strings.TrimSpace(protos[0])
	}
	rawTransport := firstNonEmpty(firstProto, strings.TrimSpace(q.Get("transport")))
	transport := "TCP"
	if rawTransport != "" {
		upperTr := strings.ToUpper(rawTransport)
		if upperTr != "TCP" && upperTr != "UDP" {
			return nil, false
		}
		transport = upperTr
	}
	name := firstNonEmpty(percentDecode(u.Fragment), q.Get("profile"), fmt.Sprintf("Mieru %s:%d", u.Hostname(), port))
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolMieru
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.MieruPortRange = portRange
	cfg.MieruTransport = transport
	cfg.Username = user
	cfg.Password = pass
	cfg.MieruMultiplexing = firstNonEmpty(q.Get("multiplexing"), q.Get("mux"))
	cfg.MieruHandshakeMode = firstNonEmpty(q.Get("handshake-mode"), q.Get("handshake_mode"))
	cfg.MieruTrafficPattern = firstNonEmpty(q.Get("traffic-pattern"), q.Get("traffic_pattern"))
	if mtu, err := strconv.Atoi(q.Get("mtu")); err == nil && mtu >= 576 {
		cfg.MieruMtu = mtu
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func readQuicVarInt(b []byte, pos int) (uint64, int, bool) {
	if pos >= len(b) {
		return 0, pos, false
	}
	first := b[pos]
	size := 1 << (first >> 6)
	if pos+size > len(b) {
		return 0, pos, false
	}
	v := uint64(first & 0x3F)
	for i := 1; i < size; i++ {
		v = (v << 8) | uint64(b[pos+i])
	}
	return v, pos + size, true
}

func parseConcatenatedDERCertsToPEM(raw []byte) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var pems []string
	pos := 0
	for pos < len(raw) {
		if pos+2 > len(raw) || raw[pos] != 0x30 {
			return "", false
		}
		var headerLen, contentLen int
		lenByte := raw[pos+1]
		if lenByte < 0x80 {
			headerLen = 2
			contentLen = int(lenByte)
		} else {
			numBytes := int(lenByte & 0x7F)
			if numBytes == 0 || numBytes > 4 || pos+2+numBytes > len(raw) {
				return "", false
			}
			// Reject non-canonical DER lengths (leading zero byte or length < 128 in long form).
			if raw[pos+2] == 0 {
				return "", false
			}
			for i := 0; i < numBytes; i++ {
				contentLen = (contentLen << 8) | int(raw[pos+2+i])
			}
			if contentLen < 0x80 {
				return "", false
			}
			headerLen = 2 + numBytes
		}
		if contentLen > len(raw)-(pos+headerLen) {
			return "", false
		}
		certEnd := pos + headerLen + contentLen
		certDER := raw[pos:certEnd]
		if _, err := x509.ParseCertificate(certDER); err != nil {
			return "", false
		}
		block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
		pems = append(pems, strings.TrimSpace(string(block)))
		pos = certEnd
	}
	if len(pems) == 0 {
		return "", false
	}
	return strings.Join(pems, "\n"), true
}

func parseStrictPEMCerts(raw string) (string, bool) {
	// Parse strictly block-by-block instead of calling pem.Decode, which silently skips malformed
	// PEM blocks when a valid PEM block appears later in the same payload.
	text := strings.TrimSpace(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(raw))
	if text == "" {
		return "", false
	}
	const beginMarker = "-----BEGIN CERTIFICATE-----"
	const endMarker = "-----END CERTIFICATE-----"
	var pems []string
	pos := 0
	for pos < len(text) {
		for pos < len(text) && (text[pos] == ' ' || text[pos] == '\t' || text[pos] == '\n') {
			pos++
		}
		if pos >= len(text) {
			break
		}
		if !strings.HasPrefix(text[pos:], beginMarker) {
			return "", false
		}
		bodyStart := pos + len(beginMarker)
		relEnd := strings.Index(text[bodyStart:], endMarker)
		if relEnd < 0 {
			return "", false
		}
		endIdx := bodyStart + relEnd
		rawBody := text[bodyStart:endIdx]
		var b64 strings.Builder
		b64.Grow(len(rawBody))
		for i := 0; i < len(rawBody); i++ {
			ch := rawBody[i]
			if ch == ' ' || ch == '\t' || ch == '\n' {
				continue
			}
			b64.WriteByte(ch)
		}
		if b64.Len() == 0 {
			return "", false
		}
		der, err := base64.StdEncoding.DecodeString(b64.String())
		if err != nil || len(der) == 0 {
			return "", false
		}
		if _, err := x509.ParseCertificate(der); err != nil {
			return "", false
		}
		encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		pems = append(pems, strings.TrimSpace(string(encoded)))
		pos = endIdx + len(endMarker)
	}
	if len(pems) == 0 {
		return "", false
	}
	return strings.Join(pems, "\n"), true
}

func parseStrictCertPEMOrDER(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if strings.Contains(s, "-----BEGIN") {
		return parseStrictPEMCerts(s)
	}
	dec, err := decodeBase64BytesFlexible(s)
	if err != nil || len(dec) == 0 {
		return "", false
	}
	if strings.Contains(string(dec), "-----BEGIN") {
		return parseStrictPEMCerts(string(dec))
	}
	return parseConcatenatedDERCertsToPEM(dec)
}

func parseTrustTunnelDeepLinkPayload(rawPayload string) (*ParsedProxy, string, bool) {
	if idx := strings.IndexByte(rawPayload, '#'); idx >= 0 {
		rawPayload = rawPayload[:idx]
	}
	data, err := decodeBase64BytesFlexible(rawPayload)
	if err != nil || len(data) == 0 {
		return nil, "", false
	}
	var (
		hostname     string
		addresses    []string
		customSni    string
		username     string
		password     string
		skipVerify   bool
		tlsCertPEM   string
		upstreamQuic bool
		displayName  string
		subURL       string
		tlsFp        string
	)
	pos := 0
	for pos < len(data) {
		tag, next, ok := readQuicVarInt(data, pos)
		if !ok {
			return nil, "", false
		}
		length, valStart, ok := readQuicVarInt(data, next)
		if !ok || length > uint64(len(data)-valStart) {
			return nil, "", false
		}
		lenInt := int(length)
		valEnd := valStart + lenInt
		val := data[valStart:valEnd]
		switch tag {
		case 0x00:
			ver, endPos, ok := readQuicVarInt(val, 0)
			if !ok || endPos != lenInt || ver > 2 {
				return nil, "", false
			}
		case 0x01:
			hostname = strings.TrimSpace(string(val))
		case 0x02:
			if addr := strings.TrimSpace(string(val)); addr != "" {
				addresses = append(addresses, addr)
			}
		case 0x03:
			customSni = strings.TrimSpace(string(val))
		case 0x04:
			if lenInt != 1 || (val[0] != 0 && val[0] != 1) {
				return nil, "", false
			}
		case 0x05:
			username = string(val)
		case 0x06:
			password = string(val)
		case 0x07:
			if lenInt != 1 || (val[0] != 0 && val[0] != 1) {
				return nil, "", false
			}
			skipVerify = val[0] == 1
		case 0x08:
			pemChain, ok := parseConcatenatedDERCertsToPEM(val)
			if !ok {
				return nil, "", false
			}
			tlsCertPEM = pemChain
		case 0x09:
			if lenInt != 1 {
				return nil, "", false
			}
			switch val[0] {
			case 0x01:
				upstreamQuic = false
			case 0x02:
				upstreamQuic = true
			default:
				return nil, "", false
			}
		case 0x0A:
			if lenInt != 1 || (val[0] != 0 && val[0] != 1) {
				return nil, "", false
			}
		case 0x0C:
			displayName = strings.TrimSpace(string(val))
		case 0x0E:
			uStr := strings.TrimSpace(string(val))
			if !strings.HasPrefix(strings.ToLower(uStr), "https://") || strings.ContainsAny(uStr, " \t\r\n") {
				return nil, "", false
			}
			parsedURL, parseErr := url.Parse(uStr)
			if parseErr != nil || !strings.EqualFold(parsedURL.Scheme, "https") || parsedURL.Hostname() == "" {
				return nil, "", false
			}
			subURL = uStr
		case 0x10:
			if lenInt != 1 {
				return nil, "", false
			}
			switch val[0] {
			case 0x00, 0x01:
				tlsFp = "chrome"
			case 0x02:
				tlsFp = "safari"
			case 0x03:
				tlsFp = "firefox"
			case 0x04:
				tlsFp = "android"
			case 0x05, 0x06:
				tlsFp = ""
			default:
				return nil, "", false
			}
		default:
			// Ignore unknown tags for forward compatibility per TrustTunnel DEEP_LINK.md
		}
		pos = valEnd
	}
	hasStatic := hostname != "" && len(addresses) > 0 && username != "" && password != ""
	if !hasStatic && subURL == "" {
		return nil, "", false
	}
	var proxy *ParsedProxy
	if hasStatic {
		firstAddr := addresses[0]
		server := hostname
		port := 443
		if h, pStr, err := net.SplitHostPort(firstAddr); err == nil {
			if strings.TrimSpace(h) != "" {
				server = strings.TrimSpace(h)
			}
			if p := parsePortOrDefault(pStr, 0); p > 0 {
				port = p
			}
		} else if strings.HasPrefix(firstAddr, "[") && strings.HasSuffix(firstAddr, "]") && len(firstAddr) > 2 {
			server = firstAddr[1 : len(firstAddr)-1]
		} else if firstAddr != "" {
			server = firstAddr
		}
		name := firstNonEmpty(displayName, hostname, fmt.Sprintf("TrustTunnel %s:%d", server, port))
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
		cfg.AllowInsecure = skipVerify
		proxy = &ParsedProxy{Name: name, Config: cfg}
	}
	return proxy, subURL, true
}

func parseTrustTunnelDeepLink(rawPayload string) (*ParsedProxy, bool) {
	proxy, _, ok := parseTrustTunnelDeepLinkPayload(rawPayload)
	if !ok || proxy == nil {
		return nil, false
	}
	return proxy, true
}

func parseTrustTunnel(line string) (*ParsedProxy, bool) {
	if strings.HasPrefix(strings.ToLower(line), "tt://?") {
		return parseTrustTunnelDeepLink(line[len("tt://?"):])
	}
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	user, pass := "", ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	q := u.Query()
	port := parsePortOrDefault(u.Port(), 443)
	name := percentDecode(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("TrustTunnel %s:%d", u.Hostname(), port)
	}
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolTrustTunnel
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.Username = user
	cfg.Password = pass
	cfg.TrustTunnelQuic = isTruthy(q.Get("quic")) || strings.EqualFold(q.Get("protocol"), "http3") || strings.EqualFold(q.Get("protocol"), "h3")
	cfg.TrustTunnelHealthCheck = isTruthy(firstNonEmpty(q.Get("health_check"), q.Get("health-check")))
	cfg.CongestionControl = firstNonEmpty(q.Get("congestion_control"), q.Get("cc"), "bbr")
	cfg.TlsEnabled = true
	cfg.Sni = firstNonEmpty(q.Get("sni"), u.Hostname())
	cfg.UtlsFingerprint = firstNonEmpty(q.Get("fp"), q.Get("fingerprint"))
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("allowInsecure"), q.Get("insecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	if rawCert := strings.TrimSpace(firstNonEmpty(q.Get("cert"), q.Get("certificate"))); rawCert != "" {
		pemChain, ok := parseStrictCertPEMOrDER(rawCert)
		if !ok {
			return nil, false
		}
		cfg.TlsCertificate = pemChain
	}
	if alpn := splitCSV(q.Get("alpn")); len(alpn) > 0 {
		cfg.Alpn = alpn
	}
	if ech := strings.TrimSpace(q.Get("ech")); ech != "" {
		cfg.EchEnabled = true
		cfg.EchConfig = ech
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseMasque(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	q := u.Query()
	port := parsePortOrDefault(u.Port(), 2408)
	priv := firstNonEmpty(q.Get("private_key"), q.Get("private-key"))
	if priv == "" && u.User != nil {
		priv = u.User.Username()
	}
	pub := firstNonEmpty(q.Get("public_key"), q.Get("public-key"))
	name := percentDecode(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("MASQUE %s:%d", u.Hostname(), port)
	}
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolMasque
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.MasquePrivateKey = priv
	cfg.MasquePublicKey = pub
	if addrs := splitCSV(firstNonEmpty(q.Get("address"), q.Get("local_address"))); len(addrs) > 0 {
		cfg.MasqueLocalAddresses = addrs
	} else {
		cfg.MasqueLocalAddresses = []string{"172.16.0.2/32"}
	}
	cfg.MasqueUri = firstNonEmpty(q.Get("uri"), "https://cloudflareaccess.com")
	if mtu, err := strconv.Atoi(q.Get("mtu")); err == nil && mtu >= 1200 {
		cfg.MasqueMtu = mtu
	} else {
		cfg.MasqueMtu = 1280
	}
	cfg.CongestionControl = firstNonEmpty(q.Get("congestion_control"), q.Get("cc"), "bbr")
	cfg.TlsEnabled = true
	cfg.Sni = firstNonEmpty(q.Get("sni"), u.Hostname())
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("allowInsecure"), q.Get("insecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseOpenConnectLink(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	q := u.Query()
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolOpenConnect
	cfg.Server = u.Hostname()
	cfg.ServerPort = parsePortOrDefault(u.Port(), 443)
	if u.User != nil {
		cfg.Username = u.User.Username()
		cfg.Password, _ = u.User.Password()
	}
	ocPath := u.EscapedPath()
	if ocPath == "/" {
		ocPath = ""
	}
	cfg.OcPath = ocPath
	cfg.OcFlavor = firstNonEmpty(q.Get("flavor"), "anyconnect")
	cfg.OcAuthGroup = q.Get("auth_group")
	cfg.OcCookie = q.Get("cookie")
	cfg.OcNoUdp = q.Get("no_udp") == "1"
	cfg.OcFingerprint = q.Get("fingerprint")
	cfg.OcCa = q.Get("ca")
	cfg.Sni = q.Get("sni")
	cfg.AllowInsecure = q.Get("insecure") == "1"
	return &ParsedProxy{Name: firstNonEmpty(u.Fragment, cfg.Server), Config: cfg}, true
}

func parseOpenVPNLink(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	q := u.Query()
	port := parsePortOrDefault(u.Port(), 1194)
	user, pass := "", ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	decodePEM := func(raw string) string {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return ""
		}
		if strings.Contains(raw, "-----BEGIN") {
			return raw
		}
		if dec, err := decodeBase64Flexible(raw); err == nil && strings.TrimSpace(dec) != "" {
			return dec
		}
		return raw
	}
	name := percentDecode(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("OpenVPN %s:%d", u.Hostname(), port)
	}
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolOpenVPN
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.Username = user
	cfg.Password = pass
	cfg.OvpnMode = firstNonEmpty(q.Get("mode"), "tls")
	cfg.OvpnNetwork = firstNonEmpty(q.Get("network"), q.Get("proto"), "udp")
	cfg.Sni = q.Get("sni")
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("allowInsecure"), q.Get("insecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	cfg.OvpnCaCert = decodePEM(q.Get("ca"))
	if fps := topology.NormalizeOpenVPNPeerFingerprints(splitCSV(firstNonEmpty(q.Get("peer_fingerprint"), q.Get("fingerprint")))); len(fps) > 0 {
		cfg.OvpnPeerFingerprints = fps
	}
	cfg.OvpnClientCert = decodePEM(q.Get("cert"))
	cfg.OvpnClientKey = decodePEM(q.Get("key"))
	cfg.OvpnStaticKey = decodePEM(q.Get("static_key"))
	cfg.OvpnTlsCryptType = firstNonEmpty(q.Get("tls_crypt_type"), q.Get("wrap_type"))
	cfg.OvpnTlsCryptKey = decodePEM(firstNonEmpty(q.Get("tls_crypt"), q.Get("tls_auth")))
	if cfg.OvpnTlsCryptKey != "" && cfg.OvpnTlsCryptType == "" {
		if q.Get("tls_auth") != "" {
			cfg.OvpnTlsCryptType = "tls_auth"
		} else {
			cfg.OvpnTlsCryptType = "tls_crypt"
		}
	}
	cfg.OvpnKeyDirection = q.Get("key_direction")
	cfg.OvpnCipher = q.Get("cipher")
	if dcs := splitCSV(q.Get("data_ciphers")); len(dcs) > 0 {
		cfg.OvpnDataCiphers = dcs
	}
	cfg.OvpnAuth = q.Get("auth")
	if addrs := splitCSV(q.Get("address")); len(addrs) > 0 {
		cfg.OvpnLocalAddresses = addrs
	}
	if mtu, err := strconv.Atoi(q.Get("mtu")); err == nil && mtu >= 576 {
		cfg.OvpnMtu = mtu
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func ExportShareLink(name string, c model.ProxyConfig) string {
	// Nodes with local detour references or local chain hops cannot round-trip faithfully
	// through standalone share URIs without silently altering proxy routing paths.
	if c.Protocol == model.ProtocolChain || strings.TrimSpace(c.DetourRef) != "" {
		return ""
	}
	if c.Protocol == model.ProtocolCustom {
		return c.RawSingBoxJson
	}
	link := exportShareLinkRaw(name, c)
	trimmed := strings.TrimSpace(link)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
		return ""
	}
	parsed, ok := ParseShareLink(trimmed)
	if !ok || !configsRoundTripEquivalent(c, parsed.Config) {
		return ""
	}
	return trimmed
}

func normalizeConfigForRoundTrip(c model.ProxyConfig) model.ProxyConfig {
	out := c
	out.SourceProvider = ""
	out.SourceName = ""
	out.RawSingBoxJson = ""

	srv := strings.TrimSpace(out.Server)
	if strings.HasPrefix(srv, "[") && strings.HasSuffix(srv, "]") && len(srv) > 2 {
		srv = srv[1 : len(srv)-1]
	}
	out.Server = strings.ToLower(srv)
	out.Sni = strings.ToLower(strings.TrimSpace(out.Sni))
	out.TransportHost = strings.ToLower(strings.TrimSpace(out.TransportHost))
	out.UtlsFingerprint = strings.ToLower(strings.TrimSpace(out.UtlsFingerprint))
	out.Transport = strings.ToLower(strings.TrimSpace(out.Transport))
	if out.Transport == "" {
		out.Transport = "tcp"
	}

	// Normalize transport headers: fold single Host header into TransportHost on HTTP-family
	// transports, while strictly preserving all other custom headers and multi-value headers.
	if len(out.TransportHeaders) > 0 {
		cleaned := make(map[string][]string, len(out.TransportHeaders))
		for k, vals := range out.TransportHeaders {
			ck := strings.ToLower(strings.TrimSpace(k))
			if ck == "" {
				continue
			}
			var cleanVals []string
			for _, v := range vals {
				if tv := strings.TrimSpace(v); tv != "" {
					cleanVals = append(cleanVals, tv)
				}
			}
			if len(cleanVals) == 0 {
				continue
			}
			if ck == "host" && len(cleanVals) == 1 &&
				(out.Transport == "ws" || out.Transport == "http" || out.Transport == "h2" || out.Transport == "httpupgrade" || out.Transport == "xhttp") {
				hv := strings.ToLower(cleanVals[0])
				if out.TransportHost == "" {
					out.TransportHost = hv
					continue
				}
				if out.TransportHost == hv {
					continue
				}
			}
			cleaned[ck] = cleanVals
		}
		if len(cleaned) > 0 {
			out.TransportHeaders = cleaned
		} else {
			out.TransportHeaders = nil
		}
	} else {
		out.TransportHeaders = nil
	}

	if out.Transport == "grpc" {
		out.GrpcServiceName = firstNonEmpty(out.GrpcServiceName, out.TransportPath)
		out.TransportPath = ""
	}
	if out.Transport == "ws" || out.Transport == "http" || out.Transport == "h2" || out.Transport == "httpupgrade" || out.Transport == "xhttp" {
		if strings.TrimSpace(out.TransportPath) == "" {
			out.TransportPath = "/"
		}
	}
	if out.WsEarlyData <= 0 {
		out.WsEarlyData = 0
		out.WsEarlyDataHeader = ""
	} else {
		if strings.TrimSpace(out.WsEarlyDataHeader) == "" {
			out.WsEarlyDataHeader = "sec-websocket-protocol"
		} else {
			out.WsEarlyDataHeader = strings.ToLower(strings.TrimSpace(out.WsEarlyDataHeader))
		}
	}

	if len(out.Alpn) > 0 {
		var alpn []string
		for _, a := range out.Alpn {
			if ta := strings.TrimSpace(a); ta != "" {
				alpn = append(alpn, ta)
			}
		}
		out.Alpn = alpn
	} else {
		out.Alpn = nil
	}

	if !out.MuxEnabled {
		out.MuxProtocol = ""
		out.MuxMaxConnections = 0
		out.MuxMinStreams = 0
		out.MuxMaxStreams = 0
		out.MuxPadding = false
	} else if strings.TrimSpace(out.MuxProtocol) == "" {
		out.MuxProtocol = "h2mux"
	} else {
		out.MuxProtocol = strings.ToLower(strings.TrimSpace(out.MuxProtocol))
	}

	if !out.EchEnabled {
		out.EchConfig = ""
	}
	if out.RealityEnabled {
		out.TlsEnabled = true
	}
	switch out.Protocol {
	case model.ProtocolTrojan, model.ProtocolHysteria2, model.ProtocolHysteria, model.ProtocolTUIC,
		model.ProtocolAnyTLS, model.ProtocolShadowTLS, model.ProtocolNaive, model.ProtocolJuicity,
		model.ProtocolTrustTunnel, model.ProtocolMasque, model.ProtocolOpenConnect:
		out.TlsEnabled = true
	}
	switch out.Protocol {
	case model.ProtocolNaive, model.ProtocolJuicity, model.ProtocolTrustTunnel, model.ProtocolMasque:
		if out.Sni == out.Server {
			out.Sni = ""
		}
	}

	// Zero out protocol-irrelevant default fields while preserving every protocol-active field.
	if out.Protocol == model.ProtocolShadowsocks {
		out.Method = topology.SSCipher(out.Method)
		out.Plugin = topology.SSPlugin(out.Plugin)
		if out.Plugin != "" {
			out.PluginOpts = topology.SSPluginOptions(out.Plugin, out.PluginOpts)
		} else {
			out.PluginOpts = ""
		}
		// Shadowsocks outbounds in sing-box do not read top-level TLS/uTLS fields
		// (e.g. restls carries client-fingerprint inside plugin_opts).
		out.TlsEnabled = false
		out.Sni = ""
		out.UtlsFingerprint = ""
		out.Alpn = nil
		out.AllowInsecure = false
		out.TlsCertificate = ""
		out.EchEnabled = false
		out.EchConfig = ""
		out.RealityEnabled = false
		out.RealityPublicKey = ""
		out.RealityShortId = ""
	} else if out.Protocol == model.ProtocolShadowsocksR {
		out.Method = firstNonEmpty(strings.ToLower(strings.TrimSpace(out.Method)), "aes-256-cfb")
		out.SsrProtocol = firstNonEmpty(strings.TrimSpace(out.SsrProtocol), "origin")
		out.SsrObfs = firstNonEmpty(strings.TrimSpace(out.SsrObfs), "plain")
		out.Plugin = ""
		out.PluginOpts = ""
		out.SsUotVersion = 0
	} else {
		out.Method = ""
		out.Plugin = ""
		out.PluginOpts = ""
		out.SsUotVersion = 0
	}
	if out.Protocol == model.ProtocolHysteria2 {
		if strings.TrimSpace(out.RealmUrl) != "" {
			if normURL, _, ok := topology.NormalizeRealmURL(out.RealmUrl); ok {
				out.RealmUrl = normURL
				if gw, err := url.Parse(normURL); err == nil {
					if strings.Trim(gw.EscapedPath(), "/") == "" {
						out.RealmUrl = gw.Scheme + "://" + gw.Host
					}
					out.Server = strings.ToLower(gw.Hostname())
					if p, err := strconv.Atoi(gw.Port()); err == nil && p > 0 {
						out.ServerPort = p
					} else if gw.Scheme == "http" {
						out.ServerPort = 80
					} else {
						out.ServerPort = 443
					}
				}
			}
		}
		if strings.TrimSpace(out.ObfsType) == "" {
			out.ObfsPassword = ""
		}
	}
	if out.Protocol == model.ProtocolHysteria {
		if out.UpMbps <= 0 {
			out.UpMbps = 50
		}
		if out.DownMbps <= 0 {
			out.DownMbps = 100
		}
		if strings.TrimSpace(out.ObfsPassword) != "" {
			out.ObfsType = "xplus"
		} else {
			out.ObfsType = ""
		}
	}
	if out.Protocol == model.ProtocolShadowTLS {
		if out.ProtocolVersion < 1 || out.ProtocolVersion > 3 {
			out.ProtocolVersion = 3
		}
	}
	if out.Protocol == model.ProtocolSnell {
		if out.ProtocolVersion != 6 {
			out.ProtocolVersion = 4
		}
	}
	if out.Protocol == model.ProtocolSSH {
		if strings.TrimSpace(out.Username) == "" {
			out.Username = "root"
		}
	}
	if out.Protocol == model.ProtocolMieru {
		out.MieruTransport = firstNonEmpty(strings.ToUpper(strings.TrimSpace(out.MieruTransport)), "TCP")
		if out.MieruMtu < 576 {
			out.MieruMtu = 0
		}
	}
	if out.Protocol == model.ProtocolOpenVPN {
		out.OvpnPeerFingerprints = topology.NormalizeOpenVPNPeerFingerprints(out.OvpnPeerFingerprints)
		out.OvpnMode = strings.ToLower(strings.TrimSpace(out.OvpnMode))
		out.OvpnNetwork = strings.ToLower(strings.TrimSpace(out.OvpnNetwork))
		if out.OvpnMtu < 576 {
			out.OvpnMtu = 0
		}
	}
	if out.Protocol == model.ProtocolVMESS {
		out.Security = strings.ToLower(strings.TrimSpace(out.Security))
		if out.Security == "" {
			out.Security = "auto"
		}
	} else {
		out.Security = ""
		out.AlterID = 0
	}
	if out.Protocol == model.ProtocolVLESS {
		out.VlessEncryption = strings.ToLower(strings.TrimSpace(out.VlessEncryption))
		if out.VlessEncryption == "" {
			out.VlessEncryption = "none"
		}
		out.Flow = normalizeVlessFlow(out.Flow)
	} else {
		out.VlessEncryption = ""
		out.Flow = ""
	}
	if out.Protocol == model.ProtocolVLESS || out.Protocol == model.ProtocolVMESS {
		out.PacketEncoding = strings.ToLower(strings.TrimSpace(out.PacketEncoding))
		if out.PacketEncoding == "" {
			out.PacketEncoding = "xudp"
		}
	} else {
		out.PacketEncoding = ""
	}
	if out.Protocol == model.ProtocolSOCKS5 {
		out.SocksVersion = strings.ToLower(strings.TrimSpace(out.SocksVersion))
		if out.SocksVersion == "" {
			out.SocksVersion = "5"
		}
	} else {
		out.SocksVersion = ""
	}
	if out.Protocol == model.ProtocolTUIC {
		out.CongestionControl = strings.ToLower(strings.TrimSpace(out.CongestionControl))
		if out.CongestionControl == "" {
			out.CongestionControl = "bbr"
		}
		out.UdpRelayMode = strings.ToLower(strings.TrimSpace(out.UdpRelayMode))
		if out.UdpRelayMode == "" {
			out.UdpRelayMode = "native"
		}
	} else {
		if out.Protocol == model.ProtocolJuicity || out.Protocol == model.ProtocolTrustTunnel || out.Protocol == model.ProtocolMasque {
			out.CongestionControl = strings.ToLower(strings.TrimSpace(out.CongestionControl))
		} else {
			out.CongestionControl = ""
		}
		out.UdpRelayMode = ""
		out.ZeroRttHandshake = false
	}
	if out.Protocol == model.ProtocolWireGuard {
		if out.WgMtu <= 0 {
			out.WgMtu = 1280
		}
		if len(out.WgLocalAddresses) == 0 {
			out.WgLocalAddresses = []string{"10.0.0.2/32"}
		}
		if len(out.WgReserved) == 0 {
			out.WgReserved = nil
		}
		if len(out.WgAmnezia) == 0 {
			out.WgAmnezia = nil
		}
	} else {
		out.WgPrivateKey = ""
		out.WgPeerPublicKey = ""
		out.WgPreSharedKey = ""
		out.WgLocalAddresses = nil
		out.WgReserved = nil
		out.WgAllowedIPs = nil
		out.WgPersistentKeepalive = 0
		out.WgAdditionalPeers = nil
		out.WgMtu = 0
		out.WgAmnezia = nil
	}
	if out.Protocol != model.ProtocolNaive {
		out.NaiveQuic = false
		out.NaiveUot = false
		out.NaiveInsecureConcurrency = 0
	}
	if len(out.ServerPorts) == 0 {
		out.ServerPorts = nil
	}
	if len(out.SshHostKey) == 0 {
		out.SshHostKey = nil
	}
	if len(out.RealmStun) == 0 {
		out.RealmStun = nil
	}
	if len(out.MasqueLocalAddresses) == 0 {
		out.MasqueLocalAddresses = nil
	}
	if len(out.OvpnPeerFingerprints) == 0 {
		out.OvpnPeerFingerprints = nil
	}
	if len(out.OvpnDataCiphers) == 0 {
		out.OvpnDataCiphers = nil
	}
	if len(out.OvpnLocalAddresses) == 0 {
		out.OvpnLocalAddresses = nil
	}
	if len(out.ServerDnsFallbacks) == 0 {
		out.ServerDnsFallbacks = nil
	}
	if len(out.ChainHops) == 0 {
		out.ChainHops = nil
	}
	return out
}

func configsRoundTripEquivalent(orig, reparsed model.ProxyConfig) bool {
	a, err1 := json.Marshal(normalizeConfigForRoundTrip(orig))
	b, err2 := json.Marshal(normalizeConfigForRoundTrip(reparsed))
	if err1 != nil || err2 != nil {
		return false
	}
	return string(a) == string(b)
}

func exportShareLinkRaw(name string, c model.ProxyConfig) string {
	frag := "#" + url.QueryEscape(name)
	hostPort := net.JoinHostPort(c.Server, strconv.Itoa(c.ServerPort))
	switch c.Protocol {
	case model.ProtocolVLESS:
		q := url.Values{}
		if c.VlessEncryption != "" {
			q.Set("encryption", c.VlessEncryption)
		}
		if c.Transport != "" && c.Transport != "tcp" {
			q.Set("type", c.Transport)
		}
		if c.RealityEnabled {
			q.Set("security", "reality")
			if c.RealityPublicKey != "" {
				q.Set("pbk", c.RealityPublicKey)
			}
			if c.RealityShortId != "" {
				q.Set("sid", c.RealityShortId)
			}
		} else if c.TlsEnabled {
			q.Set("security", "tls")
		}
		if c.Sni != "" {
			q.Set("sni", c.Sni)
		}
		if c.Flow != "" {
			q.Set("flow", c.Flow)
		}
		if c.UtlsFingerprint != "" {
			q.Set("fp", c.UtlsFingerprint)
		}
		if c.TransportPath != "" {
			q.Set("path", c.TransportPath)
		}
		if c.Transport == "ws" && c.WsEarlyData > 0 {
			q.Set("ed", strconv.Itoa(c.WsEarlyData))
			q.Set("eh", c.WsEarlyDataHeader)
		}
		if c.TransportHost != "" {
			q.Set("host", c.TransportHost)
		}
		if c.GrpcServiceName != "" {
			q.Set("serviceName", c.GrpcServiceName)
		}
		if strings.EqualFold(c.Transport, "xhttp") || strings.EqualFold(c.Transport, "splithttp") {
			if c.XhttpMode != "" {
				q.Set("mode", c.XhttpMode)
			}
			if c.XhttpExtra != "" {
				q.Set("extra", c.XhttpExtra)
			}
		}
		if c.EchEnabled && c.EchConfig != "" {
			q.Set("ech", c.EchConfig)
		}
		if c.AllowInsecure {
			q.Set("allowInsecure", "1")
		}
		qs := ""
		if len(q) > 0 {
			qs = "?" + q.Encode()
		}
		return fmt.Sprintf("vless://%s@%s%s%s", url.PathEscape(c.UUID), hostPort, qs, frag)
	case model.ProtocolVMESS:
		tlsField := ""
		if c.RealityEnabled {
			tlsField = "reality"
		} else if c.TlsEnabled {
			tlsField = "tls"
		}
		exportedPath := c.TransportPath
		if strings.EqualFold(c.Transport, "grpc") && c.GrpcServiceName != "" {
			exportedPath = c.GrpcServiceName
		}
		obj := map[string]any{
			"v":    "2",
			"ps":   name,
			"add":  c.Server,
			"port": strconv.Itoa(c.ServerPort),
			"id":   c.UUID,
			"aid":  strconv.Itoa(c.AlterID),
			"scy":  firstNonEmpty(c.Security, "auto"),
			"net":  firstNonEmpty(c.Transport, "tcp"),
			"type": "none",
			"host": c.TransportHost,
			"path": exportedPath,
			"tls":  tlsField,
			"sni":  c.Sni,
			"fp":   c.UtlsFingerprint,
		}
		if c.Transport == "ws" && c.WsEarlyData > 0 {
			obj["ed"] = c.WsEarlyData
			obj["eh"] = c.WsEarlyDataHeader
		}
		if c.RealityEnabled {
			if c.RealityPublicKey != "" {
				obj["pbk"] = c.RealityPublicKey
			}
			if c.RealityShortId != "" {
				obj["sid"] = c.RealityShortId
			}
		}
		if len(c.Alpn) > 0 {
			obj["alpn"] = strings.Join(c.Alpn, ",")
		}
		if strings.EqualFold(c.Transport, "xhttp") || strings.EqualFold(c.Transport, "splithttp") {
			if c.XhttpMode != "" {
				obj["mode"] = c.XhttpMode
			}
			if c.XhttpExtra != "" {
				obj["extra"] = c.XhttpExtra
			}
		}
		if c.EchEnabled && c.EchConfig != "" {
			obj["ech"] = c.EchConfig
		}
		if c.AllowInsecure {
			obj["allowInsecure"] = "1"
			obj["skip-cert-verify"] = "true"
		}
		raw, _ := json.Marshal(obj)
		return "vmess://" + base64.StdEncoding.EncodeToString(raw)
	case model.ProtocolShadowsocks:
		method := topology.SSCipher(c.Method)
		creds := base64.RawURLEncoding.EncodeToString([]byte(method + ":" + c.Password))
		if strings.HasPrefix(method, "2022-") {
			creds = url.PathEscape(method) + ":" + strings.ReplaceAll(url.QueryEscape(c.Password), "+", "%20")
		}
		query := ""
		if plugin := topology.SSPlugin(c.Plugin); plugin != "" {
			if c.PluginOpts != "" {
				plugin += ";" + topology.SSPluginOptions(plugin, c.PluginOpts)
			}
			query = "/?plugin=" + strings.ReplaceAll(url.QueryEscape(plugin), "+", "%20")
		}
		return fmt.Sprintf("ss://%s@%s%s%s", creds, hostPort, query, frag)
	case model.ProtocolTrojan:
		q := url.Values{}
		if c.RealityEnabled {
			q.Set("security", "reality")
			if c.RealityPublicKey != "" {
				q.Set("pbk", c.RealityPublicKey)
			}
			if c.RealityShortId != "" {
				q.Set("sid", c.RealityShortId)
			}
		}
		if c.Sni != "" {
			q.Set("sni", c.Sni)
		}
		if c.UtlsFingerprint != "" {
			q.Set("fp", c.UtlsFingerprint)
		}
		if len(c.Alpn) > 0 {
			q.Set("alpn", strings.Join(c.Alpn, ","))
		}
		if c.Transport != "" && c.Transport != "tcp" {
			q.Set("type", c.Transport)
		}
		if c.TransportPath != "" {
			q.Set("path", c.TransportPath)
		}
		if c.Transport == "ws" && c.WsEarlyData > 0 {
			q.Set("ed", strconv.Itoa(c.WsEarlyData))
			q.Set("eh", c.WsEarlyDataHeader)
		}
		if c.TransportHost != "" {
			q.Set("host", c.TransportHost)
		}
		if c.GrpcServiceName != "" {
			q.Set("serviceName", c.GrpcServiceName)
		}
		if strings.EqualFold(c.Transport, "xhttp") || strings.EqualFold(c.Transport, "splithttp") {
			if c.XhttpMode != "" {
				q.Set("mode", c.XhttpMode)
			}
			if c.XhttpExtra != "" {
				q.Set("extra", c.XhttpExtra)
			}
		}
		if c.EchEnabled && c.EchConfig != "" {
			q.Set("ech", c.EchConfig)
		}
		if c.AllowInsecure {
			q.Set("allowInsecure", "1")
		}
		qs := ""
		if len(q) > 0 {
			qs = "?" + q.Encode()
		}
		return fmt.Sprintf("trojan://%s@%s%s%s", url.PathEscape(c.Password), hostPort, qs, frag)
	case model.ProtocolHysteria2:
		q := url.Values{}
		if len(c.Alpn) > 0 {
			q.Set("alpn", strings.Join(c.Alpn, ","))
		}
		if c.Sni != "" {
			q.Set("sni", c.Sni)
		}
		if c.AllowInsecure {
			q.Set("insecure", "1")
		}
		if c.ObfsType != "" {
			q.Set("obfs", c.ObfsType)
			if c.ObfsPassword != "" {
				q.Set("obfs-password", c.ObfsPassword)
			}
		}
		if c.RealmUrl != "" {
			normURL, _, ok := topology.NormalizeRealmURL(c.RealmUrl)
			if !ok || c.RealmId == "" {
				return ""
			}
			gateway, err := url.Parse(normURL)
			if err != nil || gateway.Host == "" || strings.Trim(gateway.EscapedPath(), "/") != "" {
				return ""
			}
			scheme := "hysteria2+realm"
			if gateway.Scheme == "http" {
				scheme += "+http"
			}
			q.Set("auth", c.Password)
			for _, server := range c.RealmStun {
				q.Add("stun", server)
			}
			if c.RealmIpVersion > 0 {
				q.Set("ip_version", strconv.Itoa(c.RealmIpVersion))
			}
			return fmt.Sprintf("%s://%s@%s/%s?%s%s", scheme, url.User(c.RealmToken), gateway.Host, url.PathEscape(c.RealmId), q.Encode(), frag)
		}
		if len(c.ServerPorts) > 0 {
			q.Set("mport", strings.Join(c.ServerPorts, ","))
		}
		if c.HopInterval != "" {
			q.Set("hop-interval", c.HopInterval)
		}
		qs := ""
		if len(q) > 0 {
			qs = "?" + q.Encode()
		}
		return fmt.Sprintf("hysteria2://%s@%s%s%s", url.User(c.Password), hostPort, qs, frag)
	case model.ProtocolHysteria:
		q := url.Values{}
		q.Set("protocol", "udp")
		if c.Password != "" {
			q.Set("auth", c.Password)
		}
		if c.Sni != "" {
			q.Set("peer", c.Sni)
		}
		if c.AllowInsecure {
			q.Set("insecure", "1")
		}
		up := c.UpMbps
		if up <= 0 {
			up = 50
		}
		down := c.DownMbps
		if down <= 0 {
			down = 100
		}
		q.Set("upmbps", strconv.Itoa(up))
		q.Set("downmbps", strconv.Itoa(down))
		if len(c.Alpn) > 0 {
			q.Set("alpn", strings.Join(c.Alpn, ","))
		}
		if c.ObfsPassword != "" {
			q.Set("obfs", "xplus")
			q.Set("obfsParam", c.ObfsPassword)
		}
		if len(c.ServerPorts) > 0 {
			q.Set("mport", strings.Join(c.ServerPorts, ","))
		}
		if c.HopInterval != "" {
			q.Set("hop-interval", c.HopInterval)
		}
		return fmt.Sprintf("hysteria://%s?%s%s", hostPort, q.Encode(), frag)
	case model.ProtocolAnyTLS:
		q := url.Values{}
		if c.Sni != "" {
			q.Set("sni", c.Sni)
		}
		if len(c.Alpn) > 0 {
			q.Set("alpn", strings.Join(c.Alpn, ","))
		}
		if c.AllowInsecure {
			q.Set("insecure", "1")
		}
		if c.UtlsFingerprint != "" {
			q.Set("fp", c.UtlsFingerprint)
		}
		if c.IdleSessionCheckInterval != "" {
			q.Set("idle_session_check_interval", c.IdleSessionCheckInterval)
		}
		if c.IdleSessionTimeout != "" {
			q.Set("idle_session_timeout", c.IdleSessionTimeout)
		}
		if c.MinIdleSession > 0 {
			q.Set("min_idle_session", strconv.Itoa(c.MinIdleSession))
		}
		qs := ""
		if len(q) > 0 {
			qs = "?" + q.Encode()
		}
		return fmt.Sprintf("anytls://%s@%s%s%s", url.PathEscape(c.Password), hostPort, qs, frag)
	case model.ProtocolShadowTLS:
		ver := c.ProtocolVersion
		if ver < 1 || ver > 3 {
			ver = 3
		}
		q := url.Values{}
		q.Set("version", strconv.Itoa(ver))
		if c.Sni != "" {
			q.Set("sni", c.Sni)
		}
		if c.UtlsFingerprint != "" {
			q.Set("fp", c.UtlsFingerprint)
		}
		if len(c.Alpn) > 0 {
			q.Set("alpn", strings.Join(c.Alpn, ","))
		}
		if c.AllowInsecure {
			q.Set("insecure", "1")
		}
		auth := ""
		if c.Password != "" {
			auth = url.PathEscape(c.Password) + "@"
		}
		return fmt.Sprintf("shadowtls://%s%s?%s%s", auth, hostPort, q.Encode(), frag)
	case model.ProtocolSSH:
		q := url.Values{}
		if c.SshPrivateKey != "" {
			q.Set("pk", base64.StdEncoding.EncodeToString([]byte(c.SshPrivateKey)))
		}
		if c.SshPrivateKeyPassphrase != "" {
			q.Set("passphrase", c.SshPrivateKeyPassphrase)
		}
		if len(c.SshHostKey) > 0 {
			q.Set("hk", strings.Join(c.SshHostKey, ","))
		}
		if c.SshClientVersion != "" {
			q.Set("client_version", c.SshClientVersion)
		}
		user := c.Username
		if user == "" {
			user = "root"
		}
		auth := url.PathEscape(user)
		if c.Password != "" {
			auth += ":" + url.PathEscape(c.Password)
		}
		qs := ""
		if len(q) > 0 {
			qs = "?" + q.Encode()
		}
		return fmt.Sprintf("ssh://%s@%s%s%s", auth, hostPort, qs, frag)
	case model.ProtocolSnell:
		ver := 4
		if c.ProtocolVersion == 6 {
			ver = 6
		}
		q := url.Values{}
		q.Set("version", strconv.Itoa(ver))
		if c.SnellUserKey != "" {
			q.Set("userkey", c.SnellUserKey)
		}
		if c.SnellReuse {
			q.Set("reuse", "1")
		}
		if ver == 4 {
			if c.ObfsType != "" {
				q.Set("obfs", c.ObfsType)
			}
			if c.TransportHost != "" {
				q.Set("obfs-host", c.TransportHost)
			}
		} else if c.SnellMode != "" {
			q.Set("mode", c.SnellMode)
		}
		return fmt.Sprintf("snell://%s@%s?%s%s", url.PathEscape(c.Password), hostPort, q.Encode(), frag)
	case model.ProtocolTUIC:
		q := url.Values{}
		if c.Sni != "" {
			q.Set("sni", c.Sni)
		}
		if c.CongestionControl != "" {
			q.Set("congestion_control", c.CongestionControl)
		}
		if c.UdpRelayMode != "" {
			q.Set("udp_relay_mode", c.UdpRelayMode)
		}
		if c.AllowInsecure {
			q.Set("allow_insecure", "1")
		}
		return fmt.Sprintf("tuic://%s:%s@%s?%s%s", url.PathEscape(c.UUID), url.PathEscape(c.Password), hostPort, q.Encode(), frag)
	case model.ProtocolWireGuard:
		if len(c.WgAdditionalPeers) > 0 {
			return "" // A single-peer URI cannot represent this tunnel.
		}
		q := url.Values{}
		if len(c.WgAllowedIPs) > 0 {
			q.Set("allowedips", strings.Join(c.WgAllowedIPs, ","))
		}
		if c.WgPersistentKeepalive > 0 {
			q.Set("keepalive", strconv.Itoa(int(c.WgPersistentKeepalive)))
		}
		if len(c.WgReserved) == 3 {
			q.Set("reserved", fmt.Sprintf("%d,%d,%d", c.WgReserved[0], c.WgReserved[1], c.WgReserved[2]))
		}
		if len(c.WgAmnezia) > 0 {
			raw, _ := json.Marshal(c.WgAmnezia)
			q.Set("amnezia", string(raw))
		}
		q.Set("publickey", c.WgPeerPublicKey)
		if len(c.WgLocalAddresses) > 0 {
			q.Set("address", strings.Join(c.WgLocalAddresses, ","))
		}
		if c.WgPreSharedKey != "" {
			q.Set("presharedkey", c.WgPreSharedKey)
		}
		if c.WgMtu > 0 {
			q.Set("mtu", strconv.Itoa(c.WgMtu))
		}
		return fmt.Sprintf("wireguard://%s@%s?%s%s", url.PathEscape(c.WgPrivateKey), hostPort, q.Encode(), frag)
	case model.ProtocolNaive:
		scheme := "naive+https"
		if c.NaiveQuic {
			scheme = "naive+quic"
		}
		auth := ""
		if c.Username != "" || c.Password != "" {
			auth = url.PathEscape(c.Username) + ":" + url.PathEscape(c.Password) + "@"
		}
		q := url.Values{}
		if c.Sni != "" && c.Sni != c.Server {
			q.Set("sni", c.Sni)
		}
		if c.UtlsFingerprint != "" {
			q.Set("fp", c.UtlsFingerprint)
		}
		if c.AllowInsecure {
			q.Set("insecure", "1")
		}
		if !c.NaiveUot {
			q.Set("uot", "0")
		}
		if c.NaiveInsecureConcurrency > 0 {
			q.Set("insecure-concurrency", strconv.Itoa(c.NaiveInsecureConcurrency))
		}
		if c.EchEnabled && c.EchConfig != "" {
			q.Set("ech", c.EchConfig)
		}
		qs := ""
		if len(q) > 0 {
			qs = "?" + q.Encode()
		}
		return fmt.Sprintf("%s://%s%s%s%s", scheme, auth, hostPort, qs, frag)
	case model.ProtocolShadowsocksR:
		b64 := base64.RawURLEncoding.EncodeToString
		protoName := firstNonEmpty(c.SsrProtocol, "origin")
		method := firstNonEmpty(c.Method, "aes-256-cfb")
		obfs := firstNonEmpty(c.SsrObfs, "plain")
		core := fmt.Sprintf("%s:%d:%s:%s:%s:%s", c.Server, c.ServerPort, protoName, method, obfs, b64([]byte(c.Password)))
		var params []string
		if c.SsrObfsParam != "" {
			params = append(params, "obfsparam="+b64([]byte(c.SsrObfsParam)))
		}
		if c.SsrProtocolParam != "" {
			params = append(params, "protoparam="+b64([]byte(c.SsrProtocolParam)))
		}
		if name != "" {
			params = append(params, "remarks="+b64([]byte(name)))
		}
		if len(params) > 0 {
			core += "/?" + strings.Join(params, "&")
		}
		return "ssr://" + b64([]byte(core))
	case model.ProtocolJuicity:
		q := url.Values{}
		if c.CongestionControl != "" {
			q.Set("congestion_control", c.CongestionControl)
		}
		if c.Sni != "" && c.Sni != c.Server {
			q.Set("sni", c.Sni)
		}
		if c.AllowInsecure {
			q.Set("allow_insecure", "1")
		}
		if c.JuicityPinnedCertSha256 != "" {
			q.Set("pinned_certchain_sha256", c.JuicityPinnedCertSha256)
		}
		qs := ""
		if len(q) > 0 {
			qs = "?" + q.Encode()
		}
		return fmt.Sprintf("juicity://%s@%s%s%s", url.UserPassword(c.UUID, c.Password).String(), hostPort, qs, frag)
	case model.ProtocolMieru:
		if strings.TrimSpace(c.MieruDialerHost) != "" || strings.TrimSpace(c.MieruDialerProtocol) != "" {
			return encodeMieruProtobufLink(name, c)
		}
		q := url.Values{}
		q.Set("profile", firstNonEmpty(strings.TrimSpace(name), "default"))
		if c.MieruPortRange != "" {
			q.Set("port", c.MieruPortRange)
		} else {
			q.Set("port", strconv.Itoa(c.ServerPort))
		}
		q.Set("protocol", firstNonEmpty(strings.ToUpper(c.MieruTransport), "TCP"))
		if c.MieruMultiplexing != "" {
			q.Set("multiplexing", c.MieruMultiplexing)
		}
		if c.MieruHandshakeMode != "" {
			q.Set("handshake-mode", c.MieruHandshakeMode)
		}
		if c.MieruTrafficPattern != "" {
			q.Set("traffic-pattern", c.MieruTrafficPattern)
		}
		if c.MieruMtu > 0 {
			q.Set("mtu", strconv.Itoa(c.MieruMtu))
		}
		serverHost := c.Server
		if strings.Contains(serverHost, ":") && !strings.HasPrefix(serverHost, "[") {
			serverHost = "[" + serverHost + "]"
		}
		return fmt.Sprintf("mierus://%s@%s?%s%s", url.UserPassword(c.Username, c.Password).String(), serverHost, q.Encode(), frag)
	case model.ProtocolTrustTunnel:
		auth := ""
		if c.Username != "" || c.Password != "" {
			auth = url.UserPassword(c.Username, c.Password).String() + "@"
		}
		q := url.Values{}
		if c.TrustTunnelQuic {
			q.Set("quic", "1")
			if c.CongestionControl != "" {
				q.Set("cc", c.CongestionControl)
			}
		}
		if c.TrustTunnelHealthCheck {
			q.Set("health_check", "1")
		}
		if c.Sni != "" && c.Sni != c.Server {
			q.Set("sni", c.Sni)
		}
		if c.UtlsFingerprint != "" {
			q.Set("fp", c.UtlsFingerprint)
		}
		if c.AllowInsecure {
			q.Set("insecure", "1")
		}
		if cert := strings.TrimSpace(c.TlsCertificate); cert != "" {
			q.Set("cert", base64.RawURLEncoding.EncodeToString([]byte(cert)))
		}
		if c.EchEnabled && c.EchConfig != "" {
			q.Set("ech", c.EchConfig)
		}
		qs := ""
		if len(q) > 0 {
			qs = "?" + q.Encode()
		}
		return fmt.Sprintf("trusttunnel://%s%s%s%s", auth, hostPort, qs, frag)
	case model.ProtocolMasque:
		q := url.Values{}
		if c.MasquePrivateKey != "" {
			q.Set("private_key", c.MasquePrivateKey)
		}
		if c.MasquePublicKey != "" {
			q.Set("public_key", c.MasquePublicKey)
		}
		if len(c.MasqueLocalAddresses) > 0 {
			q.Set("address", strings.Join(c.MasqueLocalAddresses, ","))
		}
		if c.MasqueUri != "" {
			q.Set("uri", c.MasqueUri)
		}
		if c.MasqueMtu > 0 {
			q.Set("mtu", strconv.Itoa(c.MasqueMtu))
		}
		if c.CongestionControl != "" {
			q.Set("cc", c.CongestionControl)
		}
		if c.Sni != "" && c.Sni != c.Server {
			q.Set("sni", c.Sni)
		}
		if c.AllowInsecure {
			q.Set("insecure", "1")
		}
		return fmt.Sprintf("masque://%s?%s%s", hostPort, q.Encode(), frag)
	case model.ProtocolOpenConnect:
		// Private client keys, client certs (unsupported in URL format), and session cookies stay local.
		if c.OcKey != "" || c.OcCertificate != "" || c.OcCookie != "" {
			return ""
		}
		q := url.Values{}
		for k, value := range map[string]string{"flavor": c.OcFlavor, "auth_group": c.OcAuthGroup,
			"fingerprint": c.OcFingerprint, "ca": c.OcCa, "sni": c.Sni} {
			if value != "" {
				q.Set(k, value)
			}
		}
		if c.OcNoUdp {
			q.Set("no_udp", "1")
		}
		if c.AllowInsecure {
			q.Set("insecure", "1")
		}
		auth := ""
		if c.Username != "" || c.Password != "" {
			auth = url.UserPassword(c.Username, c.Password).String() + "@"
		}
		path := ""
		if trimmed := strings.TrimLeft(c.OcPath, "/"); trimmed != "" {
			path = "/" + trimmed
		}
		qs := ""
		if len(q) > 0 {
			qs = "?" + q.Encode()
		}
		return fmt.Sprintf("openconnect://%s%s%s%s%s", auth, hostPort, path, qs, frag)
	case model.ProtocolOpenVPN:
		b64 := base64.RawURLEncoding.EncodeToString
		auth := ""
		if c.Username != "" || c.Password != "" {
			auth = url.UserPassword(c.Username, c.Password).String() + "@"
		}
		q := url.Values{}
		if c.OvpnMode != "" {
			q.Set("mode", c.OvpnMode)
		}
		if c.OvpnNetwork != "" {
			q.Set("network", c.OvpnNetwork)
		}
		if c.Sni != "" {
			q.Set("sni", c.Sni)
		}
		if c.AllowInsecure {
			q.Set("insecure", "1")
		}
		if c.OvpnCaCert != "" {
			q.Set("ca", b64([]byte(c.OvpnCaCert)))
		}
		if fps := topology.NormalizeOpenVPNPeerFingerprints(c.OvpnPeerFingerprints); len(fps) > 0 {
			q.Set("peer_fingerprint", strings.Join(fps, ","))
		}
		if c.OvpnClientCert != "" {
			q.Set("cert", b64([]byte(c.OvpnClientCert)))
		}
		if c.OvpnClientKey != "" {
			q.Set("key", b64([]byte(c.OvpnClientKey)))
		}
		if c.OvpnStaticKey != "" {
			q.Set("static_key", b64([]byte(c.OvpnStaticKey)))
		}
		if c.OvpnTlsCryptType != "" {
			q.Set("tls_crypt_type", c.OvpnTlsCryptType)
		}
		if c.OvpnTlsCryptKey != "" {
			q.Set("tls_crypt", b64([]byte(c.OvpnTlsCryptKey)))
		}
		if c.OvpnKeyDirection != "" {
			q.Set("key_direction", c.OvpnKeyDirection)
		}
		if c.OvpnCipher != "" {
			q.Set("cipher", c.OvpnCipher)
		}
		if len(c.OvpnDataCiphers) > 0 {
			q.Set("data_ciphers", strings.Join(c.OvpnDataCiphers, ","))
		}
		if c.OvpnAuth != "" {
			q.Set("auth", c.OvpnAuth)
		}
		if len(c.OvpnLocalAddresses) > 0 {
			q.Set("address", strings.Join(c.OvpnLocalAddresses, ","))
		}
		if c.OvpnMtu > 0 {
			q.Set("mtu", strconv.Itoa(c.OvpnMtu))
		}
		return fmt.Sprintf("openvpn://%s%s?%s%s", auth, hostPort, q.Encode(), frag)
	case model.ProtocolSOCKS5:
		ver := strings.ToLower(strings.TrimSpace(c.SocksVersion))
		if ver != "4" && ver != "4a" {
			ver = "5"
		}
		scheme := "socks" + ver
		if c.Username != "" {
			return fmt.Sprintf("%s://%s:%s@%s%s", scheme, url.PathEscape(c.Username), url.PathEscape(c.Password), hostPort, frag)
		}
		return fmt.Sprintf("%s://%s%s", scheme, hostPort, frag)
	case model.ProtocolHTTP:
		scheme := "http"
		if c.TlsEnabled {
			scheme = "https"
		}
		if c.Username != "" {
			return fmt.Sprintf("%s://%s:%s@%s%s", scheme, url.PathEscape(c.Username), url.PathEscape(c.Password), hostPort, frag)
		}
		return fmt.Sprintf("%s://%s%s", scheme, hostPort, frag)
	case model.ProtocolChain:
		return ""
	default:
		return c.RawSingBoxJson
	}
}

// ExportGroupShareLinks exports all portable URI links in order, skipping raw custom JSON,
// chained nodes, detour-bound nodes, or protocols that cannot round-trip as single-line URIs.
func ExportGroupShareLinks(profiles []model.ProxyProfile) (links string, exported int, skipped int) {
	lines := make([]string, 0, len(profiles))
	for _, p := range profiles {
		if p.Config.Protocol == model.ProtocolCustom ||
			p.Config.Protocol == model.ProtocolChain ||
			strings.TrimSpace(p.Config.DetourRef) != "" {
			skipped++
			continue
		}
		link := strings.TrimSpace(ExportShareLink(p.Name, p.Config))
		if link == "" || strings.ContainsAny(link, "\r\n") {
			skipped++
			continue
		}
		lines = append(lines, link)
		exported++
	}
	return strings.Join(lines, "\n"), exported, skipped
}

// ExtractSubscriptionURL resolves a single subscription URL from plain HTTP(S), base64 sub://,
// or common QR/client deep-link formats (clash://install-config?url=..., sing-box://import-remote-profile?url=..., etc.).
func ExtractSubscriptionURL(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n ") {
		return "", false
	}
	lower := strings.ToLower(trimmed)
	var candidate string
	switch {
	case strings.HasPrefix(lower, "tt://?"):
		_, subURL, ok := parseTrustTunnelDeepLinkPayload(trimmed[len("tt://?"):])
		if !ok || subURL == "" {
			return "", false
		}
		return subURL, true
	case strings.HasPrefix(lower, "sub://"):
		dec, err := decodeBase64Flexible(trimmed[len("sub://"):])
		if err != nil {
			return "", false
		}
		inner := strings.TrimSpace(dec)
		il := strings.ToLower(inner)
		if !strings.HasPrefix(il, "http://") && !strings.HasPrefix(il, "https://") {
			return "", false
		}
		candidate = inner
	case strings.HasPrefix(lower, "clash://"),
		strings.HasPrefix(lower, "clashmeta://"),
		strings.HasPrefix(lower, "mihomo://"),
		strings.HasPrefix(lower, "sing-box://"),
		strings.HasPrefix(lower, "hacbox://"):
		qIdx := strings.IndexByte(trimmed, '?')
		if qIdx < 0 {
			return "", false
		}
		rawQuery := trimmed[qIdx+1:]
		if hashIdx := strings.IndexByte(rawQuery, '#'); hashIdx >= 0 {
			rawQuery = rawQuery[:hashIdx]
		}
		q, err := url.ParseQuery(rawQuery)
		if err != nil {
			return "", false
		}
		u := strings.TrimSpace(q.Get("url"))
		ul := strings.ToLower(u)
		if !strings.HasPrefix(ul, "http://") && !strings.HasPrefix(ul, "https://") {
			return "", false
		}
		candidate = u
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		candidate = trimmed
	default:
		return "", false
	}

	u, err := url.Parse(candidate)
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	hasUser := u.User != nil && u.User.Username() != ""
	hasPath := u.Path != "" && u.Path != "/"
	hasQuery := u.RawQuery != ""
	if hasUser && !hasPath && !hasQuery {
		return "", false
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && ip.To4() != nil {
		port := u.Port()
		if port != "" && port != "80" && port != "443" && !hasPath && !hasQuery {
			return "", false
		}
	}
	return candidate, true
}

func decodeBase64BytesFlexible(raw string) ([]byte, error) {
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

func decodeBase64Flexible(raw string) (string, error) {
	b, err := decodeBase64BytesFlexible(raw)
	return string(b), err
}

func percentDecode(s string) string {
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

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func isTruthy(v string) bool {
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

func parsePortOrDefault(raw string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n > 0 && n <= 65535 {
		return n
	}
	return def
}

func parseMbps(raw string) int {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimSuffix(s, "mbps")
	s = strings.TrimSpace(s)
	n, _ := strconv.Atoi(s)
	if n < 0 {
		return 0
	}
	return n
}

func splitHostPort(hp string) (string, string, error) {
	if strings.HasPrefix(hp, "[") {
		return net.SplitHostPort(hp)
	}
	if idx := strings.LastIndexByte(hp, ':'); idx > 0 {
		return hp[:idx], hp[idx+1:], nil
	}
	return hp, "", nil
}

func normalizeSsCipher(raw string) string {
	return topology.SSCipher(raw)
}

func normalizeVlessFlow(f string) string {
	f = strings.TrimSpace(f)
	if strings.HasPrefix(f, "xtls-rprx-vision") {
		return "xtls-rprx-vision"
	}
	return f
}

func strVal(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		if x {
			return "true"
		}
		return "false"
	default:
		return strings.TrimSpace(fmt.Sprint(x))
	}
}

func intVal(v any, def int) int {
	if v == nil {
		return def
	}
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			return n
		}
	}
	return def
}
