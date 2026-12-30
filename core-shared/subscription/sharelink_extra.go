package subscription

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/hacrubin/hacbox/core-shared/topology"
	"github.com/hacrubin/hacbox/core-shared/transportopt"
)

func parseShadowTLS(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	port := PortOrDefault(u.Port(), 443)
	q := u.Query()
	ver := intVal(firstNonEmpty(q.Get("version"), q.Get("v")), 3)
	pass := firstNonEmpty(q.Get("password"), q.Get("pass"))
	sni := firstNonEmpty(q.Get("sni"), q.Get("host"), q.Get("peer"))
	if u.User != nil {
		rawUser := u.User.Username()
		if p, ok := u.User.Password(); ok && p != "" {
			rawUser = rawUser + ":" + p
		}
		if decoded, decErr := DecodeBase64(rawUser); decErr == nil && strings.HasPrefix(strings.TrimSpace(decoded), "{") {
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
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("ShadowTLS %s:%d", u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "SHADOWTLS"
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.ProtocolVersion = ver
	cfg.Password = pass
	cfg.TlsEnabled = true
	cfg.Sni = sni
	cfg.Alpn = SplitCSV(q.Get("alpn"))
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("insecure"), q.Get("allowInsecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	cfg.UtlsFingerprint = firstNonEmpty(q.Get("fp"), q.Get("fingerprint"))
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseSSH(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	port := PortOrDefault(u.Port(), 22)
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
		if decoded, decErr := DecodeBase64(pk); decErr == nil && strings.Contains(decoded, "PRIVATE KEY") {
			pk = decoded
		}
	}
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("SSH %s:%d", u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "SSH"
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.Username = user
	cfg.Password = pass
	cfg.SshPrivateKey = pk
	cfg.SshPrivateKeyPassphrase = firstNonEmpty(q.Get("passphrase"), q.Get("private_key_passphrase"))
	cfg.SshHostKey = SplitCSV(firstNonEmpty(q.Get("hk"), q.Get("host_key")))
	cfg.SshClientVersion = firstNonEmpty(q.Get("client_version"), q.Get("client-version"))
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseSnell(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	port := PortOrDefault(u.Port(), 443)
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
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("Snell %s:%d", u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "SNELL"
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.ProtocolVersion = ver
	cfg.Password = psk
	cfg.SnellUserKey = firstNonEmpty(q.Get("userkey"), q.Get("user_key"))
	cfg.SnellReuse = IsTruthy(q.Get("reuse"))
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
	port := PortOrDefault(u.Port(), 51820)
	q := u.Query()
	if priv == "" {
		priv = q.Get("privatekey")
	}
	pub := firstNonEmpty(q.Get("publickey"), q.Get("peer_public_key"))
	if priv == "" || pub == "" {
		return nil, false
	}
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("WG %s:%d", u.Hostname(), port)
	}
	addrs := SplitCSV(firstNonEmpty(q.Get("address"), q.Get("ip")))
	if len(addrs) == 0 {
		addrs = []string{"10.0.0.2/32"}
	}
	var reserved []int
	for _, tok := range SplitCSV(q.Get("reserved")) {
		n, err := strconv.ParseUint(tok, 10, 8)
		if err != nil {
			return nil, false
		}
		reserved = append(reserved, int(n))
	}
	if len(reserved) != 0 && len(reserved) != 3 {
		return nil, false
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "WIREGUARD"
	for _, key := range []string{"allowedips", "allowed_ips", "allowed-ips"} {
		for _, raw := range q[key] {
			ranges := SplitCSV(raw)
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
		awgOpts, awgOK := AmneziaOptionsStrict(rawMap)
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
	port := PortOrDefault(u.Port(), 443)
	user, pass := "", ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	q := u.Query()
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("Naive %s:%d", u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "NAIVE"
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.Username = user
	cfg.Password = pass
	cfg.NaiveQuic = isQuic || IsTruthy(q.Get("quic"))
	cfg.NaiveUot = !strings.EqualFold(q.Get("uot"), "0") && !strings.EqualFold(q.Get("uot"), "false")
	if cfg.NaiveUot {
		cfg.NaiveUotVersion = 2
		if v := firstNonEmpty(q.Get("uot-version"), q.Get("uot_version"), q.Get("udp-over-tcp-version")); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				cfg.NaiveUotVersion = n
			} else {
				cfg.NaiveUotVersion = -1
			}
		}
	}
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
	port := PortOrDefault(u.Port(), 1080)
	user, pass := "", ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
		if pass == "" && !strings.Contains(user, ":") {
			if dec, err := DecodeBase64(user); err == nil && strings.Contains(dec, ":") {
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
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("SOCKS%s %s:%d", ver, u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "SOCKS5"
	cfg.SocksVersion = ver
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.Username = user
	cfg.Password = pass
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseShadowsocksR(line string) (*ParsedProxy, bool) {
	rawBody := strings.TrimSpace(line[len("ssr://"):])
	decoded, err := DecodeBase64(rawBody)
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
	port := PortOrDefault(parts[1], 0)
	if server == "" || port <= 0 {
		return nil, false
	}
	pass, err := DecodeBase64(parts[5])
	if err != nil {
		pass = parts[5]
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "SHADOWSOCKSR"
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
				if d, err := DecodeBase64(op); err == nil {
					cfg.SsrObfsParam = d
				} else {
					cfg.SsrObfsParam = op
				}
			}
			if pp := q.Get("protoparam"); pp != "" {
				if d, err := DecodeBase64(pp); err == nil {
					cfg.SsrProtocolParam = d
				} else {
					cfg.SsrProtocolParam = pp
				}
			}
			if remStr := q.Get("remarks"); remStr != "" {
				if d, err := DecodeBase64(remStr); err == nil {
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
	port := PortOrDefault(u.Port(), 443)
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("Juicity %s:%d", u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "JUICITY"
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.UUID = uuid
	cfg.Password = pass
	cfg.CongestionControl = firstNonEmpty(q.Get("congestion_control"), q.Get("cc"), "bbr")
	cfg.JuicityPinnedCertSha256 = firstNonEmpty(q.Get("pinned_certchain_sha256"), q.Get("pin"))
	cfg.TlsEnabled = true
	cfg.Sni = firstNonEmpty(q.Get("sni"), u.Hostname())
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("allowInsecure"), q.Get("insecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	if alpn := SplitCSV(q.Get("alpn")); len(alpn) > 0 {
		cfg.Alpn = alpn
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}

func parseMasque(line string) (*ParsedProxy, bool) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, false
	}
	q := u.Query()
	port := PortOrDefault(u.Port(), 2408)
	priv := firstNonEmpty(q.Get("private_key"), q.Get("private-key"))
	if priv == "" && u.User != nil {
		priv = u.User.Username()
	}
	pub := firstNonEmpty(q.Get("public_key"), q.Get("public-key"))
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("MASQUE %s:%d", u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "MASQUE"
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.MasquePrivateKey = priv
	cfg.MasqueNetwork = transportopt.Masque(firstNonEmpty(q.Get("transport"), q.Get("network")))
	cfg.MasquePublicKey = pub
	if addrs := SplitCSV(firstNonEmpty(q.Get("address"), q.Get("local_address"))); len(addrs) > 0 {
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
	cfg := topology.NodeDefaults()
	cfg.Protocol = "OPENCONNECT"
	cfg.Server = u.Hostname()
	cfg.ServerPort = PortOrDefault(u.Port(), 443)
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
	port := PortOrDefault(u.Port(), 1194)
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
		if dec, err := DecodeBase64(raw); err == nil && strings.TrimSpace(dec) != "" {
			return dec
		}
		return raw
	}
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("OpenVPN %s:%d", u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "OPENVPN"
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.Username = user
	cfg.Password = pass
	cfg.OvpnMode = firstNonEmpty(q.Get("mode"), "tls")
	cfg.OvpnNetwork = firstNonEmpty(q.Get("network"), q.Get("proto"), "udp")
	cfg.Sni = q.Get("sni")
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("allowInsecure"), q.Get("insecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	cfg.OvpnCaCert = decodePEM(q.Get("ca"))
	if fps := topology.NormalizeOpenVPNPeerFingerprints(SplitCSV(firstNonEmpty(q.Get("peer_fingerprint"), q.Get("fingerprint")))); len(fps) > 0 {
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
	if dcs := SplitCSV(q.Get("data_ciphers")); len(dcs) > 0 {
		cfg.OvpnDataCiphers = dcs
	}
	cfg.OvpnAuth = q.Get("auth")
	if addrs := SplitCSV(q.Get("address")); len(addrs) > 0 {
		cfg.OvpnLocalAddresses = addrs
	}
	if mtu, err := strconv.Atoi(q.Get("mtu")); err == nil && mtu >= 576 {
		cfg.OvpnMtu = mtu
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}
