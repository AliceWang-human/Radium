package subscription

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/hacrubin/hacbox/core-shared/topology"
)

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

func ParseTrustTunnelCertificate(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if strings.Contains(s, "-----BEGIN") {
		return parseStrictPEMCerts(s)
	}
	dec, err := DecodeBase64Bytes(s)
	if err != nil || len(dec) == 0 {
		return "", false
	}
	if strings.Contains(string(dec), "-----BEGIN") {
		return parseStrictPEMCerts(string(dec))
	}
	return parseConcatenatedDERCertsToPEM(dec)
}

func ParseTrustTunnelPayload(rawPayload string) (*ParsedProxy, string, bool) {
	if idx := strings.IndexByte(rawPayload, '#'); idx >= 0 {
		rawPayload = rawPayload[:idx]
	}
	data, err := DecodeBase64Bytes(rawPayload)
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
			if p := PortOrDefault(pStr, 0); p > 0 {
				port = p
			}
		} else if strings.HasPrefix(firstAddr, "[") && strings.HasSuffix(firstAddr, "]") && len(firstAddr) > 2 {
			server = firstAddr[1 : len(firstAddr)-1]
		} else if firstAddr != "" {
			server = firstAddr
		}
		name := firstNonEmpty(displayName, hostname, fmt.Sprintf("TrustTunnel %s:%d", server, port))
		cfg := topology.NodeDefaults()
		cfg.Protocol = "TRUSTTUNNEL"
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
	proxy, _, ok := ParseTrustTunnelPayload(rawPayload)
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
	port := PortOrDefault(u.Port(), 443)
	name := ShareName(u)
	if name == "" {
		name = fmt.Sprintf("TrustTunnel %s:%d", u.Hostname(), port)
	}
	cfg := topology.NodeDefaults()
	cfg.Protocol = "TRUSTTUNNEL"
	cfg.Server = u.Hostname()
	cfg.ServerPort = port
	cfg.Username = user
	cfg.Password = pass
	cfg.TrustTunnelQuic = IsTruthy(q.Get("quic")) || strings.EqualFold(q.Get("protocol"), "http3") || strings.EqualFold(q.Get("protocol"), "h3")
	cfg.TrustTunnelHealthCheck = IsTruthy(firstNonEmpty(q.Get("health_check"), q.Get("health-check")))
	cfg.CongestionControl = firstNonEmpty(q.Get("congestion_control"), q.Get("cc"), "bbr")
	cfg.TlsEnabled = true
	cfg.Sni = firstNonEmpty(q.Get("sni"), u.Hostname())
	cfg.UtlsFingerprint = firstNonEmpty(q.Get("fp"), q.Get("fingerprint"))
	cfg.AllowInsecure = resolveAllowInsecure(q.Get("allowInsecure"), q.Get("insecure"), q.Get("allow_insecure"), q.Get("skip-cert-verify"))
	if rawCert := strings.TrimSpace(firstNonEmpty(q.Get("cert"), q.Get("certificate"))); rawCert != "" {
		pemChain, ok := ParseTrustTunnelCertificate(rawCert)
		if !ok {
			return nil, false
		}
		cfg.TlsCertificate = pemChain
	}
	if alpn := SplitCSV(q.Get("alpn")); len(alpn) > 0 {
		cfg.Alpn = alpn
	}
	if ech := strings.TrimSpace(q.Get("ech")); ech != "" {
		cfg.EchEnabled = true
		cfg.EchConfig = ech
	}
	return &ParsedProxy{Name: name, Config: cfg}, true
}
