package parser

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/subscription"
	"github.com/hacrubin/hacbox/core-shared/topology"
	"github.com/hacrubin/hacbox/core-shared/transportopt"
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
		return &ParsedProxy{Name: node.Name, Config: node.Config}, true
	}
	// HTTP(S) can also identify a subscription. Only the standalone
	// desktop importer applies the explicit proxy URL heuristic.
	lower := strings.ToLower(line)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return parseHttpProxy(line)
	}
	return nil, false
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
	port := subscription.PortOrDefault(u.Port(), map[bool]int{true: 443, false: 8080}[isHttps])
	user, pass := "", ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	name := subscription.ShareName(u)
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
		if tpBytes, err := subscription.DecodeBase64Bytes(tp); err == nil && len(tpBytes) > 0 {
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

func ExportShareLink(name string, c model.ProxyConfig) string {
	link, _ := ShareLinkDetails(name, c)
	return link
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
		out.ObfsType = topology.Hysteria2Obfs(out.ObfsType)
		if out.ObfsType == "" {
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
		out.Flow = subscription.NormalizeLinkFlow(out.Flow)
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
		out.NaiveUotVersion = 0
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
	if out.Protocol == model.ProtocolMasque {
		out.MasqueNetwork = transportopt.Masque(out.MasqueNetwork)
	} else {
		out.MasqueNetwork = ""
	}
	if !out.NaiveUot {
		out.NaiveUotVersion = 0
	} else if out.NaiveUotVersion == 0 {
		out.NaiveUotVersion = 2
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
	case model.ProtocolVLESS, model.ProtocolTrojan:
		q := url.Values{}
		scheme, credential := "trojan", c.Password
		if c.Protocol == model.ProtocolVLESS {
			scheme, credential = "vless", c.UUID
			if c.VlessEncryption != "" {
				q.Set("encryption", c.VlessEncryption)
			}
			if c.Flow != "" {
				q.Set("flow", c.Flow)
			}
			if c.PacketEncoding != "" && c.PacketEncoding != "xudp" {
				q.Set("packetEncoding", c.PacketEncoding)
			}
		}
		if len(c.Alpn) > 0 {
			q.Set("alpn", strings.Join(c.Alpn, ","))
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
		} else if c.Protocol == model.ProtocolVLESS && c.TlsEnabled {
			q.Set("security", "tls")
		}
		if c.Sni != "" {
			q.Set("sni", c.Sni)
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
		// Older imports stored the shared "mode" query in XhttpMode even
		// for gRPC. Only gun represents the supported single-stream mode.
		if strings.EqualFold(c.Transport, "grpc") && strings.EqualFold(c.XhttpMode, "gun") {
			q.Set("mode", c.XhttpMode)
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
		return fmt.Sprintf("%s://%s@%s%s%s", scheme, url.User(credential), hostPort, qs, frag)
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
	case model.ProtocolHysteria2:
		q := url.Values{}
		c.ObfsType = topology.Hysteria2Obfs(c.ObfsType)
		if c.UpMbps > 0 {
			q.Set("upmbps", strconv.Itoa(c.UpMbps))
		}
		if c.DownMbps > 0 {
			q.Set("downmbps", strconv.Itoa(c.DownMbps))
		}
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
		return fmt.Sprintf("anytls://%s@%s%s%s", url.User(c.Password), hostPort, qs, frag)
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
			auth = url.User(c.Password).String() + "@"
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
		auth := url.User(user)
		if c.Password != "" {
			auth = url.UserPassword(user, c.Password)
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
		return fmt.Sprintf("snell://%s@%s?%s%s", url.User(c.Password), hostPort, q.Encode(), frag)
	case model.ProtocolTUIC:
		q := url.Values{}
		if len(c.Alpn) > 0 {
			q.Set("alpn", strings.Join(c.Alpn, ","))
		}
		if c.ZeroRttHandshake {
			q.Set("reduce_rtt", "1")
		}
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
		return fmt.Sprintf("tuic://%s@%s?%s%s", url.UserPassword(c.UUID, c.Password), hostPort, q.Encode(), frag)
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
			auth = url.UserPassword(c.Username, c.Password).String() + "@"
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
		} else if c.NaiveUotVersion > 0 {
			q.Set("uot-version", strconv.Itoa(c.NaiveUotVersion))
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
		if c.MasqueNetwork != "" {
			q.Set("transport", transportopt.Masque(c.MasqueNetwork))
		}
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
			return fmt.Sprintf("%s://%s@%s%s", scheme, url.UserPassword(c.Username, c.Password), hostPort, frag)
		}
		return fmt.Sprintf("%s://%s%s", scheme, hostPort, frag)
	case model.ProtocolHTTP:
		scheme := "http"
		if c.TlsEnabled {
			scheme = "https"
		}
		if c.Username != "" {
			return fmt.Sprintf("%s://%s@%s%s", scheme, url.UserPassword(c.Username, c.Password), hostPort, frag)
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
	links, exported, skipped, _ = GroupShareDetails(profiles)
	return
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
		_, subURL, ok := subscription.ParseTrustTunnelPayload(trimmed[len("tt://?"):])
		if !ok || subURL == "" {
			return "", false
		}
		return subURL, true
	case strings.HasPrefix(lower, "sub://"):
		dec, err := subscription.DecodeBase64(trimmed[len("sub://"):])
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

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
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
