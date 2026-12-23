package parser_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
)

func TestExpandedProtocolsShareLinksRoundTrip(t *testing.T) {
	// 1. SSR
	b64 := base64.RawURLEncoding.EncodeToString
	ssrBody := "198.51.100.10:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:" + b64([]byte("ssrpass")) +
		"/?obfsparam=" + b64([]byte("cdn.example.com")) +
		"&protoparam=" + b64([]byte("42:upass")) +
		"&remarks=" + b64([]byte("SSR-Node"))
	ssrParsed, ok := parser.ParseShareLink("ssr://" + b64([]byte(ssrBody)))
	if !ok || ssrParsed.Config.Protocol != model.ProtocolShadowsocksR || ssrParsed.Name != "SSR-Node" ||
		ssrParsed.Config.Method != "aes-256-cfb" || ssrParsed.Config.SsrProtocol != "auth_aes128_md5" ||
		ssrParsed.Config.SsrObfs != "tls1.2_ticket_auth" || ssrParsed.Config.SsrObfsParam != "cdn.example.com" ||
		ssrParsed.Config.SsrProtocolParam != "42:upass" {
		t.Fatalf("SSR parse mismatch: %+v", ssrParsed)
	}
	ssrRe, ok := parser.ParseShareLink(parser.ExportShareLink(ssrParsed.Name, ssrParsed.Config))
	if !ok || ssrRe.Config.SsrProtocol != "auth_aes128_md5" || ssrRe.Config.SsrObfsParam != "cdn.example.com" {
		t.Fatalf("SSR round-trip mismatch: %+v", ssrRe)
	}

	// 2. Juicity
	jLink := "juicity://11111111-2222-3333-4444-555555555555:jpass@198.51.100.11:8443?congestion_control=bbr&sni=j.example&pinned_certchain_sha256=deadbeef#Juicity-Node"
	jParsed, ok := parser.ParseShareLink(jLink)
	if !ok || jParsed.Config.Protocol != model.ProtocolJuicity || jParsed.Config.UUID != "11111111-2222-3333-4444-555555555555" ||
		jParsed.Config.JuicityPinnedCertSha256 != "deadbeef" || jParsed.Config.Sni != "j.example" {
		t.Fatalf("Juicity parse mismatch: %+v", jParsed)
	}
	jRe, ok := parser.ParseShareLink(parser.ExportShareLink(jParsed.Name, jParsed.Config))
	if !ok || jRe.Config.JuicityPinnedCertSha256 != "deadbeef" {
		t.Fatalf("Juicity round-trip mismatch: %+v", jRe)
	}

	// 3. Mieru (port-range + single port)
	mLink := "mierus://alice:msecret@198.51.100.12?port=2012-2022&protocol=UDP&multiplexing=MULTIPLEXING_HIGH&handshake-mode=HANDSHAKE_NO_WAIT&mtu=1380#Mieru-Range"
	mParsed, ok := parser.ParseShareLink(mLink)
	if !ok || mParsed.Config.Protocol != model.ProtocolMieru || mParsed.Config.MieruPortRange != "2012-2022" ||
		mParsed.Config.MieruTransport != "UDP" || mParsed.Config.MieruMultiplexing != "MULTIPLEXING_HIGH" ||
		mParsed.Config.MieruMtu != 1380 {
		t.Fatalf("Mieru parse mismatch: %+v", mParsed)
	}
	mRe, ok := parser.ParseShareLink(parser.ExportShareLink(mParsed.Name, mParsed.Config))
	if !ok || mRe.Config.MieruPortRange != "2012-2022" || mRe.Config.MieruTransport != "UDP" {
		t.Fatalf("Mieru round-trip mismatch: %+v", mRe)
	}

	// 4. TrustTunnel (HTTP/3)
	ttLink := "trusttunnel://bob:ttpass@198.51.100.13:443?quic=1&sni=tt.example&cc=bbr&fp=chrome&health_check=1#TT-H3"
	ttParsed, ok := parser.ParseShareLink(ttLink)
	if !ok || ttParsed.Config.Protocol != model.ProtocolTrustTunnel || !ttParsed.Config.TrustTunnelQuic ||
		!ttParsed.Config.TrustTunnelHealthCheck || ttParsed.Config.UtlsFingerprint != "chrome" {
		t.Fatalf("TrustTunnel parse mismatch: %+v", ttParsed)
	}
	ttRe, ok := parser.ParseShareLink(parser.ExportShareLink(ttParsed.Name, ttParsed.Config))
	if !ok || !ttRe.Config.TrustTunnelQuic || ttRe.Config.Sni != "tt.example" {
		t.Fatalf("TrustTunnel round-trip mismatch: %+v", ttRe)
	}

	// 5. MASQUE
	mqLink := "masque://198.51.100.14:2408?private_key=PRIVB64&public_key=PUBB64&address=172.16.0.2/32,2606:4700:110::2/128&uri=https://cloudflareaccess.com&mtu=1280&sni=consumer-masque.cloudflareclient.com#WARP-MASQUE"
	mqParsed, ok := parser.ParseShareLink(mqLink)
	if !ok || mqParsed.Config.Protocol != model.ProtocolMasque || mqParsed.Config.MasquePrivateKey != "PRIVB64" ||
		mqParsed.Config.MasquePublicKey != "PUBB64" || len(mqParsed.Config.MasqueLocalAddresses) != 2 {
		t.Fatalf("MASQUE parse mismatch: %+v", mqParsed)
	}
	mqRe, ok := parser.ParseShareLink(parser.ExportShareLink(mqParsed.Name, mqParsed.Config))
	if !ok || mqRe.Config.MasquePublicKey != "PUBB64" || len(mqRe.Config.MasqueLocalAddresses) != 2 {
		t.Fatalf("MASQUE round-trip mismatch: %+v", mqRe)
	}

	// 6. OpenVPN (.ovpn file + openvpn:// sharelink)
	ovpnText := `
client
dev tun
proto udp
remote 198.51.100.15 1194
cipher AES-256-GCM
data-ciphers AES-256-GCM:CHACHA20-POLY1305
auth SHA256
key-direction 1
verify-x509-name vpn.example name
tun-mtu 1420
<ca>
-----BEGIN CERTIFICATE-----
TESTCA
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
TESTCERT
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
TESTKEY
-----END PRIVATE KEY-----
</key>
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
TESTTLSCRYPT
-----END OpenVPN Static key V1-----
</tls-crypt>
`
	ovpnItems := parser.ParseSubscriptionContent(ovpnText)
	if len(ovpnItems) != 1 || ovpnItems[0].Config.Protocol != model.ProtocolOpenVPN ||
		ovpnItems[0].Config.Server != "198.51.100.15" || ovpnItems[0].Config.ServerPort != 1194 ||
		ovpnItems[0].Config.OvpnNetwork != "udp" || ovpnItems[0].Config.OvpnTlsCryptType != "tls_crypt" ||
		ovpnItems[0].Config.OvpnKeyDirection != "client" || ovpnItems[0].Config.OvpnMtu != 1420 ||
		!strings.Contains(ovpnItems[0].Config.OvpnCaCert, "TESTCA") {
		t.Fatalf(".ovpn parse mismatch: %+v", ovpnItems)
	}
	ovpnLink := parser.ExportShareLink(ovpnItems[0].Name, ovpnItems[0].Config)
	ovpnRe, ok := parser.ParseShareLink(ovpnLink)
	if !ok || ovpnRe.Config.Protocol != model.ProtocolOpenVPN || !strings.Contains(ovpnRe.Config.OvpnCaCert, "TESTCA") ||
		ovpnRe.Config.OvpnTlsCryptType != "tls_crypt" {
		t.Fatalf("OpenVPN sharelink round-trip mismatch: %+v", ovpnRe)
	}
}

func TestExpandedProtocolsClashYAMLAndConfigBuilder(t *testing.T) {
	clashYAML := `
proxies:
  - name: C-SSR
    type: ssr
    server: 198.51.100.20
    port: 8388
    cipher: chacha20-ietf
    password: pass
    protocol: auth_chain_a
    obfs: tls1.2_ticket_auth
    obfs-param: edge.example
  - name: C-Juicity
    type: juicity
    server: 198.51.100.21
    port: 8443
    uuid: 11111111-2222-3333-4444-555555555555
    password: jpass
    sni: j.example
  - name: C-Mieru
    type: mieru
    server: 198.51.100.22
    port-range: 2012-2022
    transport: TCP
    username: alice
    password: secret
    multiplexing: MULTIPLEXING_MIDDLE
  - name: C-TT
    type: trusttunnel
    server: 198.51.100.23
    port: 443
    username: bob
    password: secret
    quic: true
    sni: tt.example
  - name: C-Masque
    type: masque
    server: 198.51.100.24
    port: 2408
    private-key: PRIV
    public-key: PUB
    ip: 172.16.0.2
    ipv6: 2606:4700:110::2
    sni: consumer-masque.cloudflareclient.com
`
	items := parser.ParseSubscriptionContent(clashYAML)
	if len(items) != 5 {
		t.Fatalf("expected 5 Clash YAML proxies, got %d", len(items))
	}

	profiles := make([]model.ProxyProfile, 0, len(items)+1)
	for i, it := range items {
		profiles = append(profiles, model.ProxyProfile{
			ID:       int64(i + 1),
			Name:     it.Name,
			Protocol: it.Config.Protocol,
			Config:   it.Config,
		})
	}
	ovpnCfg := model.DefaultProxyConfig()
	ovpnCfg.Protocol = model.ProtocolOpenVPN
	ovpnCfg.Server = "198.51.100.25"
	ovpnCfg.ServerPort = 1194
	ovpnCfg.OvpnCaCert = "-----BEGIN CERTIFICATE-----\nDUMMY\n-----END CERTIFICATE-----"
	profiles = append(profiles, model.ProxyProfile{
		ID:       6,
		Name:     "C-OpenVPN",
		Protocol: model.ProtocolOpenVPN,
		Config:   ovpnCfg,
	})

	batchJSON, err := config.BuildBatchUrlTestConfig(profiles, model.DefaultAppSettings())
	if err != nil {
		t.Fatalf("BuildBatchUrlTestConfig failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(batchJSON), &doc); err != nil {
		t.Fatalf("invalid batch JSON: %v", err)
	}
	eps, _ := doc["endpoints"].([]any)
	if len(eps) != 1 {
		t.Fatalf("expected 1 openvpn-client endpoint in batch config, got %d", len(eps))
	}
	epMap, _ := eps[0].(map[string]any)
	if epMap["type"] != "openvpn-client" {
		t.Fatalf("expected openvpn-client endpoint, got %v", epMap["type"])
	}
	obs, _ := doc["outbounds"].([]any)
	types := map[string]bool{}
	for _, ob := range obs {
		if m, ok := ob.(map[string]any); ok {
			if typ, ok := m["type"].(string); ok {
				types[typ] = true
			}
		}
	}
	for _, want := range []string{"shadowsocksr", "juicity", "mieru", "trusttunnel", "masque"} {
		if !types[want] {
			t.Fatalf("expected outbound type %q in batch config, got types=%v", want, types)
		}
	}
}

func appendQuicVarInt(dst *bytes.Buffer, v uint64) {
	switch {
	case v < (1 << 6):
		dst.WriteByte(byte(v))
	case v < (1 << 14):
		dst.WriteByte(byte(0x40 | (v >> 8)))
		dst.WriteByte(byte(v))
	default:
		dst.WriteByte(byte(0x80 | (v >> 24)))
		dst.WriteByte(byte(v >> 16))
		dst.WriteByte(byte(v >> 8))
		dst.WriteByte(byte(v))
	}
}

func appendTTTLV(dst *bytes.Buffer, tag uint64, val []byte) {
	appendQuicVarInt(dst, tag)
	appendQuicVarInt(dst, uint64(len(val)))
	dst.Write(val)
}

func appendProtoVarint(dst *bytes.Buffer, v uint64) {
	for v >= 0x80 {
		dst.WriteByte(byte(v) | 0x80)
		v >>= 7
	}
	dst.WriteByte(byte(v))
}

func appendProtoBytes(dst *bytes.Buffer, fieldNum uint64, val []byte) {
	appendProtoVarint(dst, (fieldNum<<3)|2)
	appendProtoVarint(dst, uint64(len(val)))
	dst.Write(val)
}

func appendProtoVarintField(dst *bytes.Buffer, fieldNum, val uint64) {
	appendProtoVarint(dst, fieldNum<<3)
	appendProtoVarint(dst, val)
}

func TestProtocolReviewRegressionCases(t *testing.T) {
	// 1. Passwords containing literal '+', percent-escapes, and '@' must NOT be mangled.
	specialPass := "p+1%20x@y"
	encPass := url.PathEscape(specialPass)
	if !strings.Contains(encPass, "+") {
		encPass = "p+1%2520x%40y"
	} else {
		encPass = strings.ReplaceAll(encPass, "@", "%40")
	}

	jParsed, ok := parser.ParseShareLink("juicity://11111111-2222-3333-4444-555555555555:" + encPass + "@198.51.100.11:8443#JSpec")
	if !ok || jParsed.Config.Password != specialPass {
		t.Fatalf("Juicity special password mismatch: ok=%v got=%q want=%q", ok, jParsed.Config.Password, specialPass)
	}
	if jRe, ok := parser.ParseShareLink(parser.ExportShareLink(jParsed.Name, jParsed.Config)); !ok || jRe.Config.Password != specialPass {
		t.Fatalf("Juicity special password round-trip mismatch: ok=%v got=%q want=%q", ok, jRe.Config.Password, specialPass)
	}

	ttSpec, ok := parser.ParseShareLink("trusttunnel://u+1:" + encPass + "@198.51.100.13:443#TTSpec")
	if !ok || ttSpec.Config.Username != "u+1" || ttSpec.Config.Password != specialPass {
		t.Fatalf("TrustTunnel special credentials mismatch: ok=%v user=%q pass=%q", ok, ttSpec.Config.Username, ttSpec.Config.Password)
	}
	if ttRe, ok := parser.ParseShareLink(parser.ExportShareLink(ttSpec.Name, ttSpec.Config)); !ok || ttRe.Config.Password != specialPass {
		t.Fatalf("TrustTunnel special password round-trip mismatch: ok=%v got=%q", ok, ttRe.Config.Password)
	}

	mSpec, ok := parser.ParseShareLink("mierus://u+1:" + encPass + "@198.51.100.12?port=8000&protocol=TCP&port=9000&protocol=UDP&profile=p1#MieruMulti")
	if !ok || mSpec.Config.Username != "u+1" || mSpec.Config.Password != specialPass ||
		mSpec.Config.ServerPort != 8000 || mSpec.Config.MieruTransport != "TCP" {
		t.Fatalf("Mieru multi-port + special password mismatch: ok=%v cfg=%+v", ok, mSpec)
	}
	mExported := parser.ExportShareLink("MyProfile", mSpec.Config)
	if !strings.Contains(mExported, "profile=MyProfile") {
		t.Fatalf("exported mierus:// link must contain profile= for official Mieru decoder, got %q", mExported)
	}
	if mRe, ok := parser.ParseShareLink(mExported); !ok || mRe.Config.Password != specialPass {
		t.Fatalf("Mieru special password round-trip mismatch: ok=%v cfg=%+v", ok, mRe)
	}

	// 2. Official Mieru protobuf link (`mieru://<base64>`): selects activeProfile & parses portRange/UDP/mux/handshake/mtu.
	var p1, p2, userPb, bindingPb, srvPb, muxPb, clientCfgPb bytes.Buffer
	appendProtoBytes(&p1, 1, []byte("inactive"))
	appendProtoBytes(&userPb, 1, []byte("alice"))
	appendProtoBytes(&userPb, 2, []byte("p+2%20pass"))
	appendProtoVarintField(&bindingPb, 2, 1) // UDP = 1
	appendProtoBytes(&bindingPb, 3, []byte("2012-2022"))
	appendProtoBytes(&srvPb, 2, []byte("mieru.example"))
	appendProtoBytes(&srvPb, 3, bindingPb.Bytes())
	appendProtoVarintField(&muxPb, 1, 4) // MULTIPLEXING_HIGH = 4
	appendProtoBytes(&p2, 1, []byte("active-node"))
	appendProtoBytes(&p2, 2, userPb.Bytes())
	appendProtoBytes(&p2, 3, srvPb.Bytes())
	appendProtoVarintField(&p2, 4, 1380)
	appendProtoBytes(&p2, 5, muxPb.Bytes())
	appendProtoVarintField(&p2, 6, 2) // HANDSHAKE_NO_WAIT = 2
	appendProtoBytes(&clientCfgPb, 1, p1.Bytes())
	appendProtoBytes(&clientCfgPb, 1, p2.Bytes())
	appendProtoBytes(&clientCfgPb, 2, []byte("active-node"))

	mieruFullLink := "mieru://" + base64.StdEncoding.EncodeToString(clientCfgPb.Bytes())
	mf, ok := parser.ParseShareLink(mieruFullLink)
	if !ok || mf.Name != "active-node" || mf.Config.Server != "mieru.example" ||
		mf.Config.ServerPort != 2012 || mf.Config.MieruPortRange != "2012-2022" ||
		mf.Config.MieruTransport != "UDP" || mf.Config.Password != "p+2%20pass" ||
		mf.Config.MieruMultiplexing != "MULTIPLEXING_HIGH" || mf.Config.MieruHandshakeMode != "HANDSHAKE_NO_WAIT" ||
		mf.Config.MieruMtu != 1380 {
		t.Fatalf("official mieru:// protobuf parse mismatch: ok=%v got=%+v", ok, mf)
	}

	// 2b. Mieru protobuf with ClientDialer (field 8) preserves front-proxy end-to-end and fails closed on invalid dialer.
	var dialerAuthPb, dialerPb, pDialer, cfgDialerPb bytes.Buffer
	appendProtoBytes(&dialerAuthPb, 1, []byte("frontuser"))
	appendProtoBytes(&dialerAuthPb, 2, []byte("frontpass+1"))
	appendProtoVarintField(&dialerPb, 1, 1) // SOCKS5_PROXY_PROTOCOL = 1
	appendProtoBytes(&dialerPb, 2, []byte("198.51.100.88"))
	appendProtoVarintField(&dialerPb, 3, 1080)
	appendProtoVarintField(&dialerPb, 4, 1) // socks5UDPAssociate = true
	appendProtoBytes(&dialerPb, 5, dialerAuthPb.Bytes())
	appendProtoBytes(&pDialer, 1, []byte("mieru-chained"))
	appendProtoBytes(&pDialer, 2, userPb.Bytes())
	appendProtoBytes(&pDialer, 3, srvPb.Bytes())
	appendProtoBytes(&pDialer, 8, dialerPb.Bytes())
	appendProtoBytes(&cfgDialerPb, 1, pDialer.Bytes())
	appendProtoBytes(&cfgDialerPb, 2, []byte("mieru-chained"))
	md, ok := parser.ParseShareLink("mieru://" + base64.StdEncoding.EncodeToString(cfgDialerPb.Bytes()))
	if !ok || md.Config.MieruDialerProtocol != "socks5" || md.Config.MieruDialerHost != "198.51.100.88" ||
		md.Config.MieruDialerPort != 1080 || !md.Config.MieruDialerUdpAssociate ||
		md.Config.MieruDialerUsername != "frontuser" || md.Config.MieruDialerPassword != "frontpass+1" {
		t.Fatalf("mieru:// ClientDialer parse mismatch: ok=%v got=%+v", ok, md)
	}
	// Export must use mieru:// protobuf (NOT mierus://) so the front-proxy dialer survives round-trip!
	mdExported := parser.ExportShareLink(md.Name, md.Config)
	if !strings.HasPrefix(mdExported, "mieru://") {
		t.Fatalf("Mieru node with front-proxy dialer must export as mieru:// protobuf, got %q", mdExported)
	}
	if mdRe, ok := parser.ParseShareLink(mdExported); !ok || mdRe.Config.MieruDialerHost != "198.51.100.88" ||
		mdRe.Config.MieruDialerPort != 1080 || !mdRe.Config.MieruDialerUdpAssociate ||
		mdRe.Config.MieruDialerUsername != "frontuser" || mdRe.Config.MieruDialerPassword != "frontpass+1" {
		t.Fatalf("mieru:// ClientDialer export round-trip mismatch: ok=%v got=%+v", ok, mdRe)
	}
	// Compiled sing-box JSON must emit dialer object and survive JSON re-parse.
	mdBatchJSON, err := config.BuildBatchUrlTestConfig([]model.ProxyProfile{{
		ID:       3,
		Name:     md.Name,
		Protocol: model.ProtocolMieru,
		Config:   md.Config,
	}}, model.DefaultAppSettings())
	if err != nil {
		t.Fatalf("BuildBatchUrlTestConfig Mieru dialer failed: %v", err)
	}
	mdReParsed := parser.ParseSubscriptionContent(mdBatchJSON)
	if len(mdReParsed) != 1 || mdReParsed[0].Config.MieruDialerProtocol != "socks5" ||
		mdReParsed[0].Config.MieruDialerHost != "198.51.100.88" || mdReParsed[0].Config.MieruDialerPort != 1080 ||
		!mdReParsed[0].Config.MieruDialerUdpAssociate || mdReParsed[0].Config.MieruDialerUsername != "frontuser" {
		t.Fatalf("Mieru dialer sing-box JSON round-trip mismatch: %+v", mdReParsed)
	}
	// Unsupported ClientDialer protocol must be rejected (fail closed, never silently drop front-proxy!).
	var badDialerPb, pBadDialer, cfgBadDialerPb bytes.Buffer
	appendProtoVarintField(&badDialerPb, 1, 2) // unknown protocol
	appendProtoBytes(&badDialerPb, 2, []byte("198.51.100.88"))
	appendProtoVarintField(&badDialerPb, 3, 1080)
	appendProtoBytes(&pBadDialer, 1, []byte("bad-dialer"))
	appendProtoBytes(&pBadDialer, 2, userPb.Bytes())
	appendProtoBytes(&pBadDialer, 3, srvPb.Bytes())
	appendProtoBytes(&pBadDialer, 8, badDialerPb.Bytes())
	appendProtoBytes(&cfgBadDialerPb, 1, pBadDialer.Bytes())
	if _, ok := parser.ParseShareLink("mieru://" + base64.StdEncoding.EncodeToString(cfgBadDialerPb.Bytes())); ok {
		t.Fatal("expected mieru:// with unsupported ClientDialer protocol to be rejected instead of dropping dialer")
	}

	// 3. Official TrustTunnel deep link (`tt://?<base64url-TLV>`).
	var tlv bytes.Buffer
	appendTTTLV(&tlv, 0x00, []byte{0x01})                          // version 1
	appendTTTLV(&tlv, 0x01, []byte("vpn.example.com"))             // hostname
	appendTTTLV(&tlv, 0x02, []byte("198.51.100.30:8443"))          // addresses[0]
	appendTTTLV(&tlv, 0x02, []byte("[2001:db8::30]:8443"))         // addresses[1]
	appendTTTLV(&tlv, 0x03, []byte("cdn.example.org"))             // custom_sni
	appendTTTLV(&tlv, 0x05, []byte("premium"))                     // username
	appendTTTLV(&tlv, 0x06, []byte("s3cret+Pass%20!"))             // password
	appendTTTLV(&tlv, 0x07, []byte{0x01})                          // skip_verification = true
	appendTTTLV(&tlv, 0x09, []byte{0x02})                          // upstream_protocol = http3
	appendTTTLV(&tlv, 0x0C, []byte("TT-Official-QR"))              // name
	appendTTTLV(&tlv, 0x10, []byte{0x03})                          // tls_profile = firefox
	appendTTTLV(&tlv, 0x3E, []byte("future-unknown-extension"))    // unknown tag must be ignored
	ttDeepLink := "tt://?" + base64.RawURLEncoding.EncodeToString(tlv.Bytes())
	ttQR, ok := parser.ParseShareLink(ttDeepLink)
	if !ok || ttQR.Name != "TT-Official-QR" || ttQR.Config.Server != "198.51.100.30" ||
		ttQR.Config.ServerPort != 8443 || ttQR.Config.Sni != "cdn.example.org" ||
		ttQR.Config.Username != "premium" || ttQR.Config.Password != "s3cret+Pass%20!" ||
		!ttQR.Config.AllowInsecure || !ttQR.Config.TrustTunnelQuic || ttQR.Config.UtlsFingerprint != "firefox" {
		t.Fatalf("official tt://? deep link parse mismatch: ok=%v got=%+v", ok, ttQR)
	}
	// Reject unsupported version > 2 and unknown tls_profile.
	var badVer bytes.Buffer
	appendTTTLV(&badVer, 0x00, []byte{0x03})
	appendTTTLV(&badVer, 0x01, []byte("vpn.example.com"))
	appendTTTLV(&badVer, 0x02, []byte("198.51.100.30:443"))
	appendTTTLV(&badVer, 0x05, []byte("u"))
	appendTTTLV(&badVer, 0x06, []byte("p"))
	if _, ok := parser.ParseShareLink("tt://?" + base64.RawURLEncoding.EncodeToString(badVer.Bytes())); ok {
		t.Fatal("expected tt://? with version 3 to be rejected")
	}
	var badProfile bytes.Buffer
	appendTTTLV(&badProfile, 0x01, []byte("vpn.example.com"))
	appendTTTLV(&badProfile, 0x02, []byte("198.51.100.30:443"))
	appendTTTLV(&badProfile, 0x05, []byte("u"))
	appendTTTLV(&badProfile, 0x06, []byte("p"))
	appendTTTLV(&badProfile, 0x10, []byte{0x99})
	if _, ok := parser.ParseShareLink("tt://?" + base64.RawURLEncoding.EncodeToString(badProfile.Bytes())); ok {
		t.Fatal("expected tt://? with unknown tls_profile to be rejected")
	}

	// 3b. TrustTunnel tag 0x08 (DER cert pinning), QUIC+uTLS builder safety, and tag 0x0E v2 pure-subscription QR.
	ttKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ttCertDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tt.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"tt.example"},
	}, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tt.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}, &ttKey.PublicKey, ttKey)
	if err != nil {
		t.Fatal(err)
	}
	var ttWithCert bytes.Buffer
	appendTTTLV(&ttWithCert, 0x00, []byte{0x01})
	appendTTTLV(&ttWithCert, 0x01, []byte("tt.example"))
	appendTTTLV(&ttWithCert, 0x02, []byte("198.51.100.31:443"))
	appendTTTLV(&ttWithCert, 0x05, []byte("alice"))
	appendTTTLV(&ttWithCert, 0x06, []byte("secret"))
	appendTTTLV(&ttWithCert, 0x08, ttCertDER)
	appendTTTLV(&ttWithCert, 0x09, []byte{0x02}) // http3 (QUIC)
	appendTTTLV(&ttWithCert, 0x10, []byte{0x03}) // firefox
	ttCertNode, ok := parser.ParseShareLink("tt://?" + base64.RawURLEncoding.EncodeToString(ttWithCert.Bytes()))
	if !ok || !strings.Contains(ttCertNode.Config.TlsCertificate, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("expected tag 0x08 DER cert to convert to PEM tlsCertificate: ok=%v got=%+v", ok, ttCertNode)
	}
	ttBuiltJSON, err := config.BuildBatchUrlTestConfig([]model.ProxyProfile{{
		ID:       2,
		Name:     "TT-Cert-H3",
		Protocol: model.ProtocolTrustTunnel,
		Config:   ttCertNode.Config,
	}}, model.DefaultAppSettings())
	if err != nil {
		t.Fatalf("BuildBatchUrlTestConfig TrustTunnel H3 failed: %v", err)
	}
	var ttDoc map[string]any
	if err := json.Unmarshal([]byte(ttBuiltJSON), &ttDoc); err != nil {
		t.Fatal(err)
	}
	ttOuts, _ := ttDoc["outbounds"].([]any)
	var ttTLS map[string]any
	for _, rawOb := range ttOuts {
		ob, _ := rawOb.(map[string]any)
		if ob["type"] == "trusttunnel" {
			ttTLS, _ = ob["tls"].(map[string]any)
		}
	}
	if certs, _ := ttTLS["certificate"].([]any); len(certs) != 1 || !strings.Contains(certs[0].(string), "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("expected built TrustTunnel tls.certificate PEM, got %v", ttTLS)
	}
	if _, hasUtls := ttTLS["utls"]; hasUtls {
		t.Fatalf("expected QUIC TrustTunnel builder to omit tls.utls, got %v", ttTLS)
	}
	// Reject malformed 0x08 certificate payload and malformed trusttunnel://?cert= (fail closed!).
	var badCert bytes.Buffer
	appendTTTLV(&badCert, 0x01, []byte("tt.example"))
	appendTTTLV(&badCert, 0x02, []byte("198.51.100.31:443"))
	appendTTTLV(&badCert, 0x05, []byte("u"))
	appendTTTLV(&badCert, 0x06, []byte("p"))
	appendTTTLV(&badCert, 0x08, []byte{0x30, 0x03, 0x01, 0x02, 0x03})
	if _, ok := parser.ParseShareLink("tt://?" + base64.RawURLEncoding.EncodeToString(badCert.Bytes())); ok {
		t.Fatal("expected malformed tag 0x08 DER cert to be rejected")
	}
	if _, ok := parser.ParseShareLink("trusttunnel://u:p@198.51.100.31:443?cert=NOT_VALID_CERT"); ok {
		t.Fatal("expected trusttunnel:// with garbage cert= to fail closed instead of treating cert as absent")
	}
	if _, ok := parser.ParseShareLink("trusttunnel://u:p@198.51.100.31:443?cert=" + url.QueryEscape("-----BEGIN CERTIFICATE-----\nINVALID\n-----END CERTIFICATE-----")); ok {
		t.Fatal("expected trusttunnel:// with corrupt PEM cert= to fail closed")
	}
	// Valid trusttunnel://?cert= (base64 PEM) must succeed and preserve TlsCertificate.
	ttCertPEM := strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ttCertDER})))
	if ttValidCertLink, ok := parser.ParseShareLink("trusttunnel://u:p@198.51.100.31:443?cert=" + base64.RawURLEncoding.EncodeToString([]byte(ttCertPEM))); !ok ||
		!strings.Contains(ttValidCertLink.Config.TlsCertificate, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("expected valid trusttunnel://?cert= to succeed, ok=%v got=%+v", ok, ttValidCertLink)
	}
	// Partially corrupt PEM (corrupt block BEFORE valid block) MUST be rejected rather than skipping bad block!
	mixedCorruptPEM := "-----BEGIN CERTIFICATE-----\n!!!CORRUPT-BASE64!!!\n-----END CERTIFICATE-----\n" + ttCertPEM
	if _, ok := parser.ParseShareLink("trusttunnel://u:p@198.51.100.31:443?cert=" + base64.RawURLEncoding.EncodeToString([]byte(mixedCorruptPEM))); ok {
		t.Fatal("expected partially corrupt PEM (bad block before valid block) to fail closed")
	}

	// Official TrustTunnel SubscriptionResponse JSON parsing (valid + raw whitespace credentials + fail-closed bad/non-string cert).
	ttSubJSONBytes, _ := json.Marshal(map[string]any{
		"version":           1,
		"hostname":          "vpn.example.com",
		"address":           "198.51.100.32:8443",
		"username":          "  alice  ",
		"password":          "  secret+1  ",
		"has_ipv6":          true,
		"upstream_protocol": "http3",
		"anti_dpi":          false,
		"skip_verification": false,
		"certificate":       ttCertPEM,
		"custom_sni":        "cdn.example.org",
		"tls_profile":       "firefox",
		"name":              "TT-Sub-JSON",
		"dns_upstreams":     []string{"1.1.1.1"},
	})
	ttSubNodes := parser.ParseSubscriptionContent(string(ttSubJSONBytes))
	if len(ttSubNodes) != 1 || ttSubNodes[0].Name != "TT-Sub-JSON" ||
		ttSubNodes[0].Config.Protocol != model.ProtocolTrustTunnel ||
		ttSubNodes[0].Config.Server != "198.51.100.32" || ttSubNodes[0].Config.ServerPort != 8443 ||
		ttSubNodes[0].Config.Username != "  alice  " || ttSubNodes[0].Config.Password != "  secret+1  " ||
		ttSubNodes[0].Config.Sni != "cdn.example.org" || !ttSubNodes[0].Config.TrustTunnelQuic ||
		ttSubNodes[0].Config.UtlsFingerprint != "firefox" ||
		!strings.Contains(ttSubNodes[0].Config.TlsCertificate, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("official TrustTunnel SubscriptionResponse JSON parse mismatch: %+v", ttSubNodes)
	}
	badTTSubJSON, _ := json.Marshal(map[string]any{
		"version":           1,
		"hostname":          "vpn.example.com",
		"address":           "198.51.100.32:8443",
		"username":          "alice",
		"password":          "secret",
		"upstream_protocol": "http2",
		"certificate":       mixedCorruptPEM,
	})
	if badNodes := parser.ParseSubscriptionContent(string(badTTSubJSON)); len(badNodes) != 0 {
		t.Fatalf("expected TrustTunnel SubscriptionResponse with partially corrupt PEM to return 0 nodes, got %+v", badNodes)
	}
	arrayCertTTSubJSON, _ := json.Marshal(map[string]any{
		"version":           1,
		"hostname":          "vpn.example.com",
		"address":           "198.51.100.32:8443",
		"username":          "alice",
		"password":          "secret",
		"upstream_protocol": "http2",
		"certificate":       []string{ttCertPEM},
	})
	if badNodes := parser.ParseSubscriptionContent(string(arrayCertTTSubJSON)); len(badNodes) != 0 {
		t.Fatalf("expected TrustTunnel SubscriptionResponse with non-string certificate array to return 0 nodes, got %+v", badNodes)
	}

	// v2 pure-subscription QR (0x00=2, 0x0E=https://user:pass@sub.example.com/)
	const ttSubURL = "https://ttuser:ttpass@sub.example.com/"
	var v2Sub bytes.Buffer
	appendTTTLV(&v2Sub, 0x00, []byte{0x02})
	appendTTTLV(&v2Sub, 0x0E, []byte(ttSubURL))
	v2SubLink := "tt://?" + base64.RawURLEncoding.EncodeToString(v2Sub.Bytes())
	if gotSub, ok := parser.ExtractSubscriptionURL(v2SubLink); !ok || gotSub != ttSubURL {
		t.Fatalf("ExtractSubscriptionURL(v2 pure sub) = (%q, %v), want (%q, true)", gotSub, ok, ttSubURL)
	}
	if _, ok := parser.ParseShareLink(v2SubLink); ok {
		t.Fatal("v2 pure-subscription tt://? link without static fields should not produce a static node")
	}
	// v1 hybrid (0x00=1 + static fields + 0x0E) extracts subscription URL regardless of version AND parses static fallback node.
	var v1Hybrid bytes.Buffer
	appendTTTLV(&v1Hybrid, 0x00, []byte{0x01})
	appendTTTLV(&v1Hybrid, 0x01, []byte("tt.example"))
	appendTTTLV(&v1Hybrid, 0x02, []byte("198.51.100.31:443"))
	appendTTTLV(&v1Hybrid, 0x05, []byte("alice"))
	appendTTTLV(&v1Hybrid, 0x06, []byte("secret"))
	appendTTTLV(&v1Hybrid, 0x0E, []byte("https://sub.example.com/feed"))
	v1HybridLink := "tt://?" + base64.RawURLEncoding.EncodeToString(v1Hybrid.Bytes())
	if gotSub, ok := parser.ExtractSubscriptionURL(v1HybridLink); !ok || gotSub != "https://sub.example.com/feed" {
		t.Fatalf("ExtractSubscriptionURL(v1 hybrid) = (%q, %v), want https://sub.example.com/feed", gotSub, ok)
	}
	if node, ok := parser.ParseShareLink(v1HybridLink); !ok || node == nil {
		t.Fatal("ParseShareLink(v1 hybrid) should still return static fallback node")
	}
	// Non-https 0x0E and unsupported version 3 must be rejected for subscription extraction too.
	var httpSub bytes.Buffer
	appendTTTLV(&httpSub, 0x00, []byte{0x02})
	appendTTTLV(&httpSub, 0x0E, []byte("http://sub.example.com/insecure"))
	if _, ok := parser.ExtractSubscriptionURL("tt://?" + base64.RawURLEncoding.EncodeToString(httpSub.Bytes())); ok {
		t.Fatal("expected http:// tag 0x0E to be rejected")
	}
	var v3Sub bytes.Buffer
	appendTTTLV(&v3Sub, 0x00, []byte{0x03})
	appendTTTLV(&v3Sub, 0x0E, []byte(ttSubURL))
	if _, ok := parser.ExtractSubscriptionURL("tt://?" + base64.RawURLEncoding.EncodeToString(v3Sub.Bytes())); ok {
		t.Fatal("expected version=3 tag 0x0E to be rejected")
	}

	// 4. OpenVPN inline <auth-user-pass> + <peer-fingerprint> + peer-fingerprint directive + sing-box JSON import.
	const fp1 = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
	const fp2 = "11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF"
	const normFp1 = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
	const normFp2 = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
	ovpnInline := `
client
dev tun
proto udp
remote 198.51.100.40 1194
peer-fingerprint sha256:` + fp1 + `
<peer-fingerprint>
` + fp2 + `
</peer-fingerprint>
<auth-user-pass>
ovpn-user+1
ovpn-pass+2%20
</auth-user-pass>
`
	ovpnItems := parser.ParseSubscriptionContent(ovpnInline)
	if len(ovpnItems) != 1 {
		t.Fatalf("expected 1 ovpn item, got %d", len(ovpnItems))
	}
	oc := ovpnItems[0].Config
	// Inline <peer-fingerprint> XML blocks are extracted before line-by-line directives -> normalized [normFp2, normFp1].
	if oc.Username != "ovpn-user+1" || oc.Password != "ovpn-pass+2%20" || len(oc.OvpnPeerFingerprints) != 2 ||
		oc.OvpnPeerFingerprints[0] != normFp2 || oc.OvpnPeerFingerprints[1] != normFp1 {
		t.Fatalf("OpenVPN inline auth/peer_fingerprint mismatch: %+v", oc)
	}
	ovpnShareRe, ok := parser.ParseShareLink(parser.ExportShareLink(ovpnItems[0].Name, oc))
	if !ok || ovpnShareRe.Config.Username != "ovpn-user+1" || ovpnShareRe.Config.Password != "ovpn-pass+2%20" ||
		len(ovpnShareRe.Config.OvpnPeerFingerprints) != 2 ||
		ovpnShareRe.Config.OvpnPeerFingerprints[0] != normFp2 || ovpnShareRe.Config.OvpnPeerFingerprints[1] != normFp1 {
		t.Fatalf("OpenVPN sharelink round-trip mismatch: ok=%v cfg=%+v", ok, ovpnShareRe)
	}

	// Verify sing-box JSON builder normalizes raw colon-formatted peer_fingerprint as well.
	rawFpConfig := oc
	rawFpConfig.OvpnPeerFingerprints = []string{fp2, "SHA-256:" + fp1, fp2}
	batchJSON, err := config.BuildBatchUrlTestConfig([]model.ProxyProfile{{
		ID:       1,
		Name:     "OVPN-FP",
		Protocol: model.ProtocolOpenVPN,
		Config:   rawFpConfig,
	}}, model.DefaultAppSettings())
	if err != nil {
		t.Fatalf("BuildBatchUrlTestConfig OpenVPN failed: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(batchJSON), &doc); err != nil {
		t.Fatalf("unmarshal OpenVPN batch JSON: %v", err)
	}
	eps, _ := doc["endpoints"].([]any)
	if len(eps) != 1 {
		t.Fatalf("expected 1 openvpn endpoint, got %d", len(eps))
	}
	ep := eps[0].(map[string]any)
	tlsObj, _ := ep["tls"].(map[string]any)
	gotFPs, _ := tlsObj["peer_fingerprint"].([]any)
	if len(gotFPs) != 2 || gotFPs[0] != normFp2 || gotFPs[1] != normFp1 {
		t.Fatalf("built openvpn-client tls.peer_fingerprint = %v, want [%s, %s]", gotFPs, normFp2, normFp1)
	}
	// Re-parse the built sing-box JSON via subscription parser and confirm peer_fingerprint survives.
	reParsed := parser.ParseSubscriptionContent(batchJSON)
	if len(reParsed) != 1 || len(reParsed[0].Config.OvpnPeerFingerprints) != 2 ||
		reParsed[0].Config.OvpnPeerFingerprints[0] != normFp2 || reParsed[0].Config.OvpnPeerFingerprints[1] != normFp1 {
		t.Fatalf("sing-box JSON OpenVPN re-parse lost peer_fingerprint: %+v", reParsed)
	}
}
