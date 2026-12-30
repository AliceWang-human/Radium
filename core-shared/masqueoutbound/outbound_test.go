//go:build with_quic && with_gvisor

package masqueoutbound_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/buffer"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/gvisor/pkg/tcpip/network/ipv4"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/tcp"
	"github.com/sagernet/gvisor/pkg/tcpip/transport/udp"
	"github.com/sagernet/gvisor/pkg/waiter"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/quic-go/quicvarint"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/pause"
	"golang.org/x/net/http2"

	"github.com/hacrubin/hacbox/core-shared/outboundgroup"
)

func generateECDSAPair(t *testing.T) (privB64, pubB64 string, tlsCert tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "masque.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"masque.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	tlsCert, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(privDER), base64.StdEncoding.EncodeToString(pubDER), tlsCert
}

type serverLink struct {
	mu         sync.RWMutex
	dispatcher stack.NetworkDispatcher
	sendIP     func(pkt []byte)
}

func (l *serverLink) MTU() uint32                                  { return 1280 }
func (l *serverLink) SetMTU(uint32)                                {}
func (l *serverLink) MaxHeaderLength() uint16                      { return 0 }
func (l *serverLink) LinkAddress() tcpip.LinkAddress               { return "" }
func (l *serverLink) SetLinkAddress(tcpip.LinkAddress)             {}
func (l *serverLink) Capabilities() stack.LinkEndpointCapabilities { return stack.CapabilityNone }
func (l *serverLink) Attach(d stack.NetworkDispatcher) {
	l.mu.Lock()
	l.dispatcher = d
	l.mu.Unlock()
}
func (l *serverLink) IsAttached() bool {
	l.mu.RLock()
	ok := l.dispatcher != nil
	l.mu.RUnlock()
	return ok
}
func (l *serverLink) Wait()                                   {}
func (l *serverLink) ARPHardwareType() header.ARPHardwareType { return header.ARPHardwareNone }
func (l *serverLink) AddHeader(*stack.PacketBuffer)           {}
func (l *serverLink) ParseHeader(*stack.PacketBuffer) bool    { return true }
func (l *serverLink) Close()                                  {}
func (l *serverLink) SetOnCloseAction(func())                 {}
func (l *serverLink) WritePackets(list stack.PacketBufferList) (int, tcpip.Error) {
	sent := 0
	for _, pb := range list.AsSlice() {
		v := pb.ToView()
		l.sendIP(append([]byte(nil), v.AsSlice()...))
		v.Release()
		sent++
	}
	return sent, nil
}
func (l *serverLink) inject(pkt []byte) {
	if len(pkt) < 1 || (pkt[0]>>4) != 4 {
		return
	}
	l.mu.RLock()
	d := l.dispatcher
	l.mu.RUnlock()
	if d == nil {
		return
	}
	pb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
	d.DeliverNetworkPacket(header.IPv4ProtocolNumber, pb)
	pb.DecRef()
}

func newTestBox(t *testing.T, doc map[string]any) *box.Box {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ctx = pause.WithDefaultManager(ctx)
	ctx = box.Context(
		ctx,
		include.InboundRegistry(),
		outboundgroup.NewOutboundRegistry(),
		include.EndpointRegistry(),
		include.DNSTransportRegistry(),
		include.ServiceRegistry(),
		include.CertificateProviderRegistry(),
	)
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	inst, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("box.New: %v", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		t.Fatalf("box.Start: %v", err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return inst
}

// startMasqueEchoServer runs a real RFC 9484 HTTP/3 CONNECT-IP server backed by gVisor,
// echoing all TCP streams and UDP datagrams sent to 198.51.100.10.
func startMasqueEchoServer(t *testing.T, srvCert tls.Certificate, enableDatagrams bool) int {
	t.Helper()
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = udpConn.Close() })

	srv := &http3.Server{
		EnableDatagrams: enableDatagrams,
		QUICConfig: &quic.Config{
			EnableDatagrams: enableDatagrams,
		},
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{srvCert},
			NextProtos:   []string{http3.NextProtoH3},
		},
		Handler: echoMasque(enableDatagrams),
	}
	go func() { _ = srv.Serve(udpConn) }()
	t.Cleanup(func() { _ = srv.Close() })
	return udpConn.LocalAddr().(*net.UDPAddr).Port
}

func TestMasqueOutboundDatagramAndCapsuleModes(t *testing.T) {
	clientPriv, _, _ := generateECDSAPair(t)
	_, srvPub, srvCert := generateECDSAPair(t)
	_, wrongPub, _ := generateECDSAPair(t)

	for _, tc := range []struct {
		name            string
		enableDatagrams bool
	}{
		{"QUICDatagram", true},
		{"CapsuleFallback", false},
		{"H2Standard", false},
		{"H2WARP", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uri, transport := "https://masque.example/", "h3"
			var port int
			if strings.HasPrefix(tc.name, "H2") {
				if tc.name == "H2Standard" && !strings.Contains(os.Getenv("GODEBUG"), "http2xconnect=1") {
					t.Skip("set GODEBUG=http2xconnect=1 for the HTTP/2 test server")
				}
				transport = "h2"
				port = startHTTP2Echo(t, srvCert)
				if tc.name == "H2WARP" {
					uri = "https://cloudflareaccess.com/"
				}
			} else {
				port = startMasqueEchoServer(t, srvCert, tc.enableDatagrams)
			}

			clientBox := newTestBox(t, map[string]any{
				"log": map[string]any{"disabled": true},
				"outbounds": []any{
					map[string]any{
						"type":          "masque",
						"tag":           "masque-ok",
						"server":        "127.0.0.1",
						"server_port":   port,
						"private_key":   clientPriv,
						"public_key":    srvPub,
						"local_address": []string{"172.16.0.2/32"},
						"uri":           uri, "transport": transport,
						"mtu":                1280,
						"congestion_control": "bbr",
						"tls": map[string]any{
							"enabled":     true,
							"server_name": "masque.example",
						},
					},
					map[string]any{
						"type":          "masque",
						"tag":           "masque-bad-key",
						"server":        "127.0.0.1",
						"server_port":   port,
						"private_key":   clientPriv,
						"public_key":    wrongPub,
						"local_address": []string{"172.16.0.2/32"},
						"uri":           uri, "transport": transport,
						"tls": map[string]any{
							"enabled":     true,
							"server_name": "masque.example",
						},
					},
				},
			})

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			out, ok := clientBox.Outbound().Outbound("masque-ok")
			if !ok {
				t.Fatal("missing masque-ok")
			}

			// 1. TCP echo through CONNECT-IP + gVisor
			conn, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("198.51.100.10", 8080))
			if err != nil {
				t.Fatalf("DialContext TCP (%s): %v", tc.name, err)
			}
			msg := []byte("hello-masque-connect-ip-tcp-" + tc.name)
			if _, err := conn.Write(msg); err != nil {
				t.Fatalf("Write TCP (%s): %v", tc.name, err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("ReadFull TCP (%s): %v", tc.name, err)
			}
			_ = conn.Close()
			if !bytes.Equal(got, msg) {
				t.Fatalf("TCP mismatch (%s): got %q want %q", tc.name, got, msg)
			}

			// 2. UDP echo through CONNECT-IP + gVisor
			pc, err := out.ListenPacket(ctx, M.ParseSocksaddrHostPort("198.51.100.10", 5353))
			if err != nil {
				t.Fatalf("ListenPacket UDP (%s): %v", tc.name, err)
			}
			defer pc.Close()
			_ = pc.SetDeadline(time.Now().Add(8 * time.Second))
			udpMsg := []byte("hello-masque-udp-" + tc.name)
			if _, err := pc.WriteTo(udpMsg, &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 5353}); err != nil {
				t.Fatalf("WriteTo UDP (%s): %v", tc.name, err)
			}
			rbuf := make([]byte, 512)
			n, _, err := pc.ReadFrom(rbuf)
			if err != nil {
				t.Fatalf("ReadFrom UDP (%s): %v", tc.name, err)
			}
			if !bytes.Equal(rbuf[:n], udpMsg) {
				t.Fatalf("UDP mismatch (%s): got %q want %q", tc.name, rbuf[:n], udpMsg)
			}

			// 3. Wrong pinned server public_key must fail TLS verification.
			badOut, _ := clientBox.Outbound().Outbound("masque-bad-key")
			if c, err := badOut.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("198.51.100.10", 8080)); err == nil {
				_ = c.Close()
				t.Fatal("expected wrong server public_key to fail")
			}
		})
	}
}

func startServfailDNSServer(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			// Walk first question so we emit a valid RFC 1035 SERVFAIL with 0 answers/additionals.
			idx := 12
			for idx < n && buf[idx] != 0 {
				idx += 1 + int(buf[idx])
			}
			if idx+5 > n {
				continue
			}
			resp := make([]byte, idx+5)
			copy(resp, buf[:idx+5])
			resp[2] = 0x80 | (buf[2] & 0x01)
			resp[3] = 0x82 // RA=1, RCODE=SERVFAIL
			resp[6], resp[7], resp[8], resp[9], resp[10], resp[11] = 0, 0, 0, 0, 0, 0
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestMasqueRejectsMITMLeafWithPinnedIntermediateAndNoSystemDNSFallback(t *testing.T) {
	clientPriv, _, _ := generateECDSAPair(t)
	_, pinnedPub, pinnedCert := generateECDSAPair(t)
	_, _, attackerCert := generateECDSAPair(t)

	// MITM presents its own attacker leaf cert + appends the real pinned cert as PeerCertificates[1].
	// Leaf-only pinning MUST reject this handshake!
	mitmChain := tls.Certificate{
		Certificate: [][]byte{attackerCert.Certificate[0], pinnedCert.Certificate[0]},
		PrivateKey:  attackerCert.PrivateKey,
	}
	mitmPort := startMasqueEchoServer(t, mitmChain, true)

	// Also start a legitimate server + failing DNS router to confirm resolveDest NEVER falls back to OS DNS.
	okPort := startMasqueEchoServer(t, pinnedCert, true)
	servfailPort := startServfailDNSServer(t)

	clientBox := newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{
					"type":        "udp",
					"tag":         "dns-fail",
					"server":      "127.0.0.1",
					"server_port": servfailPort,
				},
			},
			"final": "dns-fail",
		},
		"outbounds": []any{
			map[string]any{
				"type":          "masque",
				"tag":           "masque-mitm-check",
				"server":        "127.0.0.1",
				"server_port":   mitmPort,
				"private_key":   clientPriv,
				"public_key":    pinnedPub,
				"local_address": []string{"172.16.0.2/32"},
				"uri":           "https://masque.example/",
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "masque.example",
				},
			},
			map[string]any{
				"type":          "masque",
				"tag":           "masque-dns-check",
				"server":        "127.0.0.1",
				"server_port":   okPort,
				"private_key":   clientPriv,
				"public_key":    pinnedPub,
				"local_address": []string{"172.16.0.2/32"},
				"uri":           "https://masque.example/",
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "masque.example",
				},
			},
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	// 1. MITM leaf + pinned intermediate in chain[1] MUST fail verification.
	mitmOut, ok := clientBox.Outbound().Outbound("masque-mitm-check")
	if !ok {
		t.Fatal("missing masque-mitm-check")
	}
	if c, err := mitmOut.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("198.51.100.10", 8080)); err == nil {
		_ = c.Close()
		t.Fatal("expected MITM leaf with pinned cert at PeerCertificates[1] to fail verification")
	}

	// 2. Failing sing-box DNS router MUST fail resolution of "localhost" instead of falling back to OS DNS.
	dnsOut, ok := clientBox.Outbound().Outbound("masque-dns-check")
	if !ok {
		t.Fatal("missing masque-dns-check")
	}
	if c, err := dnsOut.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("localhost", 80)); err == nil {
		_ = c.Close()
		t.Fatal("expected MASQUE resolveDest to fail when sing-box DNSRouter returns SERVFAIL instead of falling back to system DNS")
	}
}

func startHTTP2Echo(t *testing.T, cert tls.Certificate) int {
	server := httptest.NewUnstartedServer(echoMasque(false))
	server.EnableHTTP2 = true
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	if err := http2.ConfigureServer(server.Config, &http2.Server{}); err != nil {
		t.Fatal(err)
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().(*net.TCPAddr).Port
}

func echoMasque(enableDatagrams bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawIP := r.Header.Get("cf-connect-proto") == "cf-connect-ip"
		if r.Method != http.MethodConnect || !(rawIP || r.Proto == "connect-ip" || r.Header.Get(":protocol") == "connect-ip") {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set(http3.CapsuleProtocolHeader, "?1")
		w.WriteHeader(http.StatusOK)
		var str *http3.Stream
		var input io.Reader
		var output io.Writer
		if h3, ok := w.(http3.HTTPStreamer); ok {
			str = h3.HTTPStream()
			input, output = str, str
		} else {
			w.(http.Flusher).Flush()
			input, output = r.Body, w
		}

		var writeMu sync.Mutex
		link := &serverLink{
			sendIP: func(pkt []byte) {
				payload := make([]byte, 1+len(pkt))
				payload[0] = 0x00
				copy(payload[1:], pkt)
				if rawIP {
					payload = pkt
				}
				if enableDatagrams {
					if err := str.SendDatagram(payload); err == nil {
						return
					}
				}
				var capBuf bytes.Buffer
				_ = http3.WriteCapsule(&capBuf, 0x00, payload)
				writeMu.Lock()
				_, _ = output.Write(capBuf.Bytes())
				if str == nil && output != io.Discard {
					w.(http.Flusher).Flush()
				}
				writeMu.Unlock()
			},
		}
		ipStack, err := tun.NewGVisorStackWithOptions(link, stack.NICOptions{}, true)
		if err != nil {
			return
		}
		defer ipStack.Close()
		peerIP := netip.MustParseAddr("198.51.100.10")
		_ = ipStack.AddProtocolAddress(tun.DefaultNIC, tcpip.ProtocolAddress{
			Protocol: ipv4.ProtocolNumber,
			AddressWithPrefix: tcpip.AddressWithPrefix{
				Address:   tun.AddressFromAddr(peerIP),
				PrefixLen: 32,
			},
		}, stack.AddressProperties{})

		// TCP echo handler on gVisor stack
		tcpFwd := tcp.NewForwarder(ipStack, 0, 16, func(req *tcp.ForwarderRequest) {
			var wq waiter.Queue
			ep, gErr := req.CreateEndpoint(&wq)
			if gErr != nil {
				req.Complete(true)
				return
			}
			req.Complete(false)
			c := gonet.NewTCPConn(&wq, ep)
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		})
		ipStack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

		// UDP echo handler on gVisor stack
		udpFwd := udp.NewForwarder(ipStack, func(req *udp.ForwarderRequest) bool {
			var wq waiter.Queue
			ep, gErr := req.CreateEndpoint(&wq)
			if gErr != nil {
				return false
			}
			c := gonet.NewUDPConn(&wq, ep)
			go func() {
				defer c.Close()
				buf := make([]byte, 2048)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					if _, err := c.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
			return true
		})
		ipStack.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

		if enableDatagrams {
			go func() {
				for {
					raw, err := str.ReceiveDatagram(r.Context())
					if err != nil {
						return
					}
					ctxID, n, err := quicvarint.Parse(raw)
					if err == nil && ctxID == 0 && n < len(raw) {
						link.inject(raw[n:])
					}
				}
			}()
		}

		// The HTTP/2 response writer is owned by the handler. Exclude
		// any final echo while the handler returns.
		defer func() { writeMu.Lock(); output = io.Discard; writeMu.Unlock() }()
		parser := http3.NewCapsuleParser(input)
		for {
			ct, cr, err := parser.Next()
			if err != nil {
				return
			}
			data, err := io.ReadAll(io.LimitReader(cr, 65536))
			if err != nil {
				return
			}
			if ct == 0x00 {
				if rawIP {
					link.inject(data)
					continue
				}
				ctxID, n, err := quicvarint.Parse(data)
				if err == nil && ctxID == 0 && n < len(data) {
					link.inject(data[n:])
				}
			}
		}
	})
}
