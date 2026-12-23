//go:build with_quic

package trusttunneloutbound_test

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
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-shared/outboundgroup"
	"github.com/sagernet/quic-go/http3"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/pause"
	"golang.org/x/net/http2"
)

func generateCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tt.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"tt.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return tlsCert, string(certPEM)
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

func makeTrustTunnelHandler(expectedAuth string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Proxy-Authorization") != expectedAuth {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		if flusher != nil {
			flusher.Flush()
		}

		if r.Host == "_udp2" {
			// Echo _udp2 binary UDP frames back swapping src/dst.
			for {
				var lenBuf [4]byte
				if _, err := io.ReadFull(r.Body, lenBuf[:]); err != nil {
					return
				}
				bodyLen := binary.BigEndian.Uint32(lenBuf[:])
				body := make([]byte, bodyLen)
				if _, err := io.ReadFull(r.Body, body); err != nil {
					return
				}
				// Client frame: srcIP(16) srcPort(2) dstIP(16) dstPort(2) appLen(1) appName payload
				if len(body) < 37 {
					return
				}
				dstIP := body[18:34]
				dstPort := body[34:36]
				appLen := int(body[36])
				if 37+appLen > len(body) {
					return
				}
				payload := body[37+appLen:]
				// Server frame: len(4) srcIP(16) srcPort(2) dstIP(16) dstPort(2) payload
				respLen := uint32(36 + len(payload))
				resp := make([]byte, 4+int(respLen))
				binary.BigEndian.PutUint32(resp[0:4], respLen)
				copy(resp[4:20], dstIP)
				copy(resp[20:22], dstPort)
				copy(resp[40:], payload)
				if _, err := w.Write(resp); err != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
		}

		// TCP CONNECT echo
		buf := make([]byte, 4096)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				if _, wErr := w.Write(buf[:n]); wErr != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
			if err != nil {
				return
			}
		}
	})
}

func TestTrustTunnelH2AndH3TCPAndUDP(t *testing.T) {
	tlsCert, _ := generateCert(t)
	expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("bob:tt-secret"))
	handler := makeTrustTunnelHandler(expectedAuth)

	// 1. HTTP/2 TLS server
	h2Ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h2Ln.Close()
	h2Base := &http.Server{Handler: handler}
	h2Srv := &http2.Server{}
	if err := http2.ConfigureServer(h2Base, h2Srv); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := h2Ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				if tc, ok := conn.(*tls.Conn); ok {
					if err := tc.Handshake(); err != nil {
						_ = conn.Close()
						return
					}
				}
				h2Srv.ServeConn(conn, &http2.ServeConnOpts{BaseConfig: h2Base, Handler: handler})
			}(c)
		}
	}()
	h2Port := h2Ln.Addr().(*net.TCPAddr).Port

	// 2. HTTP/3 QUIC server
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	h3Srv := &http3.Server{
		Handler: handler,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			NextProtos:   []string{"h3"},
		},
	}
	go func() { _ = h3Srv.Serve(udpConn) }()
	defer h3Srv.Close()
	h3Port := udpConn.LocalAddr().(*net.UDPAddr).Port

	clientBox := newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"outbounds": []any{
			map[string]any{
				"type":        "trusttunnel",
				"tag":         "tt-h2",
				"server":      "127.0.0.1",
				"server_port": h2Port,
				"username":    "bob",
				"password":    "tt-secret",
				"quic":        false,
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "tt.example",
					"insecure":    true,
				},
			},
			map[string]any{
				"type":               "trusttunnel",
				"tag":                "tt-h3",
				"server":             "127.0.0.1",
				"server_port":        h3Port,
				"username":           "bob",
				"password":           "tt-secret",
				"quic":               true,
				"congestion_control": "bbr",
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "tt.example",
					"insecure":    true,
				},
			},
			map[string]any{
				"type":        "trusttunnel",
				"tag":         "tt-bad-auth",
				"server":      "127.0.0.1",
				"server_port": h2Port,
				"username":    "bob",
				"password":    "wrong-password",
				"quic":        false,
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "tt.example",
					"insecure":    true,
				},
			},
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	for _, tag := range []string{"tt-h2", "tt-h3"} {
		t.Run(tag, func(t *testing.T) {
			out, ok := clientBox.Outbound().Outbound(tag)
			if !ok {
				t.Fatalf("missing outbound %s", tag)
			}
			// TCP
			conn, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 443))
			if err != nil {
				t.Fatalf("DialContext TCP (%s): %v", tag, err)
			}
			msg := []byte("hello-trusttunnel-tcp-" + tag)
			if _, err := conn.Write(msg); err != nil {
				t.Fatalf("Write TCP (%s): %v", tag, err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("ReadFull TCP (%s): %v", tag, err)
			}
			_ = conn.Close()
			if !bytes.Equal(got, msg) {
				t.Fatalf("TCP mismatch (%s): got %q want %q", tag, got, msg)
			}

			// UDP over _udp2
			pc, err := out.ListenPacket(ctx, M.ParseSocksaddrHostPort("8.8.8.8", 53))
			if err != nil {
				t.Fatalf("ListenPacket UDP (%s): %v", tag, err)
			}
			defer pc.Close()
			udpMsg := []byte("hello-trusttunnel-udp-" + tag)
			if _, err := pc.WriteTo(udpMsg, &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}); err != nil {
				t.Fatalf("WriteTo UDP (%s): %v", tag, err)
			}
			rbuf := make([]byte, 512)
			n, src, err := pc.ReadFrom(rbuf)
			if err != nil {
				t.Fatalf("ReadFrom UDP (%s): %v", tag, err)
			}
			if !bytes.Equal(rbuf[:n], udpMsg) {
				t.Fatalf("UDP mismatch (%s): got %q want %q", tag, rbuf[:n], udpMsg)
			}
			if src.String() != "8.8.8.8:53" {
				t.Fatalf("UDP src mismatch (%s): got %q want 8.8.8.8:53", tag, src.String())
			}
		})
	}

	// Bad credentials must fail with 407 error.
	badOut, _ := clientBox.Outbound().Outbound("tt-bad-auth")
	if c, err := badOut.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 80)); err == nil {
		_ = c.Close()
		t.Fatal("expected bad-auth CONNECT to fail, but succeeded")
	}
}

func TestTrustTunnelNoSystemDNSFallbackOnRouterFailure(t *testing.T) {
	// Local UDP DNS responder returning RFC 1035 SERVFAIL for all queries.
	dnsConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := dnsConn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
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
			resp[3] = 0x82
			resp[6], resp[7], resp[8], resp[9], resp[10], resp[11] = 0, 0, 0, 0, 0, 0
			_, _ = dnsConn.WriteTo(resp, addr)
		}
	}()
	dnsPort := dnsConn.LocalAddr().(*net.UDPAddr).Port

	// Spin up a real H2 server on 127.0.0.1: if TrustTunnel fell back to OS DNS for "localhost",
	// it WOULD connect and echo! Because DNSRouter returns SERVFAIL, DialContext MUST fail.
	tlsCert, _ := generateCert(t)
	expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("bob:tt-secret"))
	handler := makeTrustTunnelHandler(expectedAuth)
	h2Ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h2Ln.Close()
	h2Base := &http.Server{Handler: handler}
	h2Srv := &http2.Server{}
	_ = http2.ConfigureServer(h2Base, h2Srv)
	go func() {
		for {
			c, err := h2Ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				if tc, ok := conn.(*tls.Conn); ok {
					if err := tc.Handshake(); err != nil {
						_ = conn.Close()
						return
					}
				}
				h2Srv.ServeConn(conn, &http2.ServeConnOpts{BaseConfig: h2Base, Handler: handler})
			}(c)
		}
	}()

	clientBox := newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{
					"type":        "udp",
					"tag":         "dns-fail",
					"server":      "127.0.0.1",
					"server_port": dnsPort,
				},
			},
			"final": "dns-fail",
		},
		"outbounds": []any{
			map[string]any{
				"type":        "trusttunnel",
				"tag":         "tt-localhost",
				"server":      "localhost",
				"server_port": h2Ln.Addr().(*net.TCPAddr).Port,
				"username":    "bob",
				"password":    "tt-secret",
				"quic":        false,
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "tt.example",
					"insecure":    true,
				},
			},
		},
	})

	out, ok := clientBox.Outbound().Outbound("tt-localhost")
	if !ok {
		t.Fatal("missing tt-localhost")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 443)); err == nil {
		_ = c.Close()
		t.Fatal("expected TrustTunnel to fail when sing-box DNSRouter fails instead of falling back to system DNS")
	}
}

func TestTrustTunnelCustomCertPinningAndQuicIgnoresUTLS(t *testing.T) {
	goodCert, goodPEM := generateCert(t)
	_, wrongPEM := generateCert(t)
	expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("bob:tt-secret"))
	handler := makeTrustTunnelHandler(expectedAuth)

	// HTTP/2 server with self-signed cert
	h2Ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{goodCert},
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h2Ln.Close()
	h2Base := &http.Server{Handler: handler}
	h2Srv := &http2.Server{}
	_ = http2.ConfigureServer(h2Base, h2Srv)
	go func() {
		for {
			c, err := h2Ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				if tc, ok := conn.(*tls.Conn); ok {
					if err := tc.Handshake(); err != nil {
						_ = conn.Close()
						return
					}
				}
				h2Srv.ServeConn(conn, &http2.ServeConnOpts{BaseConfig: h2Base, Handler: handler})
			}(c)
		}
	}()
	h2Port := h2Ln.Addr().(*net.TCPAddr).Port

	// HTTP/3 QUIC server with same self-signed cert
	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	h3Srv := &http3.Server{
		Handler: handler,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{goodCert},
			NextProtos:   []string{"h3"},
		},
	}
	go func() { _ = h3Srv.Serve(udpConn) }()
	defer h3Srv.Close()
	h3Port := udpConn.LocalAddr().(*net.UDPAddr).Port

	makeOutbound := func(tag string, port int, quic bool, pemCert string) map[string]any {
		return map[string]any{
			"type":        "trusttunnel",
			"tag":         tag,
			"server":      "127.0.0.1",
			"server_port": port,
			"username":    "bob",
			"password":    "tt-secret",
			"quic":        quic,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": "tt.example",
				"insecure":    false,
				"certificate": []string{pemCert},
				"utls": map[string]any{
					"enabled":     true,
					"fingerprint": "firefox",
				},
			},
		}
	}

	clientBox := newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"outbounds": []any{
			makeOutbound("tt-h2-good", h2Port, false, goodPEM),
			makeOutbound("tt-h3-good", h3Port, true, goodPEM),
			makeOutbound("tt-h2-wrong", h2Port, false, wrongPEM),
			makeOutbound("tt-h3-wrong", h3Port, true, wrongPEM),
		},
	})

	for _, tag := range []string{"tt-h2-good", "tt-h3-good"} {
		t.Run(tag, func(t *testing.T) {
			out, ok := clientBox.Outbound().Outbound(tag)
			if !ok {
				t.Fatalf("missing outbound %s", tag)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("198.51.100.1", 80))
			if err != nil {
				t.Fatalf("%s dial failed: %v", tag, err)
			}
			defer c.Close()
			msg := []byte("pinned-cert-" + tag)
			if _, err := c.Write(msg); err != nil {
				t.Fatalf("%s write failed: %v", tag, err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil {
				t.Fatalf("%s read failed: %v", tag, err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("%s echo = %q, want %q", tag, got, msg)
			}
		})
	}

	for _, tag := range []string{"tt-h2-wrong", "tt-h3-wrong"} {
		t.Run(tag, func(t *testing.T) {
			out, ok := clientBox.Outbound().Outbound(tag)
			if !ok {
				t.Fatalf("missing outbound %s", tag)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if c, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("198.51.100.1", 80)); err == nil {
				_ = c.Close()
				t.Fatalf("%s unexpectedly succeeded with mismatched pinned certificate", tag)
			}
		})
	}
}
