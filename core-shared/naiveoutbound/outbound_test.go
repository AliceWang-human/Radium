package naiveoutbound_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-shared/outboundgroup"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/pause"
)

func generateCertPairPEM(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "naive.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"naive.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}

func reserveTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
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

func TestNaiveOutboundAgainstSingBoxNativeInbound(t *testing.T) {
	// 1. Target TCP echo server behind the NaiveProxy inbound.
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	// 2. Real sing-box native naive inbound (HTTP/2 over TLS with Basic auth + Naive padding).
	certPEM, keyPEM := generateCertPairPEM(t)
	naivePort := reserveTCPPort(t)
	_ = newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []any{
			map[string]any{
				"type":        "naive",
				"tag":         "naive-in",
				"listen":      "127.0.0.1",
				"listen_port": naivePort,
				"network":     "tcp",
				"users": []any{
					map[string]any{"username": "alice", "password": "secret-password"},
				},
				"tls": map[string]any{
					"enabled":     true,
					"certificate": []string{certPEM},
					"key":         []string{keyPEM},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"final": "direct"},
	})

	// 3. Real sing-box client box using HacBox's pure-Go naive outbound (good + bad creds).
	clientBox := newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"outbounds": []any{
			map[string]any{
				"type":        "naive",
				"tag":         "naive-ok",
				"server":      "127.0.0.1",
				"server_port": naivePort,
				"username":    "alice",
				"password":    "secret-password",
				"udp_over_tcp": map[string]any{
					"enabled": true,
				},
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "naive.example",
					"certificate": []string{certPEM},
				},
			},
			map[string]any{
				"type":        "naive",
				"tag":         "naive-bad",
				"server":      "127.0.0.1",
				"server_port": naivePort,
				"username":    "alice",
				"password":    "wrong-password",
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "naive.example",
					"certificate": []string{certPEM},
				},
			},
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"final": "naive-ok"},
	})

	// Exercise 12 round-trips on the same stream to cover all 8 padded frames + transition to raw pass-through!
	ob, ok := clientBox.Outbound().Outbound("naive-ok")
	if !ok {
		t.Fatal("naive-ok outbound not found")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := ob.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("127.0.0.1", uint16(echoPort)))
	if err != nil {
		t.Fatalf("naive DialContext failed: %v", err)
	}
	defer conn.Close()

	for i := 0; i < 12; i++ {
		msg := bytes.Repeat([]byte{byte('a' + i)}, 300+i*17)
		if _, err := conn.Write(msg); err != nil {
			t.Fatalf("round %d write: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("round %d read: %v", i, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("round %d payload mismatch", i)
		}
	}

	// Verify bad credentials are rejected by sing-box naive inbound (407).
	badOb, _ := clientBox.Outbound().Outbound("naive-bad")
	badConn, err := badOb.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("127.0.0.1", uint16(echoPort)))
	if err == nil {
		_ = badConn.Close()
		t.Fatal("expected naive-bad with wrong password to fail CONNECT")
	}
}

// TestNaiveHTTP2InterfaceUpdatedReleasesOldTCPConn verifies that calling InterfaceUpdated while
// an HTTP/2 CONNECT stream is active deterministically closes the old transport's TCP connection
// and allows subsequent streams to dial over a fresh HTTP/2 transport without leaking sockets.
func TestNaiveHTTP2InterfaceUpdatedReleasesOldTCPConn(t *testing.T) {
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	certPEM, keyPEM := generateCertPairPEM(t)
	naivePort := reserveTCPPort(t)
	_ = newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []any{
			map[string]any{
				"type":        "naive",
				"tag":         "naive-h2-in",
				"listen":      "127.0.0.1",
				"listen_port": naivePort,
				"network":     "tcp",
				"users": []any{
					map[string]any{"username": "alice", "password": "secret-password"},
				},
				"tls": map[string]any{
					"enabled":     true,
					"certificate": []string{certPEM},
					"key":         []string{keyPEM},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"final": "direct"},
	})

	// Counting TCP pass-through proxy in front of naive-h2-in to observe exact client TCP socket lifetime.
	proxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	var activeClientTCP atomic.Int32
	go func() {
		for {
			down, err := proxyLn.Accept()
			if err != nil {
				return
			}
			activeClientTCP.Add(1)
			go func(c net.Conn) {
				defer func() {
					_ = c.Close()
					activeClientTCP.Add(-1)
				}()
				up, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", itoa(naivePort)))
				if err != nil {
					return
				}
				defer up.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); _, _ = io.Copy(up, c); _ = up.Close() }()
				go func() { defer wg.Done(); _, _ = io.Copy(c, up); _ = c.Close() }()
				wg.Wait()
			}(down)
		}
	}()
	proxyPort := proxyLn.Addr().(*net.TCPAddr).Port

	clientBox := newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"outbounds": []any{
			map[string]any{
				"type":        "naive",
				"tag":         "naive-h2",
				"server":      "127.0.0.1",
				"server_port": proxyPort,
				"username":    "alice",
				"password":    "secret-password",
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "naive.example",
					"certificate": []string{certPEM},
				},
			},
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"final": "naive-h2"},
	})

	ob, ok := clientBox.Outbound().Outbound("naive-h2")
	if !ok {
		t.Fatal("naive-h2 outbound not found")
	}
	keeper := ob.(adapter.IdleConnectionKeeper)
	ifaceListener := ob.(adapter.InterfaceUpdateListener)
	dest := M.ParseSocksaddrHostPort("127.0.0.1", uint16(echoPort))

	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel1()
	conn1, err := ob.DialContext(ctx1, N.NetworkTCP, dest)
	if err != nil {
		t.Fatalf("first H2 dial failed: %v", err)
	}
	msg1 := []byte("naive-h2-before-interface-update")
	if _, err := conn1.Write(msg1); err != nil {
		t.Fatal(err)
	}
	got1 := make([]byte, len(msg1))
	if _, err := io.ReadFull(conn1, got1); err != nil || !bytes.Equal(got1, msg1) {
		t.Fatalf("first H2 echo failed: err=%v", err)
	}
	if activeClientTCP.Load() != 1 {
		t.Fatalf("expected 1 active client TCP conn before InterfaceUpdated, got %d", activeClientTCP.Load())
	}

	// Trigger InterfaceUpdated while conn1 is STILL ACTIVE.
	ifaceListener.InterfaceUpdated(context.Background())
	_ = conn1.Close()
	keeper.CloseIdleConnections()

	// Wait briefly for the retired H2 TCP connection to close cleanly.
	deadline := time.Now().Add(2 * time.Second)
	for activeClientTCP.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if n := activeClientTCP.Load(); n != 0 {
		t.Fatalf("old Naive H2 TCP connection leaked after InterfaceUpdated + stream close (active=%d)", n)
	}

	// New dial must succeed over the replacement H2 transport and also clean up on CloseIdleConnections.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	conn2, err := ob.DialContext(ctx2, N.NetworkTCP, dest)
	if err != nil {
		t.Fatalf("second H2 dial after InterfaceUpdated failed: %v", err)
	}
	msg2 := []byte("naive-h2-after-interface-update")
	if _, err := conn2.Write(msg2); err != nil {
		t.Fatal(err)
	}
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(conn2, got2); err != nil || !bytes.Equal(got2, msg2) {
		t.Fatalf("second H2 echo failed: err=%v", err)
	}
	_ = conn2.Close()
	keeper.CloseIdleConnections()

	deadline = time.Now().Add(2 * time.Second)
	for activeClientTCP.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if n := activeClientTCP.Load(); n != 0 {
		t.Fatalf("replacement Naive H2 TCP connection leaked after CloseIdleConnections (active=%d)", n)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
