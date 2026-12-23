//go:build with_quic

package engine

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
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-shared/outboundgroup"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/pause"
)

func generateLocalTestCertPEM(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "naive.local.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"naive.local.test"},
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

func startLocalNaiveH3Inbound(t *testing.T, certPEM, keyPEM string) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()

	raw, err := json.Marshal(map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []any{
			map[string]any{
				"type":        "naive",
				"tag":         "naive-h3-in",
				"listen":      "127.0.0.1",
				"listen_port": port,
				"network":     "udp",
				"users": []any{
					map[string]any{"username": "u", "password": "p"},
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
		t.Fatal(err)
	}
	inst, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return port
}

// TestUrlTestBatchNaiveH3AndRuntimeEcho reproduces the exact Windows UrlTestBatch failure where
// route.final="direct" caused ReferenceManager to call SetKeepIdleConnections(false) on startup.
func TestUrlTestBatchNaiveH3AndRuntimeEcho(t *testing.T) {
	certPEM, keyPEM := generateLocalTestCertPEM(t)
	naivePort := startLocalNaiveH3Inbound(t, certPEM, keyPEM)

	probeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probeSrv.Close()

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

	naiveOutbound := map[string]any{
		"type":        "naive",
		"tag":         "node-1",
		"server":      "127.0.0.1",
		"server_port": naivePort,
		"username":    "u",
		"password":    "p",
		"quic":        true,
		"tls": map[string]any{
			"enabled":     true,
			"server_name": "naive.local.test",
			"certificate": []string{certPEM},
		},
	}

	batchCfg, err := json.Marshal(map[string]any{
		"log": map[string]any{"disabled": true},
		"outbounds": []any{
			naiveOutbound,
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"final": "direct"},
	})
	if err != nil {
		t.Fatal(err)
	}

	eng := New(t.TempDir(), t.TempDir())
	var (
		mu      sync.Mutex
		results []UrlTestBatchResult
	)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.UrlTestBatch(ctx, string(batchCfg), []string{"node-1"}, probeSrv.URL, 1, 5000, func(r UrlTestBatchResult) {
		mu.Lock()
		results = append(results, r)
		mu.Unlock()
	}); err != nil {
		t.Fatalf("UrlTestBatch failed: %v", err)
	}
	if len(results) != 1 || results[0].LatencyMs <= 0 || results[0].Error != "" {
		t.Fatalf("expected positive latency from Naive H3 UrlTestBatch, got %+v", results)
	}

	// Same config started in formal runtime mode must also echo TCP cleanly.
	runtimeCfg, err := json.Marshal(map[string]any{
		"log": map[string]any{"disabled": true},
		"outbounds": []any{
			naiveOutbound,
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"final": "node-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(string(runtimeCfg)); err != nil {
		t.Fatalf("eng.Start failed: %v", err)
	}
	defer func() { _ = eng.Stop() }()

	dialer := eng.DialerForTag("node-1")
	if dialer == nil {
		t.Fatal("expected live dialer for node-1")
	}
	conn, err := dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("127.0.0.1", uint16(echoPort)))
	if err != nil {
		t.Fatalf("live Naive H3 dial failed: %v", err)
	}
	defer conn.Close()
	want := []byte("urltest-then-runtime-echo-ok")
	if _, err := conn.Write(want); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("runtime echo mismatch: got %q want %q", got, want)
	}
}

func TestUrlTestBatchSanitizesFailureErrors(t *testing.T) {
	// Reserve and close a local TCP port so connection is deterministically refused.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	const (
		canaryDomain = "probe-canary-domain.invalid"
		canaryNode   = "secret-node-alpha"
	)

	cfg, err := json.Marshal(map[string]any{
		"log": map[string]any{"disabled": true},
		"outbounds": []any{
			map[string]any{
				"type":        "socks",
				"tag":         canaryNode,
				"server":      "127.0.0.1",
				"server_port": closedPort,
			},
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"final": "direct"},
	})
	if err != nil {
		t.Fatal(err)
	}

	eng := New(t.TempDir(), t.TempDir())
	var results []UrlTestBatchResult
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	testURL := fmt.Sprintf("https://%s/generate_204", canaryDomain)
	if err := eng.UrlTestBatch(ctx, string(cfg), []string{canaryNode}, testURL, 1, 2000, func(r UrlTestBatchResult) {
		results = append(results, r)
	}); err != nil {
		t.Fatalf("UrlTestBatch failed: %v", err)
	}
	if len(results) != 1 || results[0].LatencyMs != 0 || results[0].Error == "" {
		t.Fatalf("expected sanitized failure result, got %+v", results)
	}
	errMsg := results[0].Error
	for _, forbidden := range []string{canaryDomain, canaryNode, "127.0.0.1", fmt.Sprintf("%d", closedPort)} {
		if strings.Contains(errMsg, forbidden) {
			t.Fatalf("sanitized urltest error leaked %q: %q", forbidden, errMsg)
		}
	}
	if !strings.Contains(errMsg, ": ") {
		t.Fatalf("expected '<stage>: <reason>' format, got %q", errMsg)
	}

	// Verify SanitizeProbeError also strips arbitrary raw errors containing domains/IPs/node names.
	rawErr := fmt.Errorf("Get \"https://%s/check\": dial tcp 203.0.113.77:443 (%s): %w", canaryDomain, canaryNode, context.DeadlineExceeded)
	sanitized := SanitizeProbeError(rawErr)
	if sanitized != "probe: timeout" {
		t.Fatalf("unexpected SanitizeProbeError result: %q", sanitized)
	}
	for _, forbidden := range []string{canaryDomain, canaryNode, "203.0.113.77"} {
		if strings.Contains(sanitized, forbidden) {
			t.Fatalf("SanitizeProbeError leaked %q: %q", forbidden, sanitized)
		}
	}
	dnsSanitized := SanitizeProbeError(&net.DNSError{Err: "no such host", Name: canaryDomain})
	if dnsSanitized != "DNS lookup: failed" {
		t.Fatalf("unexpected DNS SanitizeProbeError: %q", dnsSanitized)
	}
	if SanitizeProbeError(errors.New("raw error with 198.51.100.99")) != "probe: failed" {
		t.Fatalf("expected generic fallback for untyped raw error")
	}
}
