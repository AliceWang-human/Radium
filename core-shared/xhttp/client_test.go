package xhttp_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-shared/outboundgroup"
	"github.com/hacrubin/hacbox/core-shared/xhttp"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/dialer"
	sbtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service/pause"
)

func generateTestCertPEM(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "xhttp.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"xhttp.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pair, string(certPEM)
}

type mockXHTTPSession struct {
	mu       sync.Mutex
	downW    *io.PipeWriter
	downR    *io.PipeReader
	buffered map[int64][]byte
	nextSeq  int64
}

func newMockXHTTPSession() *mockXHTTPSession {
	r, w := io.Pipe()
	return &mockXHTTPSession{
		downW:    w,
		downR:    r,
		buffered: make(map[int64][]byte),
	}
}

func (s *mockXHTTPSession) pushPacket(seq int64, data []byte) {
	s.mu.Lock()
	s.buffered[seq] = data
	var ready [][]byte
	for {
		b, ok := s.buffered[s.nextSeq]
		if !ok {
			break
		}
		delete(s.buffered, s.nextSeq)
		s.nextSeq++
		ready = append(ready, b)
	}
	s.mu.Unlock()
	for _, b := range ready {
		_, _ = s.downW.Write(b)
	}
}

func startMockXHTTPServer(t *testing.T, enableTLS bool) (*httptest.Server, string, *sync.Map) {
	t.Helper()
	var (
		mu       sync.Mutex
		sessions = make(map[string]*mockXHTTPSession)
		headers  sync.Map
	)
	getSession := func(id string) *mockXHTTPSession {
		mu.Lock()
		defer mu.Unlock()
		s, ok := sessions[id]
		if !ok {
			s = newMockXHTTPSession()
			sessions[id] = s
		}
		return s
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers.Store(r.Method+":"+r.URL.Path, r.Header.Clone())
		const prefix = "/xhttp/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, prefix)
		flusher, _ := w.(http.Flusher)

		// stream-one: POST /xhttp/
		if rest == "" && r.Method == http.MethodPost {
			w.WriteHeader(http.StatusOK)
			if flusher != nil {
				flusher.Flush()
			}
			buf := make([]byte, 4096)
			for {
				n, err := r.Body.Read(buf)
				if n > 0 {
					_, _ = w.Write(buf[:n])
					if flusher != nil {
						flusher.Flush()
					}
				}
				if err != nil {
					return
				}
			}
		}

		parts := strings.Split(rest, "/")
		sessionID := parts[0]
		sess := getSession(sessionID)

		if r.Method == http.MethodGet {
			go func() {
				<-r.Context().Done()
				_ = sess.downR.Close()
				_ = sess.downW.Close()
			}()
			w.WriteHeader(http.StatusOK)
			if flusher != nil {
				flusher.Flush()
			}
			buf := make([]byte, 4096)
			for {
				n, err := sess.downR.Read(buf)
				if n > 0 {
					_, _ = w.Write(buf[:n])
					if flusher != nil {
						flusher.Flush()
					}
				}
				if err != nil {
					return
				}
			}
		}

		if r.Method == http.MethodPost && len(parts) == 1 {
			// stream-up
			_, _ = io.Copy(sess.downW, r.Body)
			w.WriteHeader(http.StatusOK)
			return
		}

		if r.Method == http.MethodPost && len(parts) == 2 {
			// packet-up
			seq, err := strconv.ParseInt(parts[1], 10, 64)
			if err != nil {
				http.Error(w, "bad seq", http.StatusBadRequest)
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			sess.pushPacket(seq, body)
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	})

	srv := httptest.NewUnstartedServer(handler)
	var certPEM string
	if enableTLS {
		var pair tls.Certificate
		pair, certPEM = generateTestCertPEM(t)
		srv.EnableHTTP2 = true
		srv.TLS = &tls.Config{
			Certificates: []tls.Certificate{pair},
			NextProtos:   []string{"h2", "http/1.1"},
		}
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(func() {
		mu.Lock()
		for _, s := range sessions {
			_ = s.downR.Close()
			_ = s.downW.Close()
		}
		mu.Unlock()
		srv.Close()
	})
	return srv, certPEM, &headers
}

func TestXHTTPModesBidirectionalEcho(t *testing.T) {
	h2Srv, certPEM, h2Headers := startMockXHTTPServer(t, true)
	h1Srv, _, _ := startMockXHTTPServer(t, false)

	cases := []struct {
		name      string
		srv       *httptest.Server
		useTLS    bool
		mode      string
		noGRPC    bool
		wantGRPC  bool
		maxChunk  int
	}{
		{name: "h2_stream_one", srv: h2Srv, useTLS: true, mode: xhttp.ModeStreamOne, wantGRPC: true},
		{name: "h2_stream_up", srv: h2Srv, useTLS: true, mode: xhttp.ModeStreamUp, wantGRPC: true},
		{name: "h2_packet_up", srv: h2Srv, useTLS: true, mode: xhttp.ModePacketUp, maxChunk: 1024},
		{name: "h1_packet_up_auto", srv: h1Srv, useTLS: false, mode: xhttp.ModeAuto, maxChunk: 1024},
		{name: "h2_stream_one_no_grpc", srv: h2Srv, useTLS: true, mode: xhttp.ModeStreamOne, noGRPC: true, wantGRPC: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := tc.srv.Listener.Addr().(*net.TCPAddr)
			serverAddr := M.ParseSocksaddrHostPort("127.0.0.1", uint16(addr.Port))
			baseDialer, err := dialer.NewDefault(context.Background(), option.DialerOptions{})
			if err != nil {
				t.Fatal(err)
			}
			var tlsCfg sbtls.Config
			if tc.useTLS {
				tlsCfg, err = sbtls.NewClientWithOptions(sbtls.ClientOptions{
					Context:       context.Background(),
					Logger:        log.NewNOPFactory().Logger(),
					ServerAddress: "xhttp.example",
					Options: option.OutboundTLSOptions{
						Enabled:     true,
						ServerName:  "xhttp.example",
						Certificate: []string{certPEM},
						ALPN:        []string{"h2"},
					},
				})
				if err != nil {
					t.Fatal(err)
				}
			}

			opts := xhttp.Options{
				Host:         "xhttp.example",
				Path:         "/xhttp",
				Mode:         tc.mode,
				NoGRPCHeader: tc.noGRPC,
				XPaddingBytes: &xhttp.IntRange{
					From: 120,
					To:   240,
				},
			}
			if tc.maxChunk > 0 {
				opts.ScMaxEachPostBytes = &xhttp.IntRange{From: tc.maxChunk, To: tc.maxChunk}
				opts.ScMinPostsInterval = &xhttp.IntRange{From: 1, To: 1}
			}

			client, err := xhttp.NewClient(context.Background(), baseDialer, serverAddr, opts, tlsCfg, false)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := client.DialContext(ctx)
			if err != nil {
				t.Fatalf("DialContext: %v", err)
			}
			defer conn.Close()

			payload := bytes.Repeat([]byte("hacbox-xhttp-payload-"), 150) // ~3150 bytes (> 1024 chunk)
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("Write: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("ReadFull: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo mismatch: got %d bytes", len(got))
			}

			if tc.useTLS && tc.mode == xhttp.ModeStreamOne {
				if raw, ok := h2Headers.Load("POST:/xhttp/"); ok {
					hdr := raw.(http.Header)
					if !strings.Contains(hdr.Get("Referer"), "x_padding=") {
						t.Fatalf("expected Referer x_padding, got %q", hdr.Get("Referer"))
					}
					gotCT := hdr.Get("Content-Type")
					if tc.wantGRPC && gotCT != "application/grpc" {
						t.Fatalf("expected application/grpc header, got %q", gotCT)
					}
					if !tc.wantGRPC && gotCT == "application/grpc" {
						t.Fatalf("expected noGRPCHeader to omit application/grpc")
					}
				}
			}
		})
	}
}

func TestXHTTPOutboundsConstructInSingBox(t *testing.T) {
	cfg := `{
		"log": {"disabled": true},
		"outbounds": [
			{
				"type": "vless",
				"tag": "vless-xhttp",
				"server": "198.51.100.1",
				"server_port": 443,
				"uuid": "11111111-2222-3333-4444-555555555555",
				"tls": {"enabled": true, "server_name": "node.example"},
				"transport": {
					"type": "xhttp",
					"host": "cdn.example",
					"path": "/xhttp",
					"mode": "auto",
					"extra": {"xPaddingBytes": "100-500", "noGRPCHeader": true}
				}
			},
			{
				"type": "vmess",
				"tag": "vmess-xhttp",
				"server": "198.51.100.2",
				"server_port": 443,
				"uuid": "11111111-2222-3333-4444-555555555555",
				"tls": {"enabled": true, "server_name": "node.example"},
				"transport": {"type": "xhttp", "path": "/vm", "mode": "packet-up"}
			},
			{
				"type": "trojan",
				"tag": "trojan-xhttp",
				"server": "198.51.100.3",
				"server_port": 443,
				"password": "secret",
				"tls": {"enabled": true, "server_name": "node.example"},
				"transport": {"type": "xhttp", "path": "/tr", "mode": "stream-up"}
			},
			{
				"type": "vless",
				"tag": "vless-ws",
				"server": "198.51.100.4",
				"server_port": 443,
				"uuid": "11111111-2222-3333-4444-555555555555",
				"tls": {"enabled": true, "server_name": "node.example"},
				"transport": {"type": "ws", "path": "/ws"}
			},
			{"type": "direct", "tag": "direct"}
		],
		"route": {"final": "vless-xhttp"}
	}`

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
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
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, []byte(cfg))
	if err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	inst, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("box.New failed: %v", err)
	}
	defer inst.Close()

	for _, tag := range []string{"vless-xhttp", "vmess-xhttp", "trojan-xhttp", "vless-ws"} {
		if _, ok := inst.Outbound().Outbound(tag); !ok {
			t.Fatalf("outbound %s not registered", tag)
		}
	}
}

type countingListener struct {
	net.Listener
	active atomic.Int32
}

type countingConn struct {
	net.Conn
	active    *atomic.Int32
	closeOnce sync.Once
}

func (c *countingConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.Conn.Close()
		c.active.Add(-1)
	})
	return err
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.active.Add(1)
	return &countingConn{Conn: c, active: &l.active}, nil
}

// TestXHTTPHTTP2ResetReleasesOldTCPConn verifies that calling Reset() (InterfaceUpdated) while an
// XHTTP HTTP/2 stream is active deterministically releases the old TCP socket after stream close
// and allows subsequent streams to succeed cleanly.
func TestXHTTPHTTP2ResetReleasesOldTCPConn(t *testing.T) {
	h2Srv, certPEM, _ := startMockXHTTPServer(t, true)
	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()
	cl := &countingListener{Listener: rawLn}

	// Pass-through TCP counter in front of h2Srv so we observe exact server-side TCP socket lifetime.
	targetAddr := h2Srv.Listener.Addr().String()
	go func() {
		for {
			down, err := cl.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				up, err := net.Dial("tcp4", targetAddr)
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

	proxyAddr := rawLn.Addr().(*net.TCPAddr)
	ctx := context.Background()
	d, err := dialer.New(ctx, option.DialerOptions{}, false)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, err := sbtls.NewClientWithOptions(sbtls.ClientOptions{
		Context:       ctx,
		Logger:        log.NewNOPFactory().Logger(),
		ServerAddress: "127.0.0.1",
		Options: option.OutboundTLSOptions{
			Enabled:     true,
			ServerName:  "xhttp.example",
			ALPN:        []string{"h2"},
			Certificate: []string{certPEM},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	client, err := xhttp.NewClient(
		ctx,
		d,
		M.ParseSocksaddrHostPort("127.0.0.1", uint16(proxyAddr.Port)),
		xhttp.Options{
			Path: "/xhttp",
			Host: "xhttp.example",
			Mode: xhttp.ModeStreamOne,
		},
		tlsCfg,
		false,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	dialCtx1, cancel1 := context.WithTimeout(ctx, 5*time.Second)
	defer cancel1()
	conn1, err := client.DialContext(dialCtx1)
	if err != nil {
		t.Fatalf("first XHTTP H2 dial failed: %v", err)
	}
	msg1 := []byte("xhttp-h2-before-reset")
	if _, err := conn1.Write(msg1); err != nil {
		t.Fatal(err)
	}
	got1 := make([]byte, len(msg1))
	if _, err := io.ReadFull(conn1, got1); err != nil || !bytes.Equal(got1, msg1) {
		t.Fatalf("first XHTTP H2 echo failed: err=%v", err)
	}
	if cl.active.Load() != 1 {
		t.Fatalf("expected 1 active XHTTP H2 TCP conn, got %d", cl.active.Load())
	}

	// Trigger Reset() while conn1 is STILL ACTIVE.
	client.Reset()
	_ = conn1.Close()
	client.CloseIdleConnections()

	deadline := time.Now().Add(2 * time.Second)
	for cl.active.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if n := cl.active.Load(); n != 0 {
		t.Fatalf("old XHTTP H2 TCP connection leaked after Reset + stream close (active=%d)", n)
	}

	// Subsequent stream over replacement H2 transport must succeed and close cleanly too.
	dialCtx2, cancel2 := context.WithTimeout(ctx, 5*time.Second)
	defer cancel2()
	conn2, err := client.DialContext(dialCtx2)
	if err != nil {
		t.Fatalf("second XHTTP H2 dial after Reset failed: %v", err)
	}
	msg2 := []byte("xhttp-h2-after-reset")
	if _, err := conn2.Write(msg2); err != nil {
		t.Fatal(err)
	}
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(conn2, got2); err != nil || !bytes.Equal(got2, msg2) {
		t.Fatalf("second XHTTP H2 echo failed: err=%v", err)
	}
	_ = conn2.Close()
	client.CloseIdleConnections()

	deadline = time.Now().Add(2 * time.Second)
	for cl.active.Load() != 0 && time.Now().Before(deadline) {
		time.Sleep(15 * time.Millisecond)
	}
	if n := cl.active.Load(); n != 0 {
		t.Fatalf("replacement XHTTP H2 TCP connection leaked after CloseIdleConnections (active=%d)", n)
	}
}

func TestXHTTPExtraStringUnwrapAndDeadlineHalfCloseContract(t *testing.T) {
	// 1. Stringified JSON extra + mode extraction
	opts := xhttp.Options{
		Extra: []byte(`"{\"mode\":\"stream-one\",\"noGRPCHeader\":true,\"xPaddingBytes\":\"64-128\"}"`),
	}
	opts.ApplyExtra()
	if opts.Mode != xhttp.ModeStreamOne || !opts.NoGRPCHeader || opts.XPaddingBytes == nil || opts.XPaddingBytes.From != 64 || opts.XPaddingBytes.To != 128 {
		t.Fatalf("unexpected ApplyExtra result from stringified JSON: %+v", opts)
	}

	// 2. Half-close (CloseWrite) + NeedAdditionalReadDeadline + os.ErrInvalid on SetReadDeadline
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ACK:"))
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	ctx := context.Background()
	d, err := dialer.New(ctx, option.DialerOptions{}, false)
	if err != nil {
		t.Fatal(err)
	}
	client, err := xhttp.NewClient(
		ctx,
		d,
		M.ParseSocksaddrHostPort(u.Hostname(), uint16(port)),
		xhttp.Options{Path: "/halfclose", Mode: xhttp.ModeStreamOne},
		nil,
		false,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	conn, err := client.DialContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	type deadlineNeed interface {
		NeedAdditionalReadDeadline() bool
	}
	if dn, ok := conn.(deadlineNeed); !ok || !dn.NeedAdditionalReadDeadline() {
		t.Fatalf("xhttp conn must advertise NeedAdditionalReadDeadline() == true")
	}
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("expected os.ErrInvalid from SetReadDeadline, got %v", err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	cw, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("xhttp conn must implement CloseWrite()")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite failed: %v", err)
	}
	resp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll after CloseWrite failed: %v", err)
	}
	if string(resp) != "ACK:ping" {
		t.Fatalf("unexpected half-close response: %q", string(resp))
	}
}
