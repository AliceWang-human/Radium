//go:build with_quic

package xhttp_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-shared/xhttp"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/common/dialer"
	sbtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func startMockXHTTPH3Server(t *testing.T) (uint16, string) {
	t.Helper()
	var (
		mu       sync.Mutex
		sessions = make(map[string]*mockXHTTPSession)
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
		if encoding := r.Header.Get("Accept-Encoding"); encoding != "" {
			t.Errorf("HTTP/3 streaming request negotiated %q", encoding)
		}
		const prefix = "/xhttp/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		rest := strings.TrimPrefix(r.URL.Path, prefix)
		flusher, _ := w.(http.Flusher)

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
		sess := getSession(parts[0])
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
		if r.Method == http.MethodPost && len(parts) == 2 {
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

	pair, certPEM := generateTestCertPEM(t)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	srv := &http3.Server{
		Handler: handler,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{pair},
			NextProtos:   []string{http3.NextProtoH3},
		},
	}
	go func() {
		_ = srv.Serve(pc)
	}()
	t.Cleanup(func() {
		mu.Lock()
		for _, s := range sessions {
			_ = s.downR.Close()
			_ = s.downW.Close()
		}
		mu.Unlock()
		_ = srv.Close()
		_ = pc.Close()
	})
	return port, certPEM
}

func assertXHTTPEcho(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %q want %q", got, payload)
	}
}

// TestXHTTPHTTP3Lifecycle verifies HTTP/3 transport survival across:
//   - SetKeepIdleConnections(false) before first dial
//   - CloseIdleConnections() during an active stream
//   - Subsequent dials after CloseIdleConnections()
//   - Subsequent dials after Reset() (InterfaceUpdated path)
//   - Clean net.ErrClosed after permanent Close()
func TestXHTTPHTTP3Lifecycle(t *testing.T) {
	port, certPEM := startMockXHTTPH3Server(t)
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
			ALPN:        []string{"h3"},
			Certificate: []string{certPEM},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	client, err := xhttp.NewClient(
		ctx,
		d,
		M.ParseSocksaddrHostPort("127.0.0.1", port),
		xhttp.Options{
			Path: "/xhttp",
			Host: "xhttp.example",
			Mode: xhttp.ModePacketUp,
		},
		tlsCfg,
		false,
	)
	if err != nil {
		t.Fatal(err)
	}

	// 1. SetKeepIdleConnections(false) before first dial (UrlTestBatch path).
	client.SetKeepIdleConnections(false)
	dialCtx1, cancel1 := context.WithTimeout(ctx, 5*time.Second)
	defer cancel1()
	conn1, err := client.DialContext(dialCtx1)
	if err != nil {
		t.Fatalf("initial H3 dial failed after SetKeepIdleConnections(false): %v", err)
	}
	assertXHTTPEcho(t, conn1, []byte("xhttp-h3-before-idle-cleanup"))

	// 2. CloseIdleConnections while conn1 is active must NOT break conn1.
	client.CloseIdleConnections()
	assertXHTTPEcho(t, conn1, []byte("xhttp-h3-during-active-stream"))
	_ = conn1.Close()

	// 3. Re-dial after idle cleanup must succeed (no ErrTransportClosed).
	client.CloseIdleConnections()
	dialCtx2, cancel2 := context.WithTimeout(ctx, 5*time.Second)
	defer cancel2()
	conn2, err := client.DialContext(dialCtx2)
	if err != nil {
		t.Fatalf("second H3 dial after CloseIdleConnections failed: %v", err)
	}
	assertXHTTPEcho(t, conn2, []byte("xhttp-h3-after-idle-cleanup"))
	_ = conn2.Close()

	// 4. Reset() (InterfaceUpdated) must install a fresh live H3 transport.
	client.Reset()
	dialCtx3, cancel3 := context.WithTimeout(ctx, 5*time.Second)
	defer cancel3()
	conn3, err := client.DialContext(dialCtx3)
	if err != nil {
		t.Fatalf("third H3 dial after Reset failed: %v", err)
	}
	assertXHTTPEcho(t, conn3, []byte("xhttp-h3-after-reset"))
	_ = conn3.Close()

	// 5. Permanent Close() tears down transport cleanly; subsequent dials return net.ErrClosed.
	if err := client.Close(); err != nil {
		t.Fatalf("permanent Close failed: %v", err)
	}
	dialCtx4, cancel4 := context.WithTimeout(ctx, 2*time.Second)
	defer cancel4()
	conn4, err := client.DialContext(dialCtx4)
	if err == nil {
		buf := make([]byte, 8)
		_, readErr := conn4.Read(buf)
		_ = conn4.Close()
		if !errors.Is(readErr, net.ErrClosed) {
			t.Fatalf("expected net.ErrClosed after permanent Close, got readErr=%v", readErr)
		}
	}
}
