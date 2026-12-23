//go:build with_quic

package naiveoutbound_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func reserveUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

func assertEchoRoundTrip(t *testing.T, conn net.Conn, payload []byte) {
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

// TestNaiveHTTP3Lifecycle covers all HTTP/3 transport lifecycle transitions:
//   - sing-box ReferenceManager calling SetKeepIdleConnections(false) on an unreferenced outbound (UrlTestBatch path)
//   - CloseIdleConnections() while an active stream is open (active stream must continue unaffected)
//   - Re-dialing after CloseIdleConnections() (must NOT return http3.ErrTransportClosed)
//   - Re-dialing after InterfaceUpdated() (must replace with a fresh usable HTTP/3 transport)
func TestNaiveHTTP3Lifecycle(t *testing.T) {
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
	naivePort := reserveUDPPort(t)
	_ = newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []any{
			map[string]any{
				"type":        "naive",
				"tag":         "naive-h3-in",
				"listen":      "127.0.0.1",
				"listen_port": naivePort,
				"network":     "udp",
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

	// Intentionally leave naive-h3 UNREFERENCED by route.final ("direct"), mirroring UrlTestBatch where
	// ReferenceManager immediately invokes SetKeepIdleConnections(false) -> CloseIdleConnections() at Start().
	clientBox := newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"outbounds": []any{
			map[string]any{
				"type":        "naive",
				"tag":         "naive-h3",
				"server":      "127.0.0.1",
				"server_port": naivePort,
				"username":    "alice",
				"password":    "secret-password",
				"quic":        true,
				"udp_over_tcp": map[string]any{
					"enabled": true,
				},
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "naive.example",
					"certificate": []string{certPEM},
				},
			},
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"final": "direct"},
	})

	ob, ok := clientBox.Outbound().Outbound("naive-h3")
	if !ok {
		t.Fatal("naive-h3 outbound not found")
	}
	keeper, ok := ob.(adapter.IdleConnectionKeeper)
	if !ok {
		t.Fatal("naive-h3 does not implement IdleConnectionKeeper")
	}
	ifaceListener, ok := ob.(adapter.InterfaceUpdateListener)
	if !ok {
		t.Fatal("naive-h3 does not implement InterfaceUpdateListener")
	}

	dest := M.ParseSocksaddrHostPort("127.0.0.1", uint16(echoPort))

	// 1. Dial after startup's SetKeepIdleConnections(false) must succeed.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel1()
	conn1, err := ob.DialContext(ctx1, N.NetworkTCP, dest)
	if err != nil {
		t.Fatalf("initial H3 dial failed after SetKeepIdleConnections(false): %v", err)
	}
	assertEchoRoundTrip(t, conn1, []byte("naive-h3-before-idle-cleanup"))

	// 2. CloseIdleConnections while conn1 is active must NOT disrupt conn1.
	keeper.CloseIdleConnections()
	assertEchoRoundTrip(t, conn1, []byte("naive-h3-during-active-stream"))
	_ = conn1.Close()

	// 3. Explicit CloseIdleConnections when idle, then re-dial must succeed (no ErrTransportClosed).
	keeper.CloseIdleConnections()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	conn2, err := ob.DialContext(ctx2, N.NetworkTCP, dest)
	if err != nil {
		t.Fatalf("second H3 dial after CloseIdleConnections failed: %v", err)
	}
	assertEchoRoundTrip(t, conn2, []byte("naive-h3-after-idle-cleanup"))
	_ = conn2.Close()

	// 4. InterfaceUpdated must swap in a fresh live H3 transport so subsequent dials succeed.
	ifaceListener.InterfaceUpdated(context.Background())
	ctx3, cancel3 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel3()
	conn3, err := ob.DialContext(ctx3, N.NetworkTCP, dest)
	if err != nil {
		t.Fatalf("third H3 dial after InterfaceUpdated failed: %v", err)
	}
	assertEchoRoundTrip(t, conn3, []byte("naive-h3-after-interface-update"))
	_ = conn3.Close()
}
