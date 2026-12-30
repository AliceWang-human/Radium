package xhttp

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/xtls/xray-core/proxy/vless/encryption"
)

func TestVLESSEncryptionRoundTrip(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var server encryption.ServerInstance
	if err := server.Init([][]byte{key.Bytes()}, 0, 60, 60, ""); err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	for _, rtt := range []string{"1rtt", "0rtt"} {
		t.Run(rtt, func(t *testing.T) {
			client, err := newVLESSEncryption("mlkem768x25519plus.native." + rtt + "." + base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				deadline := time.Now().Add(5 * time.Second)
				result := make(chan error, 1)
				go func() {
					conn, err := listener.Accept()
					if err != nil {
						result <- err
						return
					}
					defer conn.Close()
					_ = conn.SetDeadline(deadline)
					peer, err := server.Handshake(conn, nil)
					if err == nil {
						var buf [4]byte
						if _, err = io.ReadFull(peer, buf[:]); err == nil {
							_, err = peer.Write(buf[:])
						}
					}
					result <- err
				}()
				raw, err := net.DialTimeout("tcp", listener.Addr().String(), time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer raw.Close()
				_ = raw.SetDeadline(deadline)
				conn, err := client.Handshake(raw)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Write([]byte("echo")); err != nil {
					t.Fatal(err)
				}
				var response [4]byte
				if _, err := io.ReadFull(conn, response[:]); err != nil || string(response[:]) != "echo" {
					t.Fatalf("encrypted response: %q, %v", response, err)
				}
				if err := <-result; err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestVLESSEncryptionRejectsInvalidKeys(t *testing.T) {
	for _, raw := range []string{"unknown", "mlkem768x25519plus.native.0rtt.invalid", "mlkem768x25519plus.native.2rtt.bad"} {
		if _, err := newVLESSEncryption(raw); err == nil {
			t.Fatal("invalid encryption fell back to plaintext")
		}
	}
	if client, err := newVLESSEncryption("none"); client != nil || err != nil {
		t.Fatal("plain VLESS must keep its original transport")
	}
}

func TestDownloadSettingsAndXmux(t *testing.T) {
	var opts Options
	opts.Extra = json.RawMessage(`{"xmux":{"maxConcurrency":1,"cMaxReuseTimes":2},"downloadSettings":{"address":"127.0.0.1","port":8081,"network":"xhttp","xhttpSettings":{"path":"/down","host":"down.example"}}}`)
	c, err := NewClient(context.Background(), nil, M.ParseSocksaddr("127.0.0.1:8080"), opts, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.download == nil || c.download.serverAddr.Port != 8081 || c.download.baseURL.Host != "down.example" || c.download.baseURL.Path != "/down/" {
		t.Fatal("download settings did not create an independent client")
	}
	acquire := func() *clientTransport {
		tr, err := c.acquireTransport()
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	a, b := acquire(), acquire()
	if a == b {
		t.Fatal("maxConcurrency ignored")
	}
	a.release(false)
	if acquire() != a {
		t.Fatal("expected reuse of idle transport")
	}
	a.release(false)
	next := acquire()
	if next == a || next == b {
		t.Fatal("exhausted or occupied transport reused")
	}
	b.release(false)
	next.release(false)
	c.Reset()
	if len(c.pool) > 0 || len(c.download.pool) > 0 {
		t.Fatal("network change left old transports in the pool")
	}
}

func TestInvalidDownloadSettings(t *testing.T) {
	for _, raw := range []string{
		`{"xmux":{"maxConnections":2,"maxConcurrency":1}}`,
		`{"xmux":{"maxConcurrency":"bad"}}`,
		`{"mode":"stream-one","downloadSettings":{"port":443}}`,
		`{"downloadSettings":{"network":"grpc"}}`,
	} {
		_, err := NewClient(context.Background(), nil, M.ParseSocksaddr("127.0.0.1:8080"), Options{Extra: json.RawMessage(raw)}, nil, false)
		if err == nil {
			t.Errorf("invalid XHTTP options accepted: %s", raw)
		}
	}
}

func TestDownloadSettingsHeadersAndNegativePadding(t *testing.T) {
	// Xray single-string headers and sing-box array headers must both unmarshal inside downloadSettings.xhttpSettings and top-level extra.
	var opts Options
	opts.Extra = json.RawMessage(`{
		"xPaddingBytes": "-1",
		"headers": {"X-Up": ["u1", "u2"], "User-Agent": "up-agent"},
		"downloadSettings": {
			"address": "127.0.0.1",
			"port": 8082,
			"network": "xhttp",
			"xhttpSettings": {
				"path": "/dl",
				"headers": {"User-Agent": "dl-agent", "X-Multi": ["a", "b"]}
			}
		}
	}`)
	c, err := NewClient(context.Background(), nil, M.ParseSocksaddr("127.0.0.1:8080"), opts, nil, false)
	if err != nil {
		t.Fatalf("NewClient with string/array headers and -1 padding failed: %v", err)
	}
	defer c.Close()
	if got := c.options.XPaddingBytes; got == nil || got.From != -1 || got.To != -1 {
		t.Fatalf("expected XPaddingBytes=-1, got %+v", got)
	}
	if len(c.options.Headers["X-Up"]) != 2 || c.options.Headers["User-Agent"][0] != "up-agent" {
		t.Fatalf("uplink headers mismatch: %+v", c.options.Headers)
	}
	if c.download == nil {
		t.Fatal("missing download client")
	}
	if dlHdrs := c.download.options.Headers; len(dlHdrs["User-Agent"]) != 1 || dlHdrs["User-Agent"][0] != "dl-agent" || len(dlHdrs["X-Multi"]) != 2 {
		t.Fatalf("download headers mismatch: %+v", dlHdrs)
	}
}

func TestExhaustedXmuxTransportShutsDownOnRelease(t *testing.T) {
	var opts Options
	opts.Extra = json.RawMessage(`{"xmux":{"cMaxReuseTimes":1}}`)
	c, err := NewClient(context.Background(), nil, M.ParseSocksaddr("127.0.0.1:8080"), opts, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	tr, err := c.acquireTransport()
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	origCloseAll := tr.closeAll
	tr.closeAll = func() error {
		closed = true
		if origCloseAll != nil {
			return origCloseAll()
		}
		return nil
	}
	tr.release(false)
	if !closed {
		t.Fatal("exhausted transport did not shut down immediately upon final release")
	}
}

func TestXMUXRetiredTransportNotAcquiredConcurrently(t *testing.T) {
	prev := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prev)
	for iter := range 20 {
		var shutdown atomic.Bool
		first := &clientTransport{
			maxRequests:   1,
			activeStreams: 1,
			closeAll:      func() error { shutdown.Store(true); return nil },
		}
		second := &clientTransport{maxStreams: 1, activeStreams: 1}
		c := &Client{
			pool:           []*clientTransport{first, second},
			maxConnections: 1,
			newTransport:   func() (*clientTransport, error) { return &clientTransport{}, nil },
		}
		second.mu.Lock()
		result := make(chan *clientTransport, 1)
		go func() {
			tr, _ := c.acquireTransport()
			result <- tr
		}()
		deadline := time.Now().Add(time.Second)
		for c.trMu.TryLock() {
			c.trMu.Unlock()
			if time.Now().After(deadline) {
				second.mu.Unlock()
				t.Fatalf("iter %d: acquire didn't start", iter)
			}
			runtime.Gosched()
		}
		runtime.Gosched()
		first.mu.Lock()
		first.requests++
		first.mu.Unlock()
		first.release(false)
		second.mu.Unlock()
		tr := <-result
		if tr == first || (tr == nil) {
			t.Fatalf("iter %d: pool returned shut-down or nil transport (tr==first:%v shutdown:%v)", iter, tr == first, shutdown.Load())
		}
	}
}

func TestOptionLimitsBeforeClientCreation(t *testing.T) {
	huge := &IntRange{From: 1, To: 1 << 30}
	invalid := []Options{
		{XPaddingBytes: huge}, {ScMaxEachPostBytes: huge}, {ScMinPostsInterval: huge},
		{XPaddingBytes: &IntRange{From: 4, To: 2}},
		{Extra: []byte(`{"xPaddingBytes":"1-99999999"}`)},
		{Extra: []byte(`{"scMaxEachPostBytes":"4-2"}`)},
	}
	for _, options := range invalid {
		if err := options.ApplyExtra(); err == nil {
			t.Errorf("accepted invalid range: %+v", options)
		}
	}
	for _, padding := range []int{-1, 0, 1, maxPaddingBytes} {
		o := Options{XPaddingBytes: &IntRange{padding, padding}, ScMaxEachPostBytes: &IntRange{1, maxPostBytes}}
		if err := o.ApplyExtra(); err != nil {
			t.Error(err)
		}
	}
}
func TestPacketAddrRejectsDomainsOnBothUDPPaths(t *testing.T) {
	h := &vmessXHTTPDialer{packetAddr: true}
	dst := M.ParseSocksaddr("example.invalid:53")
	if _, err := h.ListenPacket(t.Context(), dst); err == nil {
		t.Error("packetaddr listen accepted domain")
	}
	if _, err := h.DialContext(t.Context(), "udp", dst); err == nil {
		t.Error("packetaddr dial accepted domain")
	}
}
