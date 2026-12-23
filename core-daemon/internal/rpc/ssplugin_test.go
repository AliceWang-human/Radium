//go:build with_utls

package rpc

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
	"github.com/hacrubin/hacbox/core-shared/topology"
	restls "github.com/metacubex/restls-client-go"
	shadowtls "github.com/sagernet/sing-shadowtls"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/smux"
)

// All traffic stays on loopback. Each plugin server passes the recovered
// stream to a real Shadowsocks inbound, which must then reach the HTTP target.
type ssTestRelay struct {
	port int
	hits atomic.Int32
}

func (r *ssTestRelay) NewConnectionEx(ctx context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	defer conn.Close()
	upstream, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", r.port))
	if err != nil {
		return
	}
	defer upstream.Close()
	_ = upstream.SetDeadline(time.Now().Add(6 * time.Second))
	r.hits.Add(1)
	go func() {
		_, _ = io.Copy(upstream, conn)
		upstream.Close()
	}()
	_, _ = io.Copy(conn, upstream)
}

func (r *ssTestRelay) serve(t *testing.T, accept func(context.Context, net.Conn) error) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ctx := t.Context()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = conn.SetDeadline(time.Now().Add(7 * time.Second))
				if err := accept(ctx, conn); err != nil {
					conn.Close()
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func (r *ssTestRelay) gost(t *testing.T, mux, secure bool) (int, string) {
	t.Helper()
	ws := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Host != "cdn.example.org" || req.URL.RequestURI() != "/ws?key=a=b" || req.Header.Get("X-Test") != "header;a=b" {
			http.Error(w, "incorrect websocket handshake", http.StatusBadRequest)
			return
		}
		raw, err := websocket.Accept(w, req, nil)
		if err != nil {
			return
		}
		defer raw.CloseNow()
		conn := websocket.NetConn(req.Context(), raw, websocket.MessageBinary)
		if mux {
			session, err := smux.Server(conn, nil)
			if err != nil {
				return
			}
			defer session.Close()
			stream, err := session.AcceptStream()
			if err != nil {
				return
			}
			conn = stream
		}
		r.NewConnectionEx(req.Context(), conn, M.Socksaddr{}, M.Socksaddr{}, nil)
	}))
	ws.Config.ErrorLog = log.New(io.Discard, "", 0)
	var pin string
	if secure {
		ws.StartTLS()
		pin = fmt.Sprintf(", fingerprint: '%x'", sha256.Sum256(ws.Certificate().Raw))
	} else {
		ws.Start()
	}
	t.Cleanup(ws.Close)
	return ws.Listener.Addr().(*net.TCPAddr).Port, pin
}

func (r *ssTestRelay) tlsPlugin(t *testing.T, plugin string, version int) (int, string) {
	t.Helper()
	target := httptest.NewUnstartedServer(http.NotFoundHandler())
	target.Config.ErrorLog = log.New(io.Discard, "", 0)
	tlsVersion := uint16(tls.VersionTLS13)
	if (plugin == "shadow-tls" && version < 3) || version == 12 {
		tlsVersion = tls.VersionTLS12
	}
	target.TLS = &tls.Config{MinVersion: tlsVersion, MaxVersion: tlsVersion}
	target.StartTLS()
	t.Cleanup(target.Close)
	addr := target.Listener.Addr()
	pin := fmt.Sprintf(", fingerprint: '%x'", sha256.Sum256(target.Certificate().Raw))
	const password = "separate;a=b"
	if plugin == "restls" {
		cfg := &restls.RestlsServerConfig{ServerHostname: addr.String(), Password: password}
		return r.serve(t, func(ctx context.Context, conn net.Conn) error {
			stream, err := restls.RestlsServer(ctx, conn, cfg)
			if err == nil {
				r.NewConnectionEx(ctx, stream, M.Socksaddr{}, M.Socksaddr{}, nil)
			}
			return err
		}), pin
	}
	svc, err := shadowtls.NewService(shadowtls.ServiceConfig{
		Version: version, Password: password,
		Users:     []shadowtls.User{{Name: "test", Password: password}},
		Handshake: shadowtls.HandshakeConfig{Server: M.SocksaddrFromNet(addr), Dialer: N.SystemDialer},
		Handler:   r, Logger: logger.NOP(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return r.serve(t, func(ctx context.Context, conn net.Conn) error {
		return svc.NewConnection(ctx, conn, M.SocksaddrFromNet(conn.RemoteAddr()), M.SocksaddrFromNet(addr), nil)
	}), pin
}

func TestSubscriptionCompatibilityStreamPlugins(t *testing.T) {
	s := newTestRPCServer(t)
	relay := ssTestRelay{port: s.store.Settings().MixedPort}
	server := engine.New(t.TempDir(), t.TempDir())
	cfg := fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[{"type":"shadowsocks","listen":"127.0.0.1","listen_port":%d,"method":"aes-128-gcm","password":"sample","network":"tcp"}],"outbounds":[{"type":"direct","tag":"direct"}]}`, relay.port)
	if err := server.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	var served atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		served.Add(1)
		time.Sleep(5 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	if _, err := s.store.UpdateSettings(func(settings *model.AppSettings) { settings.UrlTestUrl = target.URL }); err != nil {
		t.Fatal(err)
	}

	var yaml strings.Builder
	yaml.WriteString("proxies:\n")
	add := func(name, plugin string, port int, opts string) {
		fmt.Fprintf(&yaml, "  - {name: %s, type: ss, server: 127.0.0.1, port: %d, cipher: aes-128-gcm, password: sample, plugin: %s, plugin-opts: {host: cdn.example.org%s}}\n", name, port, plugin, opts)
	}
	// A wrong explicit pin must fail even if the subscription also skips PKI.
	wrongPin := ", skip-cert-verify: true, fingerprint: '" + strings.Repeat("01", 32) + "'"
	for _, version := range []int{1, 2, 3} {
		port, pin := relay.tlsPlugin(t, "shadow-tls", version)
		opts := ", password: 'separate;a=b'" + pin
		if version != 2 {
			opts += fmt.Sprintf(", version: %d", version)
		}
		add(fmt.Sprintf("shadow-%d", version), "shadow-tls", port, opts)
		if version == 1 {
			add("shadow-v1-chrome", "shadow-tls", port, opts+", client-fingerprint: chrome")
		}
		if version == 3 {
			add("shadow-chrome", "shadow-tls", port, opts+", client-fingerprint: chrome")
			add("bad-shadow-pin", "shadow-tls", port, strings.Replace(opts, pin, wrongPin, 1))
		}
	}
	for _, mux := range []bool{true, false} {
		port, pin := relay.gost(t, mux, mux)
		opts := ", mode: websocket, path: '/ws?key=a=b', headers: {X-Test: 'header;a=b'}" + pin
		if mux {
			opts += ", tls: true"
			add("bad-gost-pin", "gost-plugin", port, strings.Replace(opts, pin, wrongPin, 1))
		} else {
			opts += ", mux: false"
		}
		add(fmt.Sprintf("gost-%t", mux), "gost-plugin", port, opts)
	}
	for _, version := range []int{12, 13} {
		port, pin := relay.tlsPlugin(t, "restls", version)
		opts := fmt.Sprintf(", password: 'separate;a=b', version-hint: tls%d, restls-script: '300?100<1,400~100'", version) + pin
		add(fmt.Sprintf("restls-%d", version), "restls", port, opts)
		if version == 13 {
			add("bad-restls-pin", "restls", port, strings.Replace(opts, pin, wrongPin, 1))
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, yaml.String()) }))
	defer srv.Close()
	if _, err := s.importSubscriptionURLWithOptions(srv.URL, "fixture", "NODES_ONLY", "", false, 24); err != nil {
		t.Fatal(err)
	}
	profiles := s.store.Profiles()
	if len(profiles) != 12 {
		t.Fatalf("got %d profiles", len(profiles))
	}
	ids := make([]int64, len(profiles))
	for i, p := range profiles {
		ids[i] = p.ID
	}
	resp, err := s.runUrlTestBatch(ids)
	if err != nil {
		t.Fatal(err)
	}
	results := resp.(map[string]any)["results"].(map[int64]int)
	for _, p := range profiles {
		want := !strings.HasPrefix(p.Name, "bad-")
		if latency, ok := results[p.ID]; !ok || (latency > 0) != want {
			t.Errorf("%s latency=%d reported=%t, want reachable=%t", p.Name, latency, ok, want)
		}
	}
	if served.Load() < 9 || relay.hits.Load() < 9 {
		t.Errorf("plugin handshakes=%d target hits=%d", relay.hits.Load(), served.Load())
	}
}

func TestSubscriptionCompatibilityPluginUDP(t *testing.T) {
	// Native SS datagrams go directly to the server's UDP port. With UoT
	// enabled the same packets must cross the plugin stream exactly once.
	target, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := target.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = target.WriteTo(buf[:n], addr)
		}
	}()
	relay := ssTestRelay{port: newTestRPCServer(t).store.Settings().MixedPort}
	server := engine.New(t.TempDir(), t.TempDir())
	cfg := fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[{"type":"shadowsocks","listen":"127.0.0.1","listen_port":%d,"method":"aes-128-gcm","password":"sample"}],"outbounds":[{"type":"direct","tag":"direct"}]}`, relay.port)
	if err := server.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	pluginPort, _ := relay.gost(t, false, false)
	for version, opts := range []string{"", ", udp-over-tcp: true, smux: {enabled: true}", ", udp-over-tcp: true, udp-over-tcp-version: 2"} {
		t.Run(fmt.Sprintf("uot-%d", version), func(t *testing.T) {
			before := relay.hits.Load()
			port := pluginPort
			if version == 0 {
				port = relay.port
			}
			yaml := fmt.Sprintf(`proxies:
  - {name: Edge, type: ss, server: 127.0.0.1, port: %d, cipher: aes-128-gcm, password: sample, udp: true, plugin: gost-plugin, plugin-opts: {mode: websocket, host: cdn.example.org, mux: false, path: '/ws?key=a=b', headers: {X-Test: 'header;a=b'}}%s}
`, port, opts)
			nodes := parser.ParseSubscriptionContentWithOptions(yaml, true)
			if len(nodes) != 1 || nodes[0].Config.SsUotVersion != version {
				t.Fatal("incorrect UoT mapping")
			}
			c := nodes[0].Config.TopologyConfig()
			if version == 1 && !c.MuxEnabled {
				t.Fatal("fixture lost the simultaneous smux option")
			}
			if err := topology.CompatibilityError(c); err != nil {
				t.Fatal(err)
			}
			ob := topology.BuildProxyOutbound(c, c.Protocol, "proxy", "", "", "")
			raw, err := json.Marshal(map[string]any{"outbounds": []any{ob}})
			if err != nil {
				t.Fatal(err)
			}
			client := engine.New(t.TempDir(), t.TempDir())
			if err := client.Start(string(raw)); err != nil {
				t.Fatal(err)
			}
			defer client.Stop()
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			conn, err := client.DialerForTag("proxy").DialContext(ctx, "udp", M.SocksaddrFromNet(target.LocalAddr()))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := conn.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			var buf [64]byte
			if n, err := conn.Read(buf[:]); err != nil || string(buf[:n]) != "ping" {
				t.Fatalf("UDP echo failed: %v", err)
			}
			want := int32(0)
			if version > 0 {
				want = 1
			}
			if got := relay.hits.Load() - before; got != want {
				t.Fatalf("plugin streams=%d want=%d", got, want)
			}
		})
	}
}
