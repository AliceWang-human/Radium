package ssplugin

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/sip003"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/ws"
)

func TestRejectInvalidPluginSettings(t *testing.T) {
	for _, tc := range []struct {
		name, options string
	}{
		{"shadow-tls", "host=cdn.example.org;version=4;password=private-value"},
		{"shadow-tls", "host=cdn.example.org;version=3"},
		{"shadow-tls", "host=cdn.example.org;password=sample;fingerprint=private-value"},
		{"shadow-tls", "host=cdn.example.org;password=sample;client-fingerprint=private-value"},
		{"restls", "host=cdn.example.org;password=sample;version-hint=tls10"},
		{"restls", "host=cdn.example.org;password=sample;restls-script=private-value"},
		{"restls", "host=cdn.example.org;password=sample;private-key=private-value"},
		{"gost-plugin", "host=cdn.example.org;mode=quic"},
		{"gost-plugin", "mode=websocket;headers=private-value"},
		{"gost-plugin", "mode=websocket;tls=private-value"},
		{"gost-plugin", "mode=websocket;path=/%zz"},
		{"gost-plugin", `mode=websocket;headers={"X-Test":"private-value\\r\\n"}`},
	} {
		args, err := sip003.ParsePluginOptions(tc.options)
		if err != nil {
			t.Fatal("invalid SIP003 fixture")
		}
		check := Validate(tc.name, args)
		_, build := sip003.CreatePlugin(context.Background(), tc.name, tc.options, nil, N.SystemDialer, M.ParseSocksaddr("127.0.0.1:1"))
		for _, err := range []error{check, build} {
			if err == nil || strings.Contains(err.Error(), "private-value") {
				t.Errorf("%s accepted invalid settings or returned sensitive data", tc.name)
			}
		}
	}
}

func TestPluginTLSOptions(t *testing.T) {
	for _, host := range []string{"[::1]", "[::1]:443", "::1"} {
		opts, err := parseTLS(sip003.Args{}, host)
		if err != nil || opts.host != "::1" {
			t.Fatalf("invalid IPv6 TLS server name for %s", host)
		}
	}
	certs := []*x509.Certificate{{DNSNames: []string{"cdn.example.org"}}}
	args := sip003.Args{"name-cert-verify": {"cdn.example.org"}, "skip-cert-verify": {"true"}}
	opts, err := parseTLS(args, "example.org")
	if err != nil || opts.verifier(context.Background())(certs) != nil {
		t.Fatal("explicit hostname verification should accept a matching name when PKI is skipped")
	}
	opts.verifyName = "other.example.org"
	if opts.verifier(context.Background())(certs) == nil {
		t.Fatal("skip-cert-verify must not bypass an explicit hostname")
	}
	opts.insecure = false
	opts.verifyName = "cdn.example.org"
	if opts.verifier(context.Background())(certs) == nil {
		t.Fatal("trusted certificate chain required by default")
	}
}

func TestGostDefaultOptions(t *testing.T) {
	opts, err := parseGost(sip003.Args{})
	if err != nil || !opts.mux || opts.tls || opts.endpoint.RequestURI() != "/" {
		t.Fatal("expected default WebSocket settings")
	}
}

// Cancel on delivery of the server's 101 response. The upgrade can still
// succeed on buffered bytes even though the cancellation hook owns the socket.
type cancelOnRead struct {
	net.Conn
	cancel context.CancelFunc
}

func (c *cancelOnRead) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.cancel()
	}
	return n, err
}

type pipeDialer struct {
	N.Dialer
	client net.Conn
}

func (d pipeDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return d.client, nil
}

func TestGostCancelDuringUpgrade(t *testing.T) {
	for _, mux := range []string{"false", "true"} {
		t.Run(mux, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			_ = server.SetDeadline(time.Now().Add(2 * time.Second))
			upgraded := make(chan error, 1)
			go func() {
				_, err := ws.Upgrade(server)
				upgraded <- err
				_, _ = io.Copy(io.Discard, server)
			}()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dialer := pipeDialer{client: &cancelOnRead{Conn: client, cancel: cancel}}
			plugin, err := sip003.CreatePlugin(ctx, "gost-plugin", "mux="+mux, nil, dialer, M.Socksaddr{})
			if err != nil {
				t.Fatal(err)
			}
			conn, err := plugin.DialContext(ctx)
			if err == nil || conn != nil || ctx.Err() == nil {
				t.Fatal("handed out a cancelled connection")
			}
			if err := <-upgraded; err != nil {
				t.Fatal(err)
			}
		})
	}
}
