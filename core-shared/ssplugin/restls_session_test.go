package ssplugin

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	restls "github.com/metacubex/restls-client-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/sip003"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type fixtureTrust struct {
	adapter.CertificateStore
	roots *x509.CertPool
}

func (s fixtureTrust) Pool() *x509.CertPool { return s.roots }

// Use the plugin entry and a real peer. Neither the TLS host name nor any
// imported endpoint is resolved: all connections terminate on loopback.
func TestRestlsPluginDuplexReconnect(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(version)+"/fixed", func(t *testing.T) { testRestlsTransfer(t, version, "1500") })
		t.Run(tls.VersionName(version)+"/default", func(t *testing.T) { testRestlsTransfer(t, version, "") })
	}
}
func testRestlsTransfer(t *testing.T, version uint16, script string) {
	target := httptest.NewUnstartedServer(nil)
	target.TLS = &tls.Config{MinVersion: version, MaxVersion: version}
	target.StartTLS()
	defer target.Close()
	roots := x509.NewCertPool()
	roots.AddCert(target.Certificate())
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ctx = service.ContextWith[adapter.CertificateStore](ctx, fixtureTrust{roots: roots})
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	name := target.Certificate().DNSNames[0]
	hint := "tls13"
	if version == tls.VersionTLS12 {
		hint = "tls12"
	}
	client, err := sip003.CreatePlugin(ctx, "restls", "host="+name+";password=local-fixture;restls-script="+script+";version-hint="+hint, nil, N.SystemDialer, M.ParseSocksaddr(listener.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	peer := &restls.RestlsServerConfig{
		ServerHostname: name, Password: "local-fixture", RestlsScript: script,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp4", target.Listener.Addr().String())
		},
	}
	// Re-use the plugin after each transport closes, never its stream.
	for session := 0; session < 3; session++ {
		received := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			raw, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			defer raw.Close()
			raw.SetDeadline(time.Now().Add(5 * time.Second))
			c, err := restls.RestlsServer(ctx, raw, peer)
			if err == nil {
				defer c.Close()
				// The upper protocol writes its destination first.
				var address [6]byte
				if _, err = io.ReadFull(c, address[:]); err == nil {
					// With the peer's default scheduling, finish the initial
					// request before starting two concurrent bulk writers.
					if script == "" {
						if _, err = c.Write([]byte("ready")); err != nil {
							done <- err
							return
						}
					}
					close(received)
					err = transferBothWays(c, byte(session+8), byte(session))
				}
			}
			done <- err
		}()
		c, err := client.DialContext(ctx)
		if err != nil {
			t.Fatalf("dial round %d: %v", session, err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err = c.Write([]byte{127, 0, 0, 1, 1, 187}); err == nil {
			select {
			case <-received:
				if script == "" {
					if _, err = io.ReadFull(c, make([]byte, 5)); err != nil {
						t.Fatal(err)
					}
				}
				err = transferBothWays(c, byte(session), byte(session+8))
			case err := <-done:
				_ = c.Close()
				t.Fatalf("peer readiness: %v", err)
			case <-ctx.Done():
				_ = c.Close()
				t.Fatal("peer readiness timed out")
			}
		}
		if err != nil {
			c.Close()
		}
		peerErr := <-done
		c.Close()
		if err != nil || peerErr != nil {
			t.Fatalf("round %d: client %v, peer %v", session, err, peerErr)
		}
	}
}

func transferBothWays(c net.Conn, send, want byte) error {
	const records = 40
	const size = 1307
	wrote := make(chan error, 1)
	go func() {
		for n := 0; n < records; n++ {
			if _, err := io.Copy(c, bytes.NewReader(bytes.Repeat([]byte{send, byte(n)}, size))); err != nil {
				wrote <- err
				return
			}
		}
		wrote <- nil
	}()
	buf := make([]byte, 2*size)
	for n := 0; n < records; n++ {
		if _, err := io.ReadFull(c, buf); err != nil {
			return fmt.Errorf("read at %d: %w", n, err)
		}
		if !bytes.Equal(buf, bytes.Repeat([]byte{want, byte(n)}, size)) {
			return fmt.Errorf("mismatched record %d", n)
		}
	}
	return <-wrote
}
