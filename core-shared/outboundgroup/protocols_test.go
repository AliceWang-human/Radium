//go:build with_openvpn

package outboundgroup_test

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

func generateOpenVPNPKI(t *testing.T) (caPEM, srvCertPEM, srvKeyPEM, cliCertPEM, cliKeyPEM string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hacbox-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))

	signLeaf := func(serial int64, cn string, eku x509.ExtKeyUsage) (string, string) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			DNSNames:     []string{cn},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		kDER, _ := x509.MarshalECPrivateKey(k)
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER}))
	}

	srvCertPEM, srvKeyPEM = signLeaf(2, "ovpn-server.example", x509.ExtKeyUsageServerAuth)
	cliCertPEM, cliKeyPEM = signLeaf(3, "ovpn-client", x509.ExtKeyUsageClientAuth)
	return
}

func newOpenVPNBox(t *testing.T, doc map[string]any) *box.Box {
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

func TestOpenVPNEndpointClientServerLoopback(t *testing.T) {
	// Target TCP echo server behind openvpn-server.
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

	udpTmp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ovpnPort := udpTmp.LocalAddr().(*net.UDPAddr).Port
	_ = udpTmp.Close()

	caPEM, srvCertPEM, srvKeyPEM, cliCertPEM, cliKeyPEM := generateOpenVPNPKI(t)

	_ = newOpenVPNBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"endpoints": []any{
			map[string]any{
				"type":        "openvpn-server",
				"tag":         "ovpn-srv",
				"listen":      "127.0.0.1",
				"listen_port": ovpnPort,
				"network":     "udp",
				"address":     []string{"10.8.0.1/24"},
				"tls": map[string]any{
					"certificate":        []string{srvCertPEM},
					"key":                []string{srvKeyPEM},
					"client_certificate": []string{caPEM},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{
			"rules": []any{
				map[string]any{
					"ip_cidr":          []string{"198.51.100.10/32"},
					"action":           "route-options",
					"override_address": "127.0.0.1",
				},
			},
			"final": "direct",
		},
	})

	clientBox := newOpenVPNBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"endpoints": []any{
			map[string]any{
				"type":        "openvpn-client",
				"tag":         "ovpn-cli",
				"server":      "127.0.0.1",
				"server_port": ovpnPort,
				"network":     "udp",
				"tls": map[string]any{
					"certificate":        []string{caPEM},
					"client_certificate": []string{cliCertPEM},
					"client_key":         []string{cliKeyPEM},
					"server_name":        "ovpn-server.example",
				},
			},
		},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
		},
	})

	out, ok := clientBox.Outbound().Outbound("ovpn-cli")
	if !ok {
		t.Fatal("missing ovpn-cli endpoint in outbound manager")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var conn net.Conn
	var dialErr error
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		conn, dialErr = out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("198.51.100.10", uint16(echoPort)))
		if dialErr == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if dialErr != nil {
		t.Fatalf("DialContext via openvpn-client: %v", dialErr)
	}
	defer conn.Close()
	msg := []byte("hello-openvpn-pure-go-tunnel")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("mismatch: got %q want %q", got, msg)
	}
}
