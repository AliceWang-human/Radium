//go:build with_quic

package juicityoutbound_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/hacrubin/hacbox/core-shared/juicityoutbound"
	"github.com/hacrubin/hacbox/core-shared/outboundgroup"
	"github.com/sagernet/quic-go"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/pause"
)

func generateCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "juicity.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"juicity.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pin := hex.EncodeToString(juicityoutbound.GenerateCertChainHash([][]byte{der}))
	return tlsCert, pin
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

func readSocks5Addr(r io.Reader) ([]byte, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return nil, err
	}
	switch atyp[0] {
	case 1:
		buf := make([]byte, 7)
		buf[0] = 1
		_, err := io.ReadFull(r, buf[1:])
		return buf, err
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return nil, err
		}
		buf := make([]byte, 2+int(l[0])+2)
		buf[0] = 3
		buf[1] = l[0]
		_, err := io.ReadFull(r, buf[2:])
		return buf, err
	case 4:
		buf := make([]byte, 19)
		buf[0] = 4
		_, err := io.ReadFull(r, buf[1:])
		return buf, err
	default:
		return nil, io.ErrUnexpectedEOF
	}
}

func TestJuicityOutboundTCPUDPAndCertPinning(t *testing.T) {
	tlsCert, pinHex := generateCert(t)
	userUUID := uuid.Must(uuid.NewV4())
	password := "juicity-test-password"

	udpLn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpLn.Close()
	tr := &quic.Transport{Conn: udpLn}
	defer tr.Close()
	ln, err := tr.Listen(&tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		NextProtos:   []string{"h3"},
	}, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			qConn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func(qc *quic.Conn) {
				defer qc.CloseWithError(0, "")
				uni, err := qc.AcceptUniStream(context.Background())
				if err != nil {
					return
				}
				var auth [50]byte
				if _, err := io.ReadFull(uni, auth[:]); err != nil {
					return
				}
				tlsState := qc.ConnectionState().TLS
				expectedToken, err := tlsState.ExportKeyingMaterial(string(userUUID[:]), []byte(password), 32)
				if err != nil || auth[0] != 0x00 || auth[1] != 0x00 || !bytes.Equal(auth[2:18], userUUID[:]) || !bytes.Equal(auth[18:50], expectedToken) {
					_ = qc.CloseWithError(1, "unauthorized")
					return
				}
				for {
					st, err := qc.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func(s *quic.Stream) {
						defer s.Close()
						var netByte [1]byte
						if _, err := io.ReadFull(s, netByte[:]); err != nil {
							return
						}
						switch netByte[0] {
						case 0x01: // TCP
							addr, err := readSocks5Addr(s)
							if err != nil {
								return
							}
							if binary.BigEndian.Uint16(addr[len(addr)-2:]) == 25 {
								if _, err := s.Write([]byte("ready")); err != nil {
									return
								}
							}
							_, _ = io.Copy(s, s)
						case 0x03: // UDP
							if _, err := readSocks5Addr(s); err != nil {
								return
							}
							for {
								addrBytes, err := readSocks5Addr(s)
								if err != nil {
									return
								}
								var l [2]byte
								if _, err := io.ReadFull(s, l[:]); err != nil {
									return
								}
								data := make([]byte, binary.BigEndian.Uint16(l[:]))
								if _, err := io.ReadFull(s, data); err != nil {
									return
								}
								out := make([]byte, len(addrBytes)+2+len(data))
								copy(out, addrBytes)
								binary.BigEndian.PutUint16(out[len(addrBytes):len(addrBytes)+2], uint16(len(data)))
								copy(out[len(addrBytes)+2:], data)
								if _, err := s.Write(out); err != nil {
									return
								}
							}
						}
					}(st)
				}
			}(qConn)
		}
	}()

	port := udpLn.LocalAddr().(*net.UDPAddr).Port
	wrongPin := hex.EncodeToString(make([]byte, 32))

	clientBox := newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"outbounds": []any{
			map[string]any{
				"type":                    "juicity",
				"tag":                     "juicity-ok",
				"server":                  "127.0.0.1",
				"server_port":             port,
				"uuid":                    userUUID.String(),
				"password":                password,
				"congestion_control":      "bbr",
				"pinned_certchain_sha256": pinHex,
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "juicity.example",
				},
			},
			map[string]any{
				"type":                    "juicity",
				"tag":                     "juicity-bad-pin",
				"server":                  "127.0.0.1",
				"server_port":             port,
				"uuid":                    userUUID.String(),
				"password":                password,
				"pinned_certchain_sha256": wrongPin,
				"tls": map[string]any{
					"enabled":     true,
					"server_name": "juicity.example",
				},
			},
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	out, ok := clientBox.Outbound().Outbound("juicity-ok")
	if !ok {
		t.Fatal("missing juicity-ok")
	}

	first, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 25))
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	_ = first.SetReadDeadline(time.Now().Add(2 * time.Second))
	var greeting [5]byte
	if _, err = io.ReadFull(first, greeting[:]); err != nil || string(greeting[:]) != "ready" {
		t.Fatal("server-first greeting", err)
	}
	_ = first.Close()

	// 1. TCP echo
	conn, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 443))
	if err != nil {
		t.Fatalf("DialContext TCP: %v", err)
	}
	msg := []byte("hello-juicity-tcp-bbr-pinned")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write TCP: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull TCP: %v", err)
	}
	_ = conn.Close()
	if !bytes.Equal(got, msg) {
		t.Fatalf("TCP mismatch: got %q want %q", got, msg)
	}

	// 2. UDP echo
	pc, err := out.ListenPacket(ctx, M.ParseSocksaddrHostPort("1.1.1.1", 53))
	if err != nil {
		t.Fatalf("ListenPacket UDP: %v", err)
	}
	defer pc.Close()
	udpMsg := []byte("hello-juicity-udp")
	if _, err := pc.WriteTo(udpMsg, &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}); err != nil {
		t.Fatalf("WriteTo UDP: %v", err)
	}
	rbuf := make([]byte, 512)
	n, src, err := pc.ReadFrom(rbuf)
	if err != nil {
		t.Fatalf("ReadFrom UDP: %v", err)
	}
	if !bytes.Equal(rbuf[:n], udpMsg) {
		t.Fatalf("UDP mismatch: got %q want %q", rbuf[:n], udpMsg)
	}
	if src.String() != "1.1.1.1:53" {
		t.Fatalf("UDP src mismatch: got %q want 1.1.1.1:53", src.String())
	}

	// 3. Wrong pinned certificate hash must fail TLS verification.
	badOut, _ := clientBox.Outbound().Outbound("juicity-bad-pin")
	if c, err := badOut.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 80)); err == nil {
		_ = c.Close()
		t.Fatal("expected wrong pinned_certchain_sha256 to fail, but succeeded")
	}

	// 4. Canceling a new stream open request must NOT close the shared QUIC session or break existing streams!
	conn1, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 443))
	if err != nil {
		t.Fatalf("DialContext TCP conn1: %v", err)
	}
	defer conn1.Close()
	ping1 := []byte("before-cancel-ping")
	if _, err := conn1.Write(ping1); err != nil {
		t.Fatalf("Write conn1 before cancel: %v", err)
	}
	resp1 := make([]byte, len(ping1))
	if _, err := io.ReadFull(conn1, resp1); err != nil {
		t.Fatalf("ReadFull conn1 before cancel: %v", err)
	}
	if !bytes.Equal(resp1, ping1) {
		t.Fatalf("conn1 before cancel mismatch: got %q want %q", resp1, ping1)
	}

	canceledCtx, cancelNow := context.WithCancel(ctx)
	cancelNow()
	if c, err := out.DialContext(canceledCtx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 443)); err == nil {
		_ = c.Close()
		t.Fatal("expected canceled DialContext to fail")
	} else if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Sibling stream conn1 MUST still be healthy on the same QUIC session.
	ping2 := []byte("after-cancel-still-alive")
	if _, err := conn1.Write(ping2); err != nil {
		t.Fatalf("Write conn1 after sibling cancel failed (session was torn down!): %v", err)
	}
	resp2 := make([]byte, len(ping2))
	if _, err := io.ReadFull(conn1, resp2); err != nil {
		t.Fatalf("ReadFull conn1 after sibling cancel failed (session was torn down!): %v", err)
	}
	if !bytes.Equal(resp2, ping2) {
		t.Fatalf("conn1 after cancel mismatch: got %q want %q", resp2, ping2)
	}
}
