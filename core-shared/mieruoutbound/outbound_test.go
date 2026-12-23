package mieruoutbound_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"

	mierucommon "github.com/enfein/mieru/v3/apis/common"
	mierumodel "github.com/enfein/mieru/v3/apis/model"
	mieruserver "github.com/enfein/mieru/v3/apis/server"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/hacrubin/hacbox/core-shared/outboundgroup"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/pause"
	"google.golang.org/protobuf/proto"
)

func reservePort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		_ = pc.Close()
		return port
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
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

func startMieruEchoServer(t *testing.T, transport mierupb.TransportProtocol, port int, user, pass string) {
	t.Helper()
	srv := mieruserver.NewServer()
	err := srv.Store(&mieruserver.ServerConfig{
		Config: &mierupb.ServerConfig{
			PortBindings: []*mierupb.PortBinding{
				{
					Port:     proto.Int32(int32(port)),
					Protocol: transport.Enum(),
				},
			},
			Users: []*mierupb.User{
				{
					Name:     proto.String(user),
					Password: proto.String(pass),
				},
			},
			Mtu: proto.Int32(1400),
		},
	})
	if err != nil {
		t.Fatalf("mieru server Store: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("mieru server Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Stop() })

	go func() {
		for {
			conn, req, err := srv.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				resp := &mierumodel.Response{
					Reply:    0x00,
					BindAddr: mierumodel.AddrSpec{IP: net.IPv4zero, Port: 0},
				}
				if err := resp.WriteToSocks5(conn); err != nil {
					return
				}
				if req.Command == 3 { // SOCKS5 UDP ASSOCIATE
					pkt := mierucommon.NewUDPAssociateWrapper(
						mierucommon.NewPacketOverStreamTunnel(conn),
						mierucommon.UDPAssociateReadFromFQDN{},
					)
					buf := make([]byte, 4096)
					for {
						n, dst, err := pkt.ReadFrom(buf)
						if err != nil {
							return
						}
						if _, err := pkt.WriteTo(buf[:n], dst); err != nil {
							return
						}
					}
				}
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
}

func TestMieruOutboundTCPAndUDPTransports(t *testing.T) {
	for _, tc := range []struct {
		name      string
		transport string
		pbProto   mierupb.TransportProtocol
		netKind   string
	}{
		{"TCP", "TCP", mierupb.TransportProtocol_TCP, "tcp"},
		{"UDP", "UDP", mierupb.TransportProtocol_UDP, "udp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := reservePort(t, tc.netKind)
			startMieruEchoServer(t, tc.pbProto, port, "alice", "mieru-secret-password")

			clientBox := newTestBox(t, map[string]any{
				"log": map[string]any{"disabled": true},
				"outbounds": []any{
					map[string]any{
						"type":           "mieru",
						"tag":            "mieru-out",
						"server":         "127.0.0.1",
						"server_port":    port,
						"transport":      tc.transport,
						"username":       "alice",
						"password":       "mieru-secret-password",
						"multiplexing":   "MULTIPLEXING_LOW",
						"handshake_mode": "HANDSHAKE_STANDARD",
					},
				},
			})

			out, ok := clientBox.Outbound().Outbound("mieru-out")
			if !ok {
				t.Fatal("missing mieru-out")
			}

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			// 1. TCP tunnel echo through Mieru
			conn, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 443))
			if err != nil {
				t.Fatalf("DialContext TCP: %v", err)
			}
			payload := []byte("hello-mieru-tcp-" + tc.name)
			if _, err := conn.Write(payload); err != nil {
				t.Fatalf("Write TCP: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("ReadFull TCP: %v", err)
			}
			_ = conn.Close()
			if !bytes.Equal(got, payload) {
				t.Fatalf("TCP mismatch: got %q want %q", got, payload)
			}

			// 2. UDP tunnel echo through Mieru
			pc, err := out.ListenPacket(ctx, M.ParseSocksaddrHostPort("1.1.1.1", 53))
			if err != nil {
				t.Fatalf("ListenPacket UDP: %v", err)
			}
			defer pc.Close()
			_ = pc.SetDeadline(time.Now().Add(8 * time.Second))
			udpMsg := []byte("hello-mieru-udp-" + tc.name)
			if _, err := pc.WriteTo(udpMsg, &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}); err != nil {
				t.Fatalf("WriteTo UDP: %v", err)
			}
			rbuf := make([]byte, 512)
			n, _, err := pc.ReadFrom(rbuf)
			if err != nil {
				t.Fatalf("ReadFrom UDP: %v", err)
			}
			if !bytes.Equal(rbuf[:n], udpMsg) {
				t.Fatalf("UDP mismatch: got %q want %q", rbuf[:n], udpMsg)
			}
		})
	}
}

func TestMieruNoSystemDNSFallbackOnRouterFailure(t *testing.T) {
	dnsConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dnsConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := dnsConn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			idx := 12
			for idx < n && buf[idx] != 0 {
				idx += 1 + int(buf[idx])
			}
			if idx+5 > n {
				continue
			}
			resp := make([]byte, idx+5)
			copy(resp, buf[:idx+5])
			resp[2] = 0x80 | (buf[2] & 0x01)
			resp[3] = 0x82
			resp[6], resp[7], resp[8], resp[9], resp[10], resp[11] = 0, 0, 0, 0, 0, 0
			_, _ = dnsConn.WriteTo(resp, addr)
		}
	}()
	dnsPort := dnsConn.LocalAddr().(*net.UDPAddr).Port

	port := reservePort(t, "tcp")
	startMieruEchoServer(t, mierupb.TransportProtocol_TCP, port, "alice", "mieru-secret-password")

	clientBox := newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{
					"type":        "udp",
					"tag":         "dns-fail",
					"server":      "127.0.0.1",
					"server_port": dnsPort,
				},
			},
			"final": "dns-fail",
		},
		"outbounds": []any{
			map[string]any{
				"type":           "mieru",
				"tag":            "mieru-localhost",
				"server":         "localhost",
				"server_port":    port,
				"transport":      "TCP",
				"username":       "alice",
				"password":       "mieru-secret-password",
				"multiplexing":   "MULTIPLEXING_LOW",
				"handshake_mode": "HANDSHAKE_STANDARD",
			},
		},
	})

	out, ok := clientBox.Outbound().Outbound("mieru-localhost")
	if !ok {
		t.Fatal("missing mieru-localhost")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 443)); err == nil {
		_ = c.Close()
		t.Fatal("expected Mieru to fail when sing-box DNSRouter returns SERVFAIL instead of falling back to OS DNS")
	}
}

func TestMieruSocks5FrontProxyDialerTCPUDPAndFailClosed(t *testing.T) {
	// Start an authenticated local SOCKS5 front-proxy (supports both TCP CONNECT and UDP ASSOCIATE).
	socksPort := reservePort(t, "tcp")
	_ = newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []any{
			map[string]any{
				"type":        "socks",
				"tag":         "front-socks",
				"listen":      "127.0.0.1",
				"listen_port": socksPort,
				"users": []any{
					map[string]any{"username": "frontuser", "password": "frontpass"},
				},
			},
		},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
		},
	})

	tcpPort := reservePort(t, "tcp")
	startMieruEchoServer(t, mierupb.TransportProtocol_TCP, tcpPort, "alice", "mieru-secret-password")

	udpPort := reservePort(t, "udp")
	startMieruEchoServer(t, mierupb.TransportProtocol_UDP, udpPort, "alice", "mieru-secret-password")

	clientBox := newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"outbounds": []any{
			map[string]any{
				"type":           "mieru",
				"tag":            "mieru-tcp-via-socks",
				"server":         "127.0.0.1",
				"server_port":    tcpPort,
				"transport":      "TCP",
				"username":       "alice",
				"password":       "mieru-secret-password",
				"multiplexing":   "MULTIPLEXING_LOW",
				"handshake_mode": "HANDSHAKE_STANDARD",
				"dialer": map[string]any{
					"protocol": "socks5",
					"host":     "127.0.0.1",
					"port":     socksPort,
					"username": "frontuser",
					"password": "frontpass",
				},
			},
			map[string]any{
				"type":           "mieru",
				"tag":            "mieru-tcp-bad-socks-auth",
				"server":         "127.0.0.1",
				"server_port":    tcpPort,
				"transport":      "TCP",
				"username":       "alice",
				"password":       "mieru-secret-password",
				"multiplexing":   "MULTIPLEXING_LOW",
				"handshake_mode": "HANDSHAKE_STANDARD",
				"dialer": map[string]any{
					"protocol": "socks5",
					"host":     "127.0.0.1",
					"port":     socksPort,
					"username": "frontuser",
					"password": "wrong-password",
				},
			},
			map[string]any{
				"type":           "mieru",
				"tag":            "mieru-udp-via-socks-assoc",
				"server":         "127.0.0.1",
				"server_port":    udpPort,
				"transport":      "UDP",
				"username":       "alice",
				"password":       "mieru-secret-password",
				"multiplexing":   "MULTIPLEXING_LOW",
				"handshake_mode": "HANDSHAKE_STANDARD",
				"dialer": map[string]any{
					"protocol":             "socks5",
					"host":                 "127.0.0.1",
					"port":                 socksPort,
					"socks5_udp_associate": true,
					"username":             "frontuser",
					"password":             "frontpass",
				},
			},
			map[string]any{
				"type":           "mieru",
				"tag":            "mieru-udp-no-assoc",
				"server":         "127.0.0.1",
				"server_port":    udpPort,
				"transport":      "UDP",
				"username":       "alice",
				"password":       "mieru-secret-password",
				"multiplexing":   "MULTIPLEXING_LOW",
				"handshake_mode": "HANDSHAKE_STANDARD",
				"dialer": map[string]any{
					"protocol":             "socks5",
					"host":                 "127.0.0.1",
					"port":                 socksPort,
					"socks5_udp_associate": false,
					"username":             "frontuser",
					"password":             "frontpass",
				},
			},
		},
	})

	// 1. Mieru TCP through authenticated SOCKS5 front-proxy succeeds.
	t.Run("tcp-via-socks5", func(t *testing.T) {
		out, _ := clientBox.Outbound().Outbound("mieru-tcp-via-socks")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 443))
		if err != nil {
			t.Fatalf("DialContext TCP via SOCKS5: %v", err)
		}
		defer conn.Close()
		payload := []byte("hello-mieru-front-socks-tcp")
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("Write: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("ReadFull: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("got %q want %q", got, payload)
		}
	})

	// 2. Wrong SOCKS5 credentials MUST fail (proving Mieru never bypasses the front-proxy directly).
	t.Run("tcp-bad-socks5-auth-fails", func(t *testing.T) {
		out, _ := clientBox.Outbound().Outbound("mieru-tcp-bad-socks-auth")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if conn, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 443)); err == nil {
			_ = conn.Close()
			t.Fatal("expected Mieru dial to fail with wrong SOCKS5 front-proxy credentials")
		}
	})

	// 3. Mieru UDP with socks5_udp_associate=true succeeds through SOCKS5 UDP ASSOCIATE.
	t.Run("udp-via-socks5-associate", func(t *testing.T) {
		out, _ := clientBox.Outbound().Outbound("mieru-udp-via-socks-assoc")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 443))
		if err != nil {
			t.Fatalf("DialContext over Mieru UDP+SOCKS5: %v", err)
		}
		defer conn.Close()
		payload := []byte("hello-mieru-front-socks-udp")
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("Write: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("ReadFull: %v", err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("got %q want %q", got, payload)
		}
	})

	// 4. Mieru UDP with socks5_udp_associate=false MUST fail closed (never bypass front-proxy via direct UDP).
	t.Run("udp-without-associate-fails-closed", func(t *testing.T) {
		out, _ := clientBox.Outbound().Outbound("mieru-udp-no-assoc")
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		if conn, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 443)); err == nil {
			_ = conn.Close()
			t.Fatal("expected Mieru UDP with socks5_udp_associate=false to fail closed instead of bypassing front-proxy")
		}
	})

	// 5. Unsupported dialer protocol is rejected at box construction.
	t.Run("unsupported-dialer-protocol-rejected", func(t *testing.T) {
		raw, _ := json.Marshal(map[string]any{
			"log": map[string]any{"disabled": true},
			"outbounds": []any{
				map[string]any{
					"type":        "mieru",
					"tag":         "mieru-bad-dialer",
					"server":      "127.0.0.1",
					"server_port": tcpPort,
					"transport":   "TCP",
					"username":    "alice",
					"password":    "mieru-secret-password",
					"dialer": map[string]any{
						"protocol": "http",
						"host":     "127.0.0.1",
						"port":     socksPort,
					},
				},
			},
		})
		ctx := pause.WithDefaultManager(context.Background())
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
		if inst, err := box.New(box.Options{Context: ctx, Options: opts}); err == nil {
			_ = inst.Close()
			t.Fatal("expected box.New to reject unsupported mieru dialer protocol")
		}
	})
}
