package naiveoutbound_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-shared/topology"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Exercise both wire formats over a real TLS Naive connection. A successful
// configuration check alone would not detect a wrong UoT version on the wire.
func TestNaiveUOTVersions(t *testing.T) {
	echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		var buf [2048]byte
		for {
			n, from, err := echo.ReadFrom(buf[:])
			if err != nil {
				return
			}
			if _, err := echo.WriteTo(buf[:n], from); err != nil {
				return
			}
		}
	}()
	cert, key := generateCertPairPEM(t)
	port := reserveTCPPort(t)
	newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []any{map[string]any{"type": "naive", "listen": "127.0.0.1", "listen_port": port, "network": "tcp",
			"users": []any{map[string]any{"username": "qa", "password": "fixture"}},
			"tls":   map[string]any{"enabled": true, "certificate": []string{cert}, "key": []string{key}}}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}})
	for _, version := range []int{1, 2} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			cfg := topology.ProxyConfig{Protocol: "NAIVE", Server: "127.0.0.1", ServerPort: port, Username: "qa", Password: "fixture", NaiveUot: true, NaiveUotVersion: version}
			ob := topology.BuildProxyOutbound(cfg, cfg.Protocol, "client", "", "", "")
			if ob["udp_over_tcp"].(map[string]any)["version"] != version {
				t.Fatal("version changed")
			}
			ob["tls"] = map[string]any{"enabled": true, "server_name": "naive.example", "certificate": []string{cert}}
			box := newTestBox(t, map[string]any{"log": map[string]any{"disabled": true}, "outbounds": []any{ob}})
			out, ok := box.Outbound().Outbound("client")
			if !ok {
				t.Fatal("missing outbound")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			conn, err := out.DialContext(ctx, N.NetworkUDP, M.SocksaddrFromNet(echo.LocalAddr()))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			for i := 0; i < 3; i++ {
				msg := bytes.Repeat([]byte{byte(i + version)}, 64+i)
				if _, err := conn.Write(msg); err != nil {
					t.Fatal(err)
				}
				var buf [2048]byte
				n, err := conn.Read(buf[:])
				if err != nil || !bytes.Equal(msg, buf[:n]) {
					t.Fatal("UDP echo", n, err)
				}
			}
		})
	}
}
