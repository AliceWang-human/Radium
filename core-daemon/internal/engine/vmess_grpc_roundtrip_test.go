package engine_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/parser"
	"github.com/hacrubin/hacbox/core-shared/outboundgroup"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/pause"
)

// TestVMessGRPCShareLinkRoundTripEcho verifies end-to-end:
// import VMess gRPC (requiring exact service_name) -> ExportShareLink -> ParseShareLink ->
// compile sing-box outbound -> live TCP echo through a real sing-box VMess gRPC inbound.
func TestVMessGRPCShareLinkRoundTripEcho(t *testing.T) {
	const (
		testUUID    = "11111111-2222-3333-4444-555555555555"
		serviceName = "hacbox-strict-grpc-svc"
	)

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

	portLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcPort := portLn.Addr().(*net.TCPAddr).Port
	_ = portLn.Close()

	// Real sing-box VMess gRPC inbound strictly requiring service_name == "hacbox-strict-grpc-svc".
	srvRaw, err := json.Marshal(map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []any{
			map[string]any{
				"type":        "vmess",
				"tag":         "vmess-grpc-in",
				"listen":      "127.0.0.1",
				"listen_port": grpcPort,
				"users": []any{
					map[string]any{"uuid": testUUID, "alterId": 0},
				},
				"transport": map[string]any{
					"type":         "grpc",
					"service_name": serviceName,
				},
			},
		},
		"outbounds": []any{
			map[string]any{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{"final": "direct"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srvCtx, srvCancel := context.WithCancel(context.Background())
	t.Cleanup(srvCancel)
	srvCtx = pause.WithDefaultManager(srvCtx)
	srvCtx = box.Context(
		srvCtx,
		include.InboundRegistry(),
		outboundgroup.NewOutboundRegistry(),
		include.EndpointRegistry(),
		include.DNSTransportRegistry(),
		include.ServiceRegistry(),
		include.CertificateProviderRegistry(),
	)
	srvOpts, err := singjson.UnmarshalExtendedContext[option.Options](srvCtx, srvRaw)
	if err != nil {
		t.Fatal(err)
	}
	srvInst, err := box.New(box.Options{Context: srvCtx, Options: srvOpts})
	if err != nil {
		t.Fatal(err)
	}
	if err := srvInst.Start(); err != nil {
		_ = srvInst.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srvInst.Close() })

	// 1. Import from sing-box JSON with service_name.
	inJSON := fmt.Sprintf(`{"outbounds":[{"type":"vmess","tag":"VM-gRPC","server":"127.0.0.1","server_port":%d,"uuid":"%s","security":"aes-128-gcm","transport":{"type":"grpc","service_name":"%s"}}]}`, grpcPort, testUUID, serviceName)
	imported := parser.ParseSubscriptionContent(inJSON)
	if len(imported) != 1 || imported[0].Config.GrpcServiceName != serviceName {
		t.Fatalf("initial VMess gRPC import failed: %+v", imported)
	}

	// 2. Export to vmess:// share link and re-import.
	exported := parser.ExportShareLink(imported[0].Name, imported[0].Config)
	reparsed, ok := parser.ParseShareLink(exported)
	if !ok || reparsed == nil {
		t.Fatalf("failed to re-import exported VMess gRPC share link: %s", exported)
	}
	if reparsed.Config.Transport != "grpc" || reparsed.Config.GrpcServiceName != serviceName {
		t.Fatalf("VMess gRPC serviceName lost after share-link round-trip: %+v", reparsed.Config)
	}

	// 3. Compile outbound config and verify live TCP echo through the strict gRPC inbound.
	settings := model.DefaultAppSettings()
	cfgJSON, err := config.BuildBatchUrlTestConfig([]model.ProxyProfile{{
		ID:       1,
		Name:     reparsed.Name,
		Protocol: reparsed.Config.Protocol,
		Config:   reparsed.Config,
	}}, settings)
	if err != nil {
		t.Fatalf("BuildBatchUrlTestConfig failed: %v", err)
	}

	eng := engine.New(t.TempDir(), t.TempDir())
	if err := eng.Start(cfgJSON); err != nil {
		t.Fatalf("eng.Start failed: %v", err)
	}
	defer func() { _ = eng.Stop() }()

	dialer := eng.DialerForTag("node-1")
	if dialer == nil {
		t.Fatal("node-1 dialer not found")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("127.0.0.1", uint16(echoPort)))
	if err != nil {
		t.Fatalf("VMess gRPC dial after share-link round-trip failed: %v", err)
	}
	defer conn.Close()

	want := []byte("vmess-grpc-share-roundtrip-echo-ok")
	if _, err := conn.Write(want); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("echo mismatch: got %q want %q", got, want)
	}
}
