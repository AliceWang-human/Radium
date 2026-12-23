//go:build with_quic

package engine

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
)

// Use a listening but silent UDP socket. An unused port could return ICMP
// immediately and would not exercise the delayed QUIC handshake fallback.
func TestUrlTestBatchHysteria2DualStack(t *testing.T) {
	silent, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer silent.Close()
	port := silent.LocalAddr().(*net.UDPAddr).Port
	cert, key := generateLocalTestCertPEM(t)
	server := New(t.TempDir(), t.TempDir())
	raw, err := json.Marshal(map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []any{map[string]any{
			"type": "hysteria2", "listen": "127.0.0.1", "listen_port": port,
			"users": []any{map[string]string{"password": "test"}},
			"tls":   map[string]any{"enabled": true, "certificate": cert, "key": key},
		}},
		"outbounds": []any{map[string]string{"type": "direct", "tag": "direct"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Start(string(raw)); err != nil {
		t.Fatal(err)
	}
	defer server.Stop()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	client := New(t.TempDir(), t.TempDir())
	batch, err := json.Marshal(map[string]any{
		"log": map[string]any{"disabled": true},
		"dns": map[string]any{"servers": []any{map[string]any{
			"type": "hosts", "tag": "local-test",
			"predefined": map[string][]string{"naive.local.test": {"::1", "127.0.0.1"}},
		}}},
		"outbounds": []any{map[string]any{
			"type": "hysteria2", "tag": "node-1", "password": "test",
			"server": "naive.local.test", "server_port": port, "fallback_delay": "100ms",
			"domain_resolver": map[string]string{"server": "local-test", "strategy": "prefer_ipv6"},
			"tls":             map[string]any{"enabled": true, "certificate": cert},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	var result UrlTestBatchResult
	err = client.UrlTestBatch(ctx, string(batch), []string{"node-1"}, target.URL+"/generate_204", 1, 4000, func(r UrlTestBatchResult) {
		result = r
	})
	if err != nil || result.LatencyMs <= 0 || result.Error != "" {
		t.Fatalf("fallback failed: %+v, %v", result, err)
	}
	_ = silent.SetReadDeadline(time.Now().Add(time.Second))
	if _, _, err = silent.ReadFrom(make([]byte, 2048)); err != nil {
		t.Fatalf("IPv6 was never attempted: %v", err)
	}
}

func TestProbeContextHasManagersForDetourWait(t *testing.T) {
	e := New(t.TempDir(), t.TempDir())
	ctx := e.newProbeContext()
	opts, err := parseSingBoxOptions(ctx, `{"log":{"disabled":true},"outbounds":[{"type":"direct","tag":"direct"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	if service.FromContext[adapter.OutboundManager](ctx) != instance.Outbound() ||
		service.FromContext[adapter.EndpointManager](ctx) != instance.Endpoint() {
		t.Fatal("probe context missing outbound/endpoint managers registered by box.New")
	}
}
