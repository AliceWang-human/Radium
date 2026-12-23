package rpc

import (
	"bytes"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

// TestUrlTestResultEventDoesNotLeakAddressOrNodeName asserts the actual serialized JSON-RPC
// "event/urlTestResult" broadcast emitted by Server.runUrlTestBatch contains only fixed stage/reason labels.
func TestUrlTestResultEventDoesNotLeakAddressOrNodeName(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	dataDir := t.TempDir()
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	const (
		canaryDomain = "rpc-canary-target.invalid"
		canaryNode   = "Canary-Secret-Node-Name"
	)
	if _, err := st.UpdateSettings(func(s *model.AppSettings) {
		s.UrlTestUrl = "https://" + canaryDomain + "/generate_204"
		s.UrlTestConcurrency = 1
	}); err != nil {
		t.Fatal(err)
	}

	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolSOCKS5
	cfg.Server = "127.0.0.1"
	cfg.ServerPort = closedPort
	added, err := st.AddProfiles(1, []model.ProxyProfile{{
		Name:     canaryNode,
		Protocol: model.ProtocolSOCKS5,
		Config:   cfg,
	}})
	if err != nil || len(added) != 1 {
		t.Fatalf("AddProfiles failed: %v", err)
	}

	var outBuf bytes.Buffer
	cc := &clientConn{writer: &outBuf, authed: true}
	defer cc.closeAsync()
	srv := &Server{
		store:   st,
		engine:  engine.New(dataDir, t.TempDir()),
		clients: map[*clientConn]struct{}{cc: {}},
	}

	if _, err := srv.runUrlTestBatch([]int64{added[0].ID}); err != nil {
		t.Fatalf("runUrlTestBatch failed: %v", err)
	}

	// The result is broadcast asynchronously. Queue a zero-byte barrier after
	// it so the drainer finishes writing before we inspect the buffer.
	select {
	case <-cc.enqueueNotification(nil, true, srv.stopCh, true):
	case <-time.After(3 * time.Second):
		t.Fatal("timed out draining probe notifications")
	}
	lines := strings.Split(strings.TrimSpace(outBuf.String()), "\n")
	var foundEvent bool
	for _, line := range lines {
		var notif struct {
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		if err := json.Unmarshal([]byte(line), &notif); err != nil {
			continue
		}
		if notif.Method != "event/urlTestResult" {
			continue
		}
		foundEvent = true
		errStr, _ := notif.Params["error"].(string)
		if errStr == "" {
			t.Fatalf("expected non-empty sanitized error in event/urlTestResult, got %s", line)
		}
		for _, forbidden := range []string{canaryDomain, canaryNode, "127.0.0.1"} {
			if strings.Contains(line, forbidden) {
				t.Fatalf("event/urlTestResult leaked %q: %s", forbidden, line)
			}
		}
	}
	if !foundEvent {
		t.Fatalf("did not capture event/urlTestResult in output: %q", outBuf.String())
	}
}

// TestUrlTestBatchInitFailureSanitizesWireGuardIP verifies that batch initialization errors
// (such as an invalid WireGuard CIDR mask) return only a fixed "<stage>: <reason>" label over RPC
// and never leak raw node IPs, CIDRs, or profile names into the desktop error toast.
func TestUrlTestBatchInitFailureSanitizesWireGuardIP(t *testing.T) {
	dataDir := t.TempDir()
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	const (
		canaryLocalIP = "198.51.100.88"
		canaryPeerIP  = "203.0.113.99"
		canaryName    = "WG-Bad-Mask-Canary"
	)
	cfg := model.DefaultProxyConfig()
	cfg.Protocol = model.ProtocolWireGuard
	cfg.Server = canaryPeerIP
	cfg.ServerPort = 51820
	cfg.WgPrivateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	cfg.WgPeerPublicKey = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	cfg.WgLocalAddresses = []string{canaryLocalIP + "/99"} // invalid prefix mask

	added, err := st.AddProfiles(1, []model.ProxyProfile{{
		Name:     canaryName,
		Protocol: model.ProtocolWireGuard,
		Config:   cfg,
	}})
	if err != nil || len(added) != 1 {
		t.Fatalf("AddProfiles failed: %v", err)
	}

	srv := &Server{
		store:   st,
		engine:  engine.New(dataDir, t.TempDir()),
		clients: make(map[*clientConn]struct{}),
	}

	_, rpcErr := srv.runUrlTestBatch([]int64{added[0].ID})
	if rpcErr == nil {
		t.Fatal("expected batch init failure for invalid WireGuard CIDR mask")
	}
	msg := rpcErr.Error()
	if msg != "configuration: failed" && msg != "core setup: failed" && msg != "core startup: failed" {
		t.Fatalf("expected fixed stage/reason label for batch init failure, got %q", msg)
	}
	for _, forbidden := range []string{canaryLocalIP, canaryPeerIP, "/99", canaryName} {
		if strings.Contains(msg, forbidden) {
			t.Fatalf("batch init RPC error leaked %q: %q", forbidden, msg)
		}
	}
}
