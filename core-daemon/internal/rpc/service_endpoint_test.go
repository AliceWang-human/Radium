package rpc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestServeTCPServiceWritesBinaryPathAndSHA256(t *testing.T) {
	dataDir := t.TempDir()
	srv, err := NewServer(dataDir, "", "")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Shutdown()

	fakeBin := filepath.Join(t.TempDir(), "hacbox-core.exe")
	payload := []byte("hacbox-core-test-binary-v0.2.6.3")
	if err := os.WriteFile(fakeBin, payload, 0o600); err != nil {
		t.Fatalf("WriteFile fakeBin: %v", err)
	}
	sum := sha256.Sum256(payload)
	wantHash := hex.EncodeToString(sum[:])
	srv.execPath = fakeBin

	stopCh := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ServeTCPService(stopCh)
	}()

	epPath := filepath.Join(dataDir, "service-endpoint.json")
	var ep ServiceEndpointFile
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		raw, readErr := os.ReadFile(epPath)
		if readErr == nil && json.Unmarshal(raw, &ep) == nil && ep.Addr != "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if ep.Addr == "" {
		t.Fatalf("service-endpoint.json was not written before timeout")
	}
	if ep.BinaryPath != fakeBin {
		t.Fatalf("BinaryPath = %q, want %q", ep.BinaryPath, fakeBin)
	}
	if ep.BinarySHA256 != wantHash {
		t.Fatalf("BinarySHA256 = %q, want %q", ep.BinarySHA256, wantHash)
	}

	close(stopCh)
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ServeTCPService returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("ServeTCPService did not exit after stopCh closed")
	}

	if _, err := os.Stat(epPath); !os.IsNotExist(err) {
		t.Fatalf("expected service-endpoint.json to be removed on shutdown, err=%v", err)
	}
}
