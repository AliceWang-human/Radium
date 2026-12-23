//go:build windows

package elevate

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestEndpointReachableVerifiesBinarySHA256(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	dataDir := t.TempDir()
	epPath := filepath.Join(dataDir, "service-endpoint.json")
	writeEP := func(startedAt int64, sha string) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"addr":         ln.Addr().String(),
			"token":        "test-token",
			"startedAt":    startedAt,
			"binarySha256": sha,
		})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if err := os.WriteFile(epPath, raw, 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
	}

	const wantSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const oldSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	// Missing hash from legacy service must not satisfy expectedSHA256.
	writeEP(2000, "")
	if endpointReachable(dataDir, 1000, wantSHA) {
		t.Fatalf("expected missing binarySha256 to be rejected")
	}

	// Mismatched hash from older service must not satisfy expectedSHA256.
	writeEP(2000, oldSHA)
	if endpointReachable(dataDir, 1000, wantSHA) {
		t.Fatalf("expected mismatched binarySha256 to be rejected")
	}

	// Stale startedAt must still be rejected even with matching hash.
	writeEP(500, wantSHA)
	if endpointReachable(dataDir, 1000, wantSHA) {
		t.Fatalf("expected stale startedAt to be rejected")
	}

	// Matching hash (case-insensitive) + fresh startedAt + reachable TCP succeeds.
	writeEP(2000, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if !endpointReachable(dataDir, 1000, wantSHA) {
		t.Fatalf("expected matching binarySha256 and fresh startedAt to succeed")
	}
}

func TestCleanupStaleBinBackups(t *testing.T) {
	dir := t.TempDir()
	keepFiles := []string{"hacbox-core.exe", "WinDivert.dll", "WinDivert64.sys"}
	dropFiles := []string{"hacbox-core.exe.1700000001.old", "WinDivert.dll.1700000002.OLD"}

	for _, name := range append(keepFiles, dropFiles...) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	subDir := filepath.Join(dir, "nested.old")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	cleanupStaleBinBackups(dir)

	for _, name := range dropFiles {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("expected stale backup %s to be deleted, err=%v", name, err)
		}
	}
	for _, name := range keepFiles {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("expected active binary %s to remain, err=%v", name, err)
		}
	}
	if st, err := os.Stat(subDir); err != nil || !st.IsDir() {
		t.Fatalf("expected directory %s to remain untouched", subDir)
	}
}
