package appscan

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIsIconCacheStale(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "HacBox.exe")
	cache := iconCachePath(dir, src)

	if err := os.WriteFile(src, []byte("exe-v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !isIconCacheStale(cache, src) {
		t.Fatal("expected missing cache to be stale")
	}

	if err := os.WriteFile(cache, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !isIconCacheStale(cache, src) {
		t.Fatal("expected empty cache to be stale")
	}

	now := time.Now()
	if err := os.WriteFile(cache, []byte("png-v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(src, now.Add(-2*time.Hour), now.Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(cache, now.Add(-1*time.Hour), now.Add(-1*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if isIconCacheStale(cache, src) {
		t.Fatal("expected newer cache than binary to be fresh")
	}

	// Simulate an upgraded binary whose mtime is newer than the cached icon
	if err := os.Chtimes(src, now, now); err != nil {
		t.Fatal(err)
	}
	if !isIconCacheStale(cache, src) {
		t.Fatal("expected cache older than upgraded binary to be stale")
	}
}
