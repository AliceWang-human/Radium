package store

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestUnreadableHistoryIsNotReplacedOnFlush(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hacbox-traffic.json")
	// A directory also fails ReadFile when tests run as an administrator.
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	ts := OpenTrafficStore(dir)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	ts.Record(time.Now(), []model.AppTrafficDelta{{App: "demo", ProxyDown: 10}})
	if err := ts.Flush(); err == nil {
		t.Fatal("flush should preserve history after a failed read")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("unexpected replacement: %v", err)
	}
}

func TestTrafficStoreDayWeekMonthPersistenceAndReset(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 16, 14, 30, 0, 0, time.Local)

	ts := OpenTrafficStore(dir)
	ts.Record(now.AddDate(0, 0, -10), []model.AppTrafficDelta{
		{App: "chrome.exe", ProxyDown: 5000, ProxyUp: 500},
	})
	ts.Record(now.AddDate(0, 0, -2), []model.AppTrafficDelta{
		{App: "chrome.exe", ProxyDown: 2000, DirectDown: 1000},
		{App: "WeChat.exe", DirectDown: 4000, DirectUp: 300},
	})
	ts.Record(now, []model.AppTrafficDelta{
		{App: "chrome.exe", ProxyDown: 1200, ProxyUp: 300},
		{App: "", DirectDown: 800},
	})
	if err := ts.Flush(); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}

	reopened := OpenTrafficStore(dir)
	day := reopened.Query("day", now)
	if day.TotalBytes != 2300 {
		t.Fatalf("day total = %d, want 2300", day.TotalBytes)
	}
	if len(day.Buckets) != 24 || day.Buckets[14].TotalBytes != 2300 {
		t.Fatalf("expected 24 hourly buckets with 2300 at hour 14, got len=%d h14=%d", len(day.Buckets), day.Buckets[14].TotalBytes)
	}
	if len(day.Apps) != 2 || day.Apps[0].Label != "chrome" || day.Apps[0].TotalBytes != 1500 {
		t.Fatalf("unexpected day apps: %+v", day.Apps)
	}

	week := reopened.Query("week", now)
	if week.TotalBytes != 2300+2000+1000+4000+300 {
		t.Fatalf("week total = %d, want 9600", week.TotalBytes)
	}
	if len(week.Buckets) != 7 {
		t.Fatalf("expected 7 week buckets, got %d", len(week.Buckets))
	}

	month := reopened.Query("month", now)
	if month.TotalBytes != 9600+5500 {
		t.Fatalf("month total = %d, want 15100", month.TotalBytes)
	}
	if len(month.Buckets) != 30 {
		t.Fatalf("expected 30 month buckets, got %d", len(month.Buckets))
	}
	if month.Apps[0].Label != "chrome" || month.Apps[0].TotalBytes != 10000 {
		t.Fatalf("unexpected month top app: %+v", month.Apps[0])
	}

	if err := reopened.Reset(); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	afterReset := OpenTrafficStore(dir).Query("month", now)
	if afterReset.TotalBytes != 0 || len(afterReset.Apps) != 0 {
		t.Fatalf("expected zero traffic after reset, got %+v", afterReset)
	}
}

func TestTrafficStoreDomainsPersistenceCapAndReset(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.Local)
	ts := OpenTrafficStore(dir)

	deltas := make([]model.DomainTrafficDelta, 0, 140)
	for i := 1; i <= 140; i++ {
		deltas = append(deltas, model.DomainTrafficDelta{
			Domain:    fmt.Sprintf("site%03d.example.com", i),
			ProxyDown: int64(i * 100),
			DirectUp:  int64(i * 10),
		})
	}
	ts.RecordDomains(now, deltas)
	if err := ts.Flush(); err != nil {
		t.Fatalf("Flush domains failed: %v", err)
	}

	reopened := OpenTrafficStore(dir)
	day := reopened.Query("day", now)
	if len(day.Domains) != 50 {
		t.Fatalf("expected top 50 domains returned, got %d", len(day.Domains))
	}
	if day.Domains[0].Domain != "site140.example.com" || day.Domains[0].TotalBytes != 140*110 {
		t.Fatalf("unexpected top domain: %+v", day.Domains[0])
	}
	if err := reopened.Reset(); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	after := OpenTrafficStore(dir).Query("day", now)
	if len(after.Domains) != 0 {
		t.Fatalf("expected zero domains after reset, got %d", len(after.Domains))
	}
}

func TestTrafficStoreConcurrentFlushAndProxyDomainPreservation(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 16, 16, 0, 0, 0, time.Local)
	ts := OpenTrafficStore(dir)

	// 1) Concurrent flushes must never collide on temp file or fail on Windows.
	var wg sync.WaitGroup
	errCh := make(chan error, 100)
	for g := 0; g < 2; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				ts.Record(now, []model.AppTrafficDelta{{App: fmt.Sprintf("app%d.exe", id), ProxyDown: 100}})
				if err := ts.Flush(); err != nil {
					errCh <- err
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Flush failed: %v", err)
	}

	// 2) 55 large direct-only domains must not evict a proxy-only domain from Query results.
	var doms []model.DomainTrafficDelta
	for i := 1; i <= 55; i++ {
		doms = append(doms, model.DomainTrafficDelta{
			Domain:     fmt.Sprintf("direct%02d.cn", i),
			DirectDown: int64(100000 + i*1000),
		})
	}
	doms = append(doms, model.DomainTrafficDelta{
		Domain:    "proxy-only.example.org",
		ProxyDown: 500,
	})
	ts.RecordDomains(now, doms)
	res := ts.Query("day", now)
	foundProxy := false
	for _, d := range res.Domains {
		if d.Domain == "proxy-only.example.org" && d.ProxyDown == 500 {
			foundProxy = true
			break
		}
	}
	if !foundProxy {
		t.Fatalf("expected proxy-only.example.org to be preserved despite 55 larger direct domains")
	}
}

func TestTrafficStoreResetFailurePreservesMemoryAndDisk(t *testing.T) {
	dir := t.TempDir()
	ts := OpenTrafficStore(dir)
	now := time.Now()
	ts.Record(now, []model.AppTrafficDelta{
		{App: "demo.exe", ProxyDown: 500},
	})
	if err := ts.Flush(); err != nil {
		t.Fatalf("initial flush: %v", err)
	}
	// Replace destination path with a non-empty directory or point filePath at an unwriteable subdir
	// so os.Rename fails deterministically across platforms.
	ts.mu.Lock()
	origPath := ts.filePath
	ts.filePath = filepath.Join(dir, "missing-subdir", "hacbox-traffic.json")
	ts.mu.Unlock()

	if err := ts.Reset(); err == nil {
		t.Fatalf("expected Reset to fail when target path cannot be written")
	}
	// Restore original path and ensure in-memory data + subsequent Flush still preserve 500 bytes.
	ts.mu.Lock()
	ts.filePath = origPath
	ts.mu.Unlock()

	got := ts.Query("day", now)
	if got.ProxyDown != 500 {
		t.Fatalf("expected in-memory ProxyDown=500 after failed Reset, got %d", got.ProxyDown)
	}
	if err := ts.Flush(); err != nil {
		t.Fatalf("flush after failed reset: %v", err)
	}
	reopened := OpenTrafficStore(dir)
	if reopened.Query("day", now).ProxyDown != 500 {
		t.Fatalf("expected persisted ProxyDown=500 after failed Reset + Flush, got %d", reopened.Query("day", now).ProxyDown)
	}
}
