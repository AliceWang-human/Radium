package process

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestMacSnapshotCoalesce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newDarwinConnectionFinder(time.Second)
		var builds atomic.Int32
		release := make(chan struct{})
		f.builder = func(network string) (darwinSnapshot, error) {
			if network == "tcp" && builds.Add(1) > 1 {
				<-release
			}
			return darwinSnapshot{createdAt: time.Now()}, nil
		}
		old, _, _ := f.loadSnapshot("tcp", nil)
		for range 50 {
			go func() {
				s, cached, err := f.loadSnapshot("tcp", old.ports)
				if err != nil || cached || s.ports == nil || s.ports == old.ports {
					t.Errorf("miss not refreshed: %v", err)
				}
			}()
		}
		synctest.Wait()
		// Neither a cache hit nor a different protocol may wait for the kernel read.
		if s, cached, _ := f.loadSnapshot("tcp", nil); !cached || s.ports != old.ports {
			t.Fatal("cache unavailable during refresh")
		}
		if _, _, err := f.loadSnapshot("udp", nil); err != nil {
			t.Fatal(err)
		}
		close(release)
		synctest.Wait()
		f.loadSnapshot("tcp", old.ports)
		if n := builds.Load(); n != 2 {
			t.Fatalf("want one read plus one refresh, got %d", n)
		}
		time.Sleep(time.Second)
		f.loadSnapshot("tcp", nil)
		if builds.Load() != 3 {
			t.Fatal("expired cache reused")
		}
	})
}

func TestMacSnapshotResetDuringLoad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newDarwinConnectionFinder(time.Second)
		release := make(chan struct{})
		f.builder = func(string) (darwinSnapshot, error) { <-release; return darwinSnapshot{createdAt: time.Now()}, nil }
		for range 10 {
			go func() {
				if _, _, err := f.loadSnapshot("tcp", nil); err != ErrNotFound {
					t.Errorf("stale result: %v", err)
				}
			}()
		}
		synctest.Wait()
		f.resetCache()
		close(release)
		synctest.Wait()
		if len(f.snapshots) != 0 || len(f.loads) != 0 {
			t.Fatal("late read repopulated the cache")
		}
	})
}

func TestMacSnapshotMatching(t *testing.T) {
	addr := netip.MustParseAddr
	entries := []darwinConnectionEntry{
		{localPort: 80, localAddr: addr("0.0.0.0"), uid: 1},
		{localPort: 81, localAddr: addr("127.0.0.1"), uid: 2},
		{localPort: 80, localAddr: addr("127.0.0.1"), uid: 3},
		{localPort: 80, localAddr: addr("::1"), remotePort: 53, remoteAddr: addr("::1"), uid: 4},
		{localPort: 80, localAddr: addr("127.0.0.1"), remotePort: 53, remoteAddr: addr("127.0.0.2"), uid: 5},
	}
	f := newDarwinConnectionFinder(time.Minute)
	f.builder = func(string) (darwinSnapshot, error) {
		return darwinSnapshot{createdAt: time.Now(), entries: entries}, nil
	}
	for _, tc := range []struct {
		network, src, dst string
		uid               int32
	}{
		{"tcp", "127.0.0.1:80", "127.0.0.2:53", 5},
		{"tcp", "[::1]:80", "[::1]:53", 4},
		{"tcp", "127.0.0.1:80", "127.0.0.2:54", 0},
		{"tcp", "[::ffff:127.0.0.1]:81", "", 2},
		{"udp", "127.0.0.1:80", "127.0.0.2:53", 5},
		{"udp", "127.0.0.1:80", "127.0.0.2:54", 3},
		{"udp", "127.0.0.3:80", "127.0.0.2:54", 1},
		{"udp", "[::2]:80", "[::1]:53", 0},
	} {
		var dst netip.AddrPort
		if tc.dst != "" {
			dst = netip.MustParseAddrPort(tc.dst)
		}
		o, err := f.find(tc.network, netip.MustParseAddrPort(tc.src), dst)
		if tc.uid == 0 && err == ErrNotFound {
			continue
		}
		if err != nil || o == nil || o.UserId != tc.uid {
			t.Fatalf("%+v got %v %v", tc, o, err)
		}
	}
}

func BenchmarkDarwinMatch(b *testing.B) {
	entries := make([]darwinConnectionEntry, 4096)
	src := netip.MustParseAddrPort("127.0.0.1:4096")
	dst := netip.MustParseAddrPort("127.0.0.2:53")
	for i := range entries {
		entries[i] = darwinConnectionEntry{localAddr: src.Addr(), localPort: uint16(i + 1), remoteAddr: dst.Addr(), remotePort: 53}
	}
	idx := indexDarwinPorts(entries)
	b.Run("linear", func(b *testing.B) {
		for b.Loop() {
			matchDarwinConnectionEntry(entries, "tcp", src, dst)
		}
	})
	b.Run("indexed", func(b *testing.B) {
		for b.Loop() {
			matchDarwinConnectionEntry(idx[src.Port()], "tcp", src, dst)
		}
	})
	b.Run("build", func(b *testing.B) {
		for b.Loop() {
			indexDarwinPorts(entries)
		}
	})
}

func TestMacSnapshotWaiterDoesNotCrossNetworkChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newDarwinConnectionFinder(time.Second)
		var builds atomic.Int32
		slow := make(chan struct{})
		f.builder = func(string) (darwinSnapshot, error) {
			if builds.Add(1) == 1 {
				<-slow
			}
			return darwinSnapshot{createdAt: time.Now()}, nil
		}
		for range 2 {
			go func() {
				if _, _, err := f.loadSnapshot("tcp", nil); err != ErrNotFound {
					t.Errorf("stale result: %v", err)
				}
			}()
		}
		synctest.Wait()
		f.resetCache()
		fresh, _, err := f.loadSnapshot("tcp", nil)
		if err != nil || fresh.ports == nil {
			t.Fatal("missing new snapshot")
		}
		close(slow)
		synctest.Wait()
		reused, hit, err := f.loadSnapshot("tcp", nil)
		if err != nil || !hit || reused.ports != fresh.ports || builds.Load() != 2 {
			t.Fatal("stale read replaced new snapshot")
		}
	})
}
