package engine

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
)

// Count only this test's files, including inodes that have since been renamed
// away. The Go runtime and parallel tests may open unrelated descriptors.
func TestMacRuleSetWatcherReleasesFDs(t *testing.T) {
	dir := t.TempDir()
	type key struct {
		dev int32
		ino uint64
	}
	objects := map[key]bool{}
	track := func(path string) {
		var s syscall.Stat_t
		if err := syscall.Stat(path, &s); err != nil {
			t.Fatal(err)
		}
		objects[key{s.Dev, s.Ino}] = true
	}
	track(dir)
	count := func() int {
		d, err := os.Open("/dev/fd")
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		entries, err := d.Readdirnames(-1)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, entry := range entries {
			fd, err := strconv.Atoi(entry)
			var s syscall.Stat_t
			if err == nil && syscall.Fstat(fd, &s) == nil && objects[key{s.Dev, s.Ino}] {
				n++
			}
		}
		return n
	}
	write := func(path, domain string) {
		var b bytes.Buffer
		rs := option.PlainRuleSet{Rules: []option.HeadlessRule{{
			Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{Domain: []string{domain}},
		}}}
		if err := srs.Write(&b, rs, 1); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		track(path)
	}
	for i := 0; i < 7; i++ {
		write(filepath.Join(dir, fmt.Sprintf("%d.srs", i)), "first.example")
	}
	path := filepath.Join(dir, "0.srs")
	ctx := context.Background()
	for cycle := 1; cycle <= 100; cycle++ {
		rs, err := rule.NewLocalRuleSet(ctx, log.NewNOPFactory().Logger(), "test", option.RuleSet{
			Type: C.RuleSetTypeLocal, Format: C.RuleSetFormatBinary, LocalOptions: option.LocalRuleSet{Path: path},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := rs.StartContext(ctx, nil); err != nil {
			t.Fatal(err)
		}
		if count() == 0 {
			_ = rs.Close()
			t.Fatal("watcher never opened the fixture")
		}
		if cycle == 1 {
			changed := make(chan struct{}, 1)
			cb := rs.RegisterCallback(func(adapter.RuleSet) {
				select {
				case changed <- struct{}{}:
				default:
				}
			})
			tmp := filepath.Join(t.TempDir(), "replacement.srs")
			write(tmp, "updated.example")
			if err := os.Rename(tmp, path); err != nil {
				_ = rs.Close()
				t.Fatal(err)
			}
			select {
			case <-changed:
			case <-time.After(4 * time.Second):
				_ = rs.Close()
				t.Fatal("atomic replacement did not trigger reload")
			}
			rs.UnregisterCallback(cb)
		}
		if err := rs.Close(); err != nil {
			t.Fatal(err)
		}
		if err := rs.Close(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(time.Second)
		for n := count(); n != 0; n = count() {
			if time.Now().After(deadline) {
				t.Fatalf("cycle %d: %d rule file/directory FDs still open after Close", cycle, n)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}
