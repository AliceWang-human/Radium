//go:build darwin && mac_release

package sysproxy

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestMacUpgradeJournal(t *testing.T) {
	for _, kind := range []string{"interrupted", "disabled", "foreign", "live", "hardlink", "permissions", "invalid", "external"} {
		t.Run(kind, func(t *testing.T) {
			s, p, before := newHandoff(t)
			if err := s.Enable(17891, nil); err != nil {
				t.Fatal(err)
			}
			m := &s.owner
			m.release()
			name := m.journalPath()
			uid := uint32(os.Getuid())
			switch kind {
			case "foreign":
				uid++
			case "disabled":
				p.services = before
				p.setup = before
				p.global = before["wifi"].Proxy
			case "external":
				p.takeOver("wifi")
			case "hardlink":
				if err := os.Link(name, name+".link"); err != nil {
					t.Fatal(err)
				}
			case "permissions":
				if err := os.Chmod(name, 0644); err != nil {
					t.Fatal(err)
				}
			case "invalid":
				if err := os.WriteFile(name, []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			orig, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			next := handoffService(t, m.dir, p)
			if err := next.owner.acquire(); err != nil {
				t.Fatal(err)
			}
			defer next.owner.release()
			count := p.applies
			err = next.owner.finishUpgrade(uid, func(_ context.Context, port int) bool {
				if port != 17891 {
					t.Fatal("unexpected port")
				}
				return kind == "live"
			})
			if kind != "disabled" && kind != "interrupted" && kind != "external" {
				raw, readErr := os.ReadFile(name)
				if err == nil || readErr != nil || !bytes.Equal(raw, orig) || p.applies != count {
					t.Fatal("changed an unverified record", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(name); !os.IsNotExist(err) {
				t.Fatal("pending after upgrade")
			}
			if kind == "external" {
				before["wifi"] = handoffExternal()
			}
			if !reflect.DeepEqual(before, p.services) || !reflect.DeepEqual(before, p.setup) {
				t.Fatal("unexpected persistent settings")
			}
			if kind != "interrupted" && p.applies != count {
				t.Fatal("reapplied a detached service")
			}
			files, err := filepath.Glob(name + ".previous-*")
			if err != nil || len(files) != 1 {
				t.Fatal("missing private backup")
			}
			saved, err := os.ReadFile(files[0])
			if err != nil || !bytes.Equal(orig, saved) {
				t.Fatal("lost original")
			}
		})
	}
}
