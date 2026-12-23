package rpc

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/appbundle"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacLabPortChangesRespectToolConsent(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	s := newIsolatedRPCServer(t)
	s.dataDir = t.TempDir()
	if appbundle.ResolveUserHome(s.dataDir) != home {
		t.Fatal("tool test requires a temporary home")
	}
	npm := filepath.Join(home, ".npmrc")
	git := filepath.Join(home, ".gitconfig")
	const unmanaged = "proxy=http://127.0.0.1:2080\n"
	if err := os.WriteFile(npm, []byte(unmanaged), 0600); err != nil {
		t.Fatal(err)
	}
	change := func(port int, warn bool) {
		t.Helper()
		payload := fmt.Sprintf(`{"settings":{"mixedPort":%d},"fields":["mixedPort"]}`, port)
		v, err := s.dispatch("settings/update", json.RawMessage(payload))
		if err != nil {
			t.Fatal(err)
		}
		if v.(model.StateSnapshot).ToolSyncWarning != warn {
			t.Fatalf("wrong tool warning for stopped port %d", port)
		}
		if s.store.Settings().MixedPort != port {
			t.Fatal("port update lost")
		}
		if got, err := os.ReadFile(npm); err != nil || string(got) != unmanaged {
			t.Fatal("changed an unmanaged local proxy", err)
		}
	}
	change(17891, false)
	if _, err := os.Lstat(git); !os.IsNotExist(err) {
		t.Fatal("created an unrequested Git setting")
	}
	if err := appbundle.ApplyLocalToolSync("git", s.dataDir, true, 17891); err != nil {
		t.Fatal(err)
	}
	old, err := os.Stat(git)
	if err != nil {
		t.Fatal(err)
	}
	change(17892, true)
	if on, url := appbundle.InspectLocalToolSync("git", s.dataDir); !on || url != "http://127.0.0.1:17891" {
		t.Fatal("stopped core rewrote a managed tool")
	}
	if now, err := os.Stat(git); err != nil || !os.SameFile(old, now) || !old.ModTime().Equal(now.ModTime()) {
		t.Fatal("stopped update replaced Git configuration", err)
	}

	// Simulate a successful start using only a decoded local listener and
	// a fake SOCKS greeting. No process, socket or remote endpoint is used.
	s.state = model.StateRunning
	s.activeConfigJSON = `{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":17892}]}`
	verify := func() error {
		return s.checkLocalToolPort(17892, 17892, func() bool { return true }, func(port int) bool { return port == 17892 })
	}
	if err := appbundle.ResyncVerifiedLocalTools(s.dataDir, 17892, verify); err != nil {
		t.Fatal(err)
	}
	if on, url := appbundle.InspectLocalToolSync("git", s.dataDir); !on || url != "http://127.0.0.1:17892" {
		t.Fatal("managed Git proxy did not follow the new port")
	}
	const edited = "[http]\n\tproxy = http://127.0.0.1:2080\n"
	if err := os.WriteFile(git, []byte(edited), 0600); err != nil {
		t.Fatal(err)
	}
	s.state = model.StateStopped
	change(17893, true)
	if got, err := os.ReadFile(git); err != nil || string(got) != edited {
		t.Fatal("reclaimed externally modified Git settings", err)
	}
}

func TestMacLabToolsRequireConfirmedPort(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	s := newIsolatedRPCServer(t)
	s.dataDir = t.TempDir()
	if appbundle.ResolveUserHome(s.dataDir) != home {
		t.Fatal("isolated tool home required")
	}
	port := s.store.Settings().MixedPort
	for _, request := range []string{
		`{"id":"git","enable":true}`, `{"id":"git","enable":true,"expectedPort":null}`,
		fmt.Sprintf(`{"id":"git","enable":true,"expectedPort":%d}`, port),
		fmt.Sprintf(`{"id":"git","enable":true,"retry":true,"expectedPort":%d}`, port),
	} {
		if _, err := s.dispatch("apps/syncLocalTool", json.RawMessage(request)); err == nil || !strings.Contains(err.Error(), "local_port_not_ready") {
			t.Fatalf("accepted unconfirmed or stopped tool request %s: %v", request, err)
		}
	}
	for _, path := range []string{filepath.Join(home, ".gitconfig"), filepath.Join(s.dataDir, "tool-sync-git.json")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("unauthorized write", path)
		}
	}
	if err := appbundle.ApplyLocalToolSync("git", s.dataDir, true, port); err != nil {
		t.Fatal(err)
	}
	for _, request := range []string{`{"id":"git"}`, `{"id":"git","enable":null}`, `{"id":"git","enable":false,"retry":true}`} {
		if _, err := s.dispatch("apps/syncLocalTool", json.RawMessage(request)); err == nil {
			t.Fatalf("ambiguous unlink accepted: %s", request)
		}
		if on, _ := appbundle.InspectLocalToolSync("git", s.dataDir); !on {
			t.Fatal("lost binding")
		}
	}
	if _, err := s.dispatch("apps/syncLocalTool", json.RawMessage(`{"id":"git","enable":false}`)); err != nil {
		t.Fatal("explicit stopped unlink", err)
	}
	if _, err := os.Lstat(filepath.Join(home, ".gitconfig")); !os.IsNotExist(err) {
		t.Fatal("did not restore missing file")
	}
}

func TestMacLabToolsVerifyEffectiveListener(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s := newIsolatedRPCServer(t)
	s.dataDir = t.TempDir()
	port := s.store.Settings().MixedPort
	s.state = model.StateRunning
	valid := fmt.Sprintf(`{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":%d}]}`, port)
	s.activeConfigJSON = valid
	ok := func() bool { return true }
	never := func(int) bool { t.Fatal("greeted an unverified listener"); return false }
	for _, config := range []string{
		"", "{}", strings.Replace(valid, "mixed", "http", 1),
		strings.Replace(valid, "127.0.0.1", "0.0.0.0", 1),
		strings.Replace(valid, `"listen_port"`, `"users":[{"username":"test"}],"listen_port"`, 1),
		strings.Replace(valid, `"listen_port"`, `"tls":{"enabled":true},"listen_port"`, 1),
		strings.Replace(valid, fmt.Sprint(port), fmt.Sprint(port+1), 1),
	} {
		s.activeConfigJSON = config
		if err := s.checkLocalToolPort(port, port, ok, never); err == nil {
			t.Fatal("unchecked custom listener")
		}
	}
	s.activeConfigJSON = valid
	if s.checkLocalToolPort(port+1, port, ok, never) == nil ||
		s.checkLocalToolPort(port+1, port+1, ok, never) == nil ||
		s.checkLocalToolPort(port, port, s.engine.IsRunning, never) == nil ||
		s.checkLocalToolPort(port, port, ok, func(int) bool { return false }) == nil {
		t.Fatal("stale, inactive or unreachable listener accepted")
	}
	live := true
	if s.checkLocalToolPort(port, port, func() bool { return live }, func(int) bool { live = false; return true }) == nil {
		t.Fatal("listener stopped during confirmation")
	}
	if err := s.checkLocalToolPort(port, port, ok, func(p int) bool { return p == port }); err != nil {
		t.Fatal(err)
	}
}
