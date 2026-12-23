package rpc

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/appbundle"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func testPortListener(t *testing.T) (*net.TCPListener, int) {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		t.Skipf("requires an ephemeral loopback listener: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, l.Addr().(*net.TCPAddr).Port
}

func TestMacLabLocalPortDiagnostics(t *testing.T) {
	s := newIsolatedRPCServer(t)
	l, port := testPortListener(t)
	check := func(payload string, state string, port int) {
		t.Helper()
		r, err := s.dispatch("localPort/check", json.RawMessage(payload))
		if err != nil || r != (localPortResult{port, state}) {
			t.Fatalf("%s result %v, %v", state, r, err)
		}
	}
	for _, raw := range []string{`{"port":0}`, `{"port":1023}`, `{"port":65536}`, `{"port":1.5}`, `{"port":"1080"}`} {
		if _, err := s.dispatch("localPort/check", json.RawMessage(raw)); err == nil {
			t.Fatal("invalid port accepted", raw)
		}
	}
	old := s.store.Settings()
	for _, bad := range []int{0, 1023, 65536} {
		patch := fmt.Sprintf(`{"settings":{"mixedPort":%d},"fields":["mixedPort"]}`, bad)
		if _, err := s.dispatch("settings/update", json.RawMessage(patch)); !errors.Is(err, errInvalidMixedPort) {
			t.Fatalf("invalid port update %d: %v", bad, err)
		}
	}
	check(fmt.Sprintf(`{"port":%d}`, port), "busy", port)
	l.SetDeadline(time.Now().Add(time.Millisecond * 50))
	if c, err := l.Accept(); err == nil {
		c.Close()
		t.Fatal("sent traffic to foreign listener")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if s.store.Settings().MixedPort != old.MixedPort {
		t.Fatal("check changed port")
	}
	next, err := s.dispatch("localPort/suggest", nil)
	if err != nil {
		t.Fatal(err)
	}
	r := next.(localPortResult)
	if r.State != "available" || r.Port == old.MixedPort || r.Port == port || r.Port < 1024 {
		t.Fatal(r)
	}
	check(fmt.Sprintf(`{"port":%d}`, r.Port), "available", r.Port)
	if s.store.Settings().MixedPort != old.MixedPort {
		t.Fatal("suggestion changed settings")
	}
	s.opMu.Lock()
	check("{}", "changing", old.MixedPort)
	s.opMu.Unlock()
	s.state = model.StateRunning
	s.activeConfigJSON = `{"outbounds":[{"type":"direct"}]}`
	check("{}", "custom", old.MixedPort)
}

func TestMacLabHandshakeAndContinuity(t *testing.T) {
	s := newIsolatedRPCServer(t)
	l, port := testPortListener(t)
	_, err := s.store.UpdateSettings(func(st *model.AppSettings) { st.MixedPort = port })
	if err != nil {
		t.Fatal(err)
	}
	s.state = model.StateRunning
	s.activeConfigJSON = fmt.Sprintf(`{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":%d}]}`, port)
	for _, tc := range []struct {
		reply byte
		state string
	}{{0, "ready"}, {255, "unreachable"}} {
		done := make(chan error, 1)
		l.SetDeadline(time.Now().Add(2 * time.Second))
		go func() {
			c, err := l.Accept()
			if err != nil {
				done <- err
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			var buf [3]byte
			if _, err := io.ReadFull(c, buf[:]); err != nil || buf != [3]byte{5, 1, 0} {
				done <- fmt.Errorf("bad greeting %v: %v", buf, err)
				return
			}
			if _, err := c.Write([]byte{5, tc.reply}); err != nil {
				done <- err
				return
			}
			if n, err := c.Read(buf[:]); n != 0 || err != io.EOF {
				done <- errors.New("unexpected data after greeting")
				return
			}
			done <- nil
		}()
		r, err := s.dispatch("localPort/check", nil)
		if err != nil || r != (localPortResult{port, tc.state}) {
			t.Fatal(r, err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	_, busy := testPortListener(t)
	if err := s.engine.Start(`{"outbounds":[{"type":"direct","tag":"direct"}]}`); err != nil {
		t.Fatal(err)
	}
	defer s.engine.Stop()
	_, err = s.dispatch("settings/update", json.RawMessage(fmt.Sprintf(`{"settings":{"mixedPort":%d},"fields":["mixedPort"]}`, busy)))
	if err == nil || !strings.Contains(err.Error(), "local_port_busy") || !s.engine.IsRunning() || s.runtimeGen != 0 || s.store.Settings().MixedPort != port {
		t.Fatal("working runtime was interrupted", err)
	}
}

func TestMacLabToolsStatus(t *testing.T) {
	s := newIsolatedRPCServer(t)
	s.dataDir = t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	if appbundle.ResolveUserHome(s.dataDir) != home {
		t.Fatal("isolated home required")
	}
	expect := func(state string) {
		t.Helper()
		v, err := s.dispatch("localPort/tools", nil)
		if err != nil {
			t.Fatal(err)
		}
		list := v.([]appbundle.LocalToolStatus)
		if len(list) != 4 || list[0].ID != "git" || list[0].State != state {
			t.Fatal(list)
		}
		for _, item := range list {
			if item.State != "managed" && item.State != "stale" && item.Target != "" {
				t.Fatal("unexpected third-party value")
			}
		}
	}
	expect("off")
	for _, port := range []int{s.store.Settings().MixedPort, 65432} {
		raw := json.RawMessage(fmt.Sprintf(`{"id":"git","enable":true,"expectedPort":%d}`, port))
		if _, err := s.dispatch("apps/syncLocalTool", raw); err == nil || !strings.Contains(err.Error(), "local_port_not_ready") {
			t.Fatalf("stopped or stale target accepted: %v", err)
		}
		if _, err := os.Stat(filepath.Join(home, ".gitconfig")); !os.IsNotExist(err) {
			t.Fatal("a rejected link touched the Git config")
		}
	}
	expect("off")
	if err := appbundle.ApplyLocalToolSync("git", s.dataDir, true, s.store.Settings().MixedPort); err != nil {
		t.Fatal(err)
	}
	expect("managed")
	forget := json.RawMessage(`{"id":"git","confirm":true}`)
	if _, err := s.dispatch("localPort/forgetTool", forget); err == nil {
		t.Fatal("forgot a still-managed tool")
	}
	if _, err := s.dispatch("apps/syncLocalTool", json.RawMessage(`{"id":"git","enable":true,"retry":true}`)); err == nil {
		t.Fatal("retried without a confirmed port")
	}
	git := filepath.Join(home, ".gitconfig")
	if err := os.WriteFile(git+".lock", []byte("external lock"), 0600); err != nil {
		t.Fatal(err)
	}
	v, err := s.dispatch("settings/update", json.RawMessage(`{"settings":{"mixedPort":18159},"fields":["mixedPort"]}`))
	if err != nil || !v.(model.StateSnapshot).ToolSyncWarning || s.store.Settings().MixedPort != 18159 {
		t.Fatalf("expected successful switch with a tool warning: %v", err)
	}
	if err := os.Remove(git + ".lock"); err != nil {
		t.Fatal(err)
	}
	expect("stale")
	if _, err := s.dispatch("apps/syncLocalTool", json.RawMessage(`{"id":"git","enable":true,"retry":true,"expectedPort":18159}`)); err == nil {
		t.Fatal("retry accepted a stopped core")
	}
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[http]\nproxy = http://other.invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	expect("changed")
	if _, err := s.dispatch("localPort/forgetTool", json.RawMessage(`{"id":"git"}`)); err == nil {
		t.Fatal("forgot a changed tool without confirmation")
	}
	expect("changed")
	if _, err := s.dispatch("localPort/forgetTool", forget); err != nil {
		t.Fatal(err)
	}
	expect("off")
	if b, err := os.ReadFile(git); err != nil || string(b) != "[http]\nproxy = http://other.invalid\n" {
		t.Fatal("forget touched an external configuration")
	}
}
