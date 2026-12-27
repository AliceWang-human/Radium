package rpc

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestBackgroundHandoff(t *testing.T) {
	s := newTestRPCServer(t)
	var denyRestore atomic.Bool
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		enable:   func(string, int, []string, string) error { return nil },
		disable: func(string) error {
			if denyRestore.Load() {
				return errors.New("simulated busy preferences")
			}
			return nil
		},
	}
	defer s.Shutdown()
	s.execPath = filepath.Join(s.dataDir, "test-core")
	if err := os.WriteFile(s.execPath, []byte("test core"), 0600); err != nil {
		t.Fatal(err)
	}
	service := filepath.Join(s.dataDir, "service-endpoint.json")
	if err := os.WriteFile(service, []byte("existing service"), 0600); err != nil {
		t.Fatal(err)
	}
	endpoint := filepath.Join(s.dataDir, "background-endpoint.json")
	owner, daemon := net.Pipe()
	defer owner.Close()
	defer daemon.Close()
	done := make(chan error, 1)
	go func() { done <- s.ServeStdio(daemon, daemon) }()

	// Keep the decoder's buffered bytes between calls. As in the desktop
	// client, status events can precede the matching exit acknowledgement.
	readers := make(map[net.Conn]*json.Decoder)
	nextID := 0
	call := func(conn net.Conn, method, token string, wantCode int) Response {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		if readers[conn] == nil {
			readers[conn] = json.NewDecoder(conn)
		}
		nextID++
		req := Request{JSONRPC: "2.0", ID: nextID, Method: method}
		if token != "" {
			req.Params, _ = json.Marshal(map[string]string{"token": token})
		}
		if err := json.NewEncoder(conn).Encode(req); err != nil {
			t.Fatal(err)
		}
		for {
			var frame struct {
				Response
				Method string `json:"method"`
			}
			if err := readers[conn].Decode(&frame); err != nil {
				t.Fatalf("%s: %v", method, err)
			}
			if frame.ID == nil && frame.Method == "event/coreState" && frame.Error == nil {
				continue
			}
			if frame.ID != float64(nextID) || frame.Method != "" ||
				(wantCode == 0 && frame.Error != nil) ||
				(wantCode != 0 && (frame.Error == nil || frame.Error.Code != wantCode)) {
				t.Fatalf("%s: unexpected frame id=%v method=%q error=%v", method, frame.ID, frame.Method, frame.Error)
			}
			if wantCode == 0 && strings.HasPrefix(method, "core/") && frame.Result != true {
				t.Fatalf("%s: missing affirmative response", method)
			}
			return frame.Response
		}
	}
	call(owner, "core/prepareBackground", "", -32000)
	s.opMu.Lock()
	s.state = model.StateRunning
	s.opMu.Unlock()
	call(owner, "core/prepareBackground", "", 0)
	s.broadcast("event/stats", nil)
	call(owner, "core/cancelBackground", "", 0)
	s.broadcast("event/stats", nil)
	var event Notification
	if err := readers[owner].Decode(&event); err != nil || event.Method != "event/stats" {
		t.Fatal("cancelled handoff did not resume notifications")
	}
	if _, err := os.Stat(endpoint); !os.IsNotExist(err) {
		t.Fatal("cancelled handoff left an endpoint")
	}
	call(owner, "core/prepareBackground", "", 0)
	raw, err := os.ReadFile(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	var ep ServiceEndpointFile
	if json.Unmarshal(raw, &ep) != nil || ep.Token == "" || ep.PID != os.Getpid() {
		t.Fatal("invalid endpoint")
	}
	_ = owner.Close()
	dial := func() net.Conn {
		c, err := net.DialTimeout("tcp4", ep.Addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	unknown := dial()
	call(unknown, "core/exitBackground", "", -32001)
	_ = unknown.Close()
	resumed := dial()
	defer resumed.Close()
	auth, _ := call(resumed, "auth", ep.Token, 0).Result.(map[string]any)
	if auth["ok"] != true || auth["background"] != true || auth["pid"] != float64(ep.PID) {
		t.Fatal("did not reconnect to the original background owner")
	}
	if model.IsMacRelease() {
		denyRestore.Store(true)
		rejected := call(resumed, "core/exitBackground", "", -32000)
		denyRestore.Store(false)
		if rejected.Error.Message != strings.TrimSuffix(macRestoreFailed, ": ") ||
			rejected.Error.Data == nil || rejected.Error.Data.Code != rejected.Error.Message {
			t.Fatalf("unexpected exit failure: %v", rejected.Error)
		}
		if current, err := os.ReadFile(endpoint); err != nil || string(current) != string(raw) {
			t.Fatal("failed restore retired the background endpoint")
		}
	}
	ping, _ := call(resumed, "ping", "", 0).Result.(map[string]any)
	if ping["pong"] != true {
		t.Fatal("background transport unavailable before exit")
	}
	call(resumed, "core/exitBackground", "", 0)
	select {
	case err := <-done:
		if err != nil && err != io.EOF {
			t.Fatal(err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("user daemon did not exit")
	}
	if _, err := os.Stat(endpoint); !os.IsNotExist(err) {
		t.Fatal("background endpoint leaked")
	}
	if raw, err := os.ReadFile(service); err != nil || string(raw) != "existing service" {
		t.Fatal("user daemon must not replace the installed service endpoint")
	}
}

func TestBackgroundShutdownOwnership(t *testing.T) {
	for _, replace := range []bool{false, true} {
		s := newTestRPCServer(t)
		s.execPath = filepath.Join(s.dataDir, "test-core")
		if err := os.WriteFile(s.execPath, []byte("test core"), 0600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(s.dataDir, "background-endpoint.json")
		ln, err := s.openEndpoint(path)
		if err != nil {
			t.Fatal(err)
		}
		if replace {
			if err := publishEndpoint(path, []byte("replacement")); err != nil {
				t.Fatal(err)
			}
		}
		s.Shutdown()
		raw, err := os.ReadFile(path)
		if replace && (err != nil || string(raw) != "replacement") {
			t.Fatal("shutdown removed another owner's endpoint")
		}
		if !replace && !os.IsNotExist(err) {
			t.Fatal("shutdown left its own endpoint on disk")
		}
		if err := ln.Close(); err == nil {
			t.Fatal("shutdown leaked the reserved listener")
		}
		if _, err := s.openEndpoint(path); err == nil {
			t.Fatal("published another endpoint during shutdown")
		}
	}
}
