package rpc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacURLTestCancelInWireOrder(t *testing.T) {
	s := newTestRPCServer(t)
	batch := func(params string) func() (any, error) {
		return s.streamDispatch(Request{Method: "urltest/batch", Params: json.RawMessage(params)})
	}
	cancel := func(params string) func() (any, error) {
		return s.streamDispatch(Request{Method: "urltest/cancel", Params: json.RawMessage(params)})
	}
	check := func(worker func() (any, error), key string, want any) {
		t.Helper()
		res, err := worker()
		if err != nil || res.(map[string]any)[key] != want {
			t.Fatalf("expected %s=%v, got result %v, error %v", key, want, res, err)
		}
	}

	// Empty store: any non-cancelled request returns tested=0, so these
	// assertions distinguish true cancellation from a successful no-op.
	first := batch(`{"probeId":1,"profileIds":[11,12]}`)
	singleA := batch(`{"probeId":2,"profileIds":[11]}`)
	singleB := batch(`{"probeId":3,"profileIds":[12]}`)
	stop := cancel(`{"probeId":1}`)
	next := batch(`{"probeId":4,"profileIds":[13,14]}`)
	check(first, "cancelled", true)
	check(singleB, "tested", 0)
	check(stop, "cancelled", true)
	check(cancel(`{"probeId":1}`), "cancelled", false)
	check(singleA, "tested", 0)
	if s.urlTestBatch == nil || s.urlTestBatch.id != 4 || s.macProbeContext().Err() != nil {
		t.Fatal("late completion/cancel invalidated newer or unrelated work")
	}
	check(next, "tested", 0)
	if s.urlTestBatch != nil {
		t.Fatal("finished batch leaked the cancel handle")
	}
	check(cancel(""), "cancelled", false)

	old := batch(`{"probeId":5,"profileIds":[11,12]}`)
	current := batch(`{"probeId":6,"profileIds":[13,14]}`)
	check(old, "cancelled", true)
	if _, err := cancel(`{"probeId":"bad id"}`)(); err == nil {
		t.Fatal("malformed cancellation accepted")
	}
	check(cancel(""), "cancelled", true)
	check(current, "cancelled", true)
	if s.urlTestBatch != nil {
		t.Fatal("cancelled batch leaked the cancel handle")
	}
}

func TestMacURLTestCancelInFlightPreservesLatencies(t *testing.T) {
	// Hold the SOCKS handshake open on a private loopback socket. No proxy,
	// upstream DNS lookup or system network change is required.
	s := newTestRPCServer(t)
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err = s.store.UpdateSettings(func(st *model.AppSettings) {
		st.UrlTestUrl = "http://127.0.0.1:1/test"
		st.UrlTestConcurrency = 1
	}); err != nil {
		t.Fatal(err)
	}
	cfg := model.DefaultProxyConfig()
	cfg.Protocol, cfg.Server, cfg.ServerPort = model.ProtocolSOCKS5, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port
	nodes, err := s.store.AddProfiles(1, []model.ProxyProfile{
		{Name: "a", Protocol: cfg.Protocol, Config: cfg},
		{Name: "b", Protocol: cfg.Protocol, Config: cfg},
	})
	if err != nil || len(nodes) != 2 {
		t.Fatalf("profiles: %v", err)
	}
	for _, node := range nodes {
		s.store.SetProfileLatencyMemory(node.ID, 55)
	}
	var events bytes.Buffer
	cc := &clientConn{writer: &events, authed: true}
	s.clients = map[*clientConn]struct{}{cc: {}}
	raw := fmt.Sprintf(`{"probeId":73,"profileIds":[%d,%d]}`, nodes[0].ID, nodes[1].ID)
	work := s.streamDispatch(Request{Method: "urltest/batch", Params: json.RawMessage(raw)})
	done := make(chan error, 1)
	go func() {
		res, err := work()
		if err == nil && res.(map[string]any)["cancelled"] != true {
			err = fmt.Errorf("batch result: %v", res)
		}
		done <- err
	}()
	if err = ln.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	conn, err := ln.Accept()
	if err != nil {
		_, _ = s.cancelURLTest(nil)
		t.Fatalf("no handshake attempt: %v, batch: %v", err, <-done)
	}
	defer conn.Close()
	if _, err = s.dispatch("urltest/cancel", json.RawMessage(`{"probeId":73}`)); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation blocked until the probe timeout")
	}
	for _, node := range nodes {
		profile, _ := s.store.GetProfile(node.ID)
		if profile.LatencyMs != 55 {
			t.Fatal("cancellation overwrote last known latency")
		}
	}
	if s.urlTestBatch != nil || bytes.Contains(events.Bytes(), []byte("event/urlTestResult")) {
		t.Fatal("cancelled work leaked state or reported a spurious timeout")
	}
}
