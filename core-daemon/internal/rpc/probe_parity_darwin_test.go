package rpc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacProbeLiveAndBatchParity(t *testing.T) {
	s := newTestRPCServer(t)
	var heads, gets atomic.Int32
	var transient, reject atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			heads.Add(1)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		gets.Add(1)
		switch {
		case transient.Swap(false):
			w.WriteHeader(http.StatusServiceUnavailable)
		case reject.Load():
			w.WriteHeader(http.StatusOK) // Captive portal, not the expected 204.
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer target.Close()

	// Provide a real loopback SOCKS server and a deliberately unavailable
	// live proxy. Measurements must use the profile, even when selected.
	port := s.store.Settings().MixedPort
	if err := s.engine.Start(fmt.Sprintf(`{"log":{"disabled":true},
	"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d}],
	"outbounds":[{"type":"direct","tag":"direct"},{"type":"block","tag":"proxy"}]}`, port)); err != nil {
		t.Fatal(err)
	}
	defer s.engine.Stop()
	var ids []int64
	for _, name := range []string{"first", "second"} {
		cfg := model.DefaultProxyConfig()
		cfg.Protocol = model.ProtocolSOCKS5
		cfg.Server = "127.0.0.1"
		cfg.ServerPort = port
		p, err := s.store.SaveProfile(model.ProxyProfile{GroupID: 1, Name: name, Config: cfg, Protocol: cfg.Protocol})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, p.ID)
	}
	_, err := s.store.UpdateSettings(func(o *model.AppSettings) {
		o.OutboundMode = "GLOBAL"
		o.PolicyGroupsEnabled = false
		o.SelectedProfileId = ids[0]
		o.UrlTestUrl = target.URL + "/generate_204"
		o.UrlTestConcurrency = 2
	})
	if err != nil {
		t.Fatal(err)
	}
	check := func(batch []int64, success bool, want int32) {
		t.Helper()
		before := gets.Load()
		reply, err := s.runUrlTestBatch(batch)
		if err != nil {
			t.Fatal(err)
		}
		results := reply.(map[string]any)["results"].(map[int64]int)
		for _, id := range batch {
			ms, ok := results[id]
			p, _ := s.store.GetProfile(id)
			if !ok || (ms > 0) != success || p.LatencyMs != ms {
				t.Fatalf("id=%d results=%v stored=%d", id, results, p.LatencyMs)
			}
		}
		if n := gets.Load() - before; n != want || heads.Load() != 0 {
			t.Fatalf("wanted %d GET, got %d GET, %d HEAD", want, n, heads.Load())
		}
	}
	check(ids[:1], true, 2)
	check(ids, true, 4)
	transient.Store(true)
	check(ids[:1], true, 3)
	reject.Store(true)
	check(ids[:1], false, 1) // a captive portal is not a transient failure
	// Now start the real selected transport. Leave the loopback fixture up
	// as its SOCKS server, and use an independent server for the client.
	client := newTestRPCServer(t)
	p, _ := s.store.GetProfile(ids[0])
	p.ID = 0
	p, err = client.store.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := client.store.UpdateSettings(func(o *model.AppSettings) {
		o.OutboundMode, o.SelectedProfileId, o.UrlTestUrl = "GLOBAL", p.ID, target.URL+"/generate_204"
		o.PolicyGroupsEnabled = false
	})
	if err != nil {
		t.Fatal(err)
	}
	built, _, err := client.buildCandidateRuntimeConfig(settings, settings.OverrideJson)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.engine.Start(built.ConfigJSON); err != nil {
		t.Fatal(err)
	}
	defer client.engine.Stop()
	client.state, client.activeBuilt, client.activeProfileID, client.activeConfigJSON = model.StateRunning, built, p.ID, built.ConfigJSON
	reject.Store(false)
	transient.Store(true)
	s = client
	check([]int64{p.ID}, true, 3)
	measured, _ := client.store.GetProfile(p.ID)
	if m := measured.Measurement.Timing; !m.Live || m.Retry == 0 || m.Startup != 0 {
		t.Fatalf("expected same live transport with retry, got %+v", m)
	}
	client.activeProfileID = -1
	check([]int64{p.ID}, true, 2)
	measured, _ = client.store.GetProfile(p.ID)
	if measured.Measurement.Timing.Live {
		t.Fatal("selected a different live proxy")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.runUrlTestBatchWithContext(ctx, urlTestRequest{ProfileIDs: ids[:1]}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled probe: %v", err)
	}
}

func TestMacProbePreserveSession(t *testing.T) {
	for _, p := range []model.ProxyProtocol{model.ProtocolWireGuard, model.ProtocolOpenVPN, model.ProtocolOpenConnect, model.ProtocolChain} {
		if !preferLiveProbe(model.ProxyProfile{Config: model.ProxyConfig{Protocol: p}}) {
			t.Fatalf("extra session for %v", p)
		}
	}
	if !preferLiveProbe(model.ProxyProfile{Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, DetourRef: "node:1"}}) {
		t.Fatal("detour session lost")
	}
}
