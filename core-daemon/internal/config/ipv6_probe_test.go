package config

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestIPv6ProbeDowngrade(t *testing.T) {
	if EffectiveDirectIPv6Probed("ENABLE", true, ipv6ProbeHalfBroken) {
		t.Fatal("ENABLE+half-broken must downgrade directIPv6")
	}
	if !EffectiveDirectIPv6Probed("ENABLE", true, ipv6ProbeOK) || !EffectiveDirectIPv6Probed("ENABLE", true, ipv6ProbeUnknown) {
		t.Fatal("ENABLE+ok/unknown must keep directIPv6")
	}
	if !EffectiveDirectIPv6Probed("PREFER", true, ipv6ProbeHalfBroken) || !EffectiveDirectIPv6Probed("ONLY", false, ipv6ProbeHalfBroken) {
		t.Fatal("PREFER/ONLY must never be overridden")
	}
	if !EffectiveTunIPv6("ENABLE", true) {
		t.Fatal("TUN IPv6 retained on half-broken")
	}
}

func TestProbeIPv6OnceStates(t *testing.T) {
	cases := []struct {
		v6, v4 bool
		want   ipv6ProbeResult
	}{{true, true, ipv6ProbeOK}, {false, true, ipv6ProbeHalfBroken}, {false, false, ipv6ProbeUnknown}, {true, false, ipv6ProbeOK}}
	for _, tc := range cases {
		dial := func(_ context.Context, network, _ string) error {
			if (network == "tcp6" && tc.v6) || (network == "tcp4" && tc.v4) {
				return nil
			}
			return errors.New("blocked")
		}
		if got := probeIPv6Once(t.Context(), dial); got != tc.want {
			t.Fatalf("v6=%v v4=%v got %v want %v", tc.v6, tc.v4, got, tc.want)
		}
	}
}

func TestIPv6ProbeCancelsAndJoins(t *testing.T) {
	var exited atomic.Int32
	result := probeIPv6Once(t.Context(), func(ctx context.Context, network, addr string) error {
		defer exited.Add(1)
		if network == "tcp6" && addr == "[2400:3200::1]:443" {
			return nil
		}
		<-ctx.Done()
		return ctx.Err()
	})
	if result != ipv6ProbeOK || exited.Load() != 3 {
		t.Fatalf("result %v, exited %d", result, exited.Load())
	}
}

func TestIPv6ProbeOptInAndCache(t *testing.T) {
	settings := model.DefaultAppSettings()
	settings.Ipv6Mode = "ENABLE"
	settings.OutboundMode = "RULE"
	if ipv6ProbeEnabled(settings) {
		t.Fatal("default must not probe")
	}
	settings.CampusBootstrapEnabled = true
	if !ipv6ProbeEnabled(settings) {
		t.Fatal("compatible auto mode should permit startup probe")
	}
	for _, mode := range []string{"PREFER", "ONLY", "DISABLE"} {
		settings.Ipv6Mode = mode
		if ipv6ProbeEnabled(settings) {
			t.Fatal("explicit IPv6 choice must suppress probe")
		}
	}
	settings.Ipv6Mode = "ENABLE"
	settings.OutboundMode = "DIRECT"
	if ipv6ProbeEnabled(settings) {
		t.Fatal("direct mode must suppress probe")
	}
	var cache ipv6ReachabilityCache
	var calls atomic.Int32
	dial := func(ctx context.Context, network, addr string) error {
		calls.Add(1)
		if network == "tcp4" {
			return nil
		}
		return errors.New("blocked")
	}
	key := func() string { return "A" }
	cache.refresh(t.Context(), key, dial)
	cache.refresh(t.Context(), key, dial)
	if calls.Load() != 6 || cache.lookup("A") != ipv6ProbeHalfBroken || cache.lookup("B") != ipv6ProbeUnknown {
		t.Fatal("require two confirmations and cache only on matching network")
	}
	cache.expiry = time.Now().Add(-time.Millisecond)
	if cache.lookup("A") != ipv6ProbeUnknown {
		t.Fatal("expired cache must not downgrade")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cache.refresh(ctx, key, dial)
	if calls.Load() != 6 || cache.lookup("A") != ipv6ProbeUnknown {
		t.Fatal("cancelled lookup polluted cache")
	}
}

func TestIPv6ProbeConcurrentRefresh(t *testing.T) {
	var cache ipv6ReachabilityCache
	var calls atomic.Int32
	var moved atomic.Bool
	key := func() string {
		if moved.Load() {
			return "B"
		}
		return "A"
	}
	started := make(chan struct{})
	unblock := make(chan struct{})
	done := make(chan struct{})
	dial := func(ctx context.Context, network, addr string) error {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-unblock
		return nil
	}
	go func() {
		defer close(done)
		cache.refresh(t.Context(), key, dial)
	}()
	<-started
	cache.refresh(t.Context(), key, func(context.Context, string, string) error {
		t.Error("duplicate probe started")
		return nil
	})
	if cache.lookup("A") != ipv6ProbeUnknown {
		t.Error("incomplete probe should not affect config")
	}
	moved.Store(true)
	close(unblock)
	<-done
	if calls.Load() != 3 || cache.lookup("A") != ipv6ProbeUnknown || cache.lookup("B") != ipv6ProbeUnknown {
		t.Fatal("network changed during the probe; stale result should have been discarded")
	}
}
