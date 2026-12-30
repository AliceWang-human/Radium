package outboundgroup

import (
	"bufio"
	"context"
	"errors"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestProbeQueueSwitchesNetwork(t *testing.T) {
	var q probeQueue
	live := q.begin(t.Context(), false)
	if q.begin(t.Context(), false) != nil || live.Err() != nil {
		t.Fatal("tick interrupted active round")
	}
	discarded, cancel := context.WithCancel(t.Context())
	if q.begin(discarded, true) != nil || live.Err() == nil {
		t.Fatal("network change lost")
	}
	for range 20 {
		if q.begin(t.Context(), true) != nil {
			t.Fatal("overlapping batch")
		}
	}
	cancel()
	second := q.finish()
	if second == nil || second.Err() != nil {
		t.Fatal("missing latest interface")
	}
	if q.finish() != nil {
		t.Fatal("duplicate probe")
	}
	live = q.begin(t.Context(), false)
	q.stop()
	if live.Err() == nil || q.finish() != nil || q.begin(t.Context(), true) != nil {
		t.Fatal("started after close")
	}
}

type healthOutbound struct {
	outbound.Adapter
	unavailable bool
}

func (o *healthOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("target unavailable")
}
func (o *healthOutbound) DialContext(_ context.Context, _ string, dest M.Socksaddr) (net.Conn, error) {
	if dest.Fqdn != "check.invalid" || o.unavailable {
		return nil, errors.New("target unavailable")
	}
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		if _, err := http.ReadRequest(bufio.NewReader(server)); err == nil {
			time.Sleep(2 * time.Millisecond)
			_, _ = io.WriteString(server, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
		}
	}()
	return client, nil
}
func TestFallbackConfirmsFailures(t *testing.T) {
	for _, down := range []bool{false, true} {
		f := &Fallback{ctx: t.Context(), logger: log.NewNOPFactory().Logger(), link: "http://check.invalid/", history: urltest.NewHistoryStorage(), interruptGroup: interrupt.NewGroup()}
		for _, name := range []string{"first", "other"} {
			f.outbounds = append(f.outbounds, &healthOutbound{outbound.NewAdapter("test", name, []string{"tcp", "udp"}, nil), down && name == "first"})
			f.history.StoreURLTestHistory(name, &adapter.URLTestHistory{Time: time.Now(), Delay: 25})
		}
		f.performUpdateCheck()
		run := f.probes.begin(t.Context(), false)
		if _, err := f.URLTest(t.Context()); err == nil || run.Err() != nil {
			t.Fatal("busy probe must be reported")
		}
		f.probes.finish()
		if _, err := f.DialContext(t.Context(), "tcp", M.ParseSocksaddr("target.invalid:443")); err == nil {
			t.Fatal("expected dial failure")
		}
		deadline := time.Now().Add(2 * time.Second)
		for {
			f.probes.mu.Lock()
			done := f.probes.cancel == nil
			f.probes.mu.Unlock()
			if done {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("recheck stalled")
			}
			time.Sleep(time.Millisecond)
		}
		if changed := f.Selected("tcp").Tag() == "other"; changed != down {
			t.Errorf("switched=%t, node unavailable=%t", changed, down)
		}
	}
}
