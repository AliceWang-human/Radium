package outboundgroup

import (
	"context"
	"testing"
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
