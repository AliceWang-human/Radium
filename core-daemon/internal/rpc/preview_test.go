package rpc

import (
	"context"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"testing"
	"time"
)

func TestPreviewWaitsForRulePublication(t *testing.T) {
	s := newTestRPCServer(t)
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) { st.OutboundMode = "DIRECT" }); err != nil {
		t.Fatal(err)
	}
	s.ruleSetMu.Lock()
	start := make(chan struct{})
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		close(start)
		_, err := s.coreCommands(ctx, "core/previewConfig", nil)
		done <- err
	}()
	<-start
	select {
	case <-done:
		s.ruleSetMu.Unlock()
		t.Fatal("preview read mid-publication")
	case <-time.After(25 * time.Millisecond):
	}
	cancel()
	s.ruleSetMu.Unlock()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("lost cancellation %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("preview stayed locked")
	}
	raw, err := s.coreCommands(t.Context(), "core/previewConfig", nil)
	if err != nil || raw.(map[string]any)["valid"] != true {
		t.Fatalf("preview after publication: %v", err)
	}
}
