package rpc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacIdleEgressChecksActualCoreState(t *testing.T) {
	s := newIsolatedRPCServer(t)
	calls := 0
	lookup := func(context.Context) (*model.EgressIpInfo, error) {
		calls++
		return &model.EgressIpInfo{IP: "192.0.2.31", Org: "Example Network", IsDirect: true}, nil
	}
	if v, err := s.inspectIdleEgress(context.Background(), lookup); err != nil || v.Org != "Example Network" {
		t.Fatalf("unexpected result %v %v", v, err)
	}
	checkBlocked := func() {
		t.Helper()
		if v, err := s.inspectIdleEgress(context.Background(), lookup); v != nil || !errors.Is(err, errMacServiceBusy) || calls != 1 {
			t.Fatalf("unexpected idle lookup: calls=%d result=%v err=%v", calls, v, err)
		}
	}
	s.state = model.StateRunning
	checkBlocked()
	s.state = model.StateStopped
	for _, flag := range []*bool{&s.activeSysProxy, &s.tunActive, &s.macStopDeferred, &s.wantRunningAfterRecovery, &s.pendingHeal.active, &s.pendingResume.active} {
		*flag = true
		checkBlocked()
		*flag = false
	}
	s.proxyRecoveryPending.Store(true)
	checkBlocked()
	s.proxyRecoveryPending.Store(false)
	s.macStops.Store(1)
	checkBlocked()
	s.macStops.Store(0)
	s.coreCleanup = make(chan struct{})
	checkBlocked()
}

func TestMacIdleEgressDiscardsLateResponses(t *testing.T) {
	s := newIsolatedRPCServer(t)
	started := make(chan struct{})
	result := make(chan bool, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		info, err := s.inspectIdleEgress(ctx, func(ctx context.Context) (*model.EgressIpInfo, error) {
			close(started)
			<-ctx.Done()
			return &model.EgressIpInfo{IP: "192.0.2.31", IsDirect: true}, nil
		})
		result <- info == nil && errors.Is(err, errMacServiceBusy)
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("lookup never started")
	}
	if _, err := s.inspectIdleEgress(ctx, nil); !errors.Is(err, errMacServiceBusy) {
		t.Fatal("concurrent check should have been refused")
	}
	s.opMu.Lock()
	// Use the actual Start path, with an existing cleanup to avoid any network access.
	s.coreCleanup = make(chan struct{})
	_ = s.startCoreWithOptionsLocked(nil, startCoreOptions{})
	s.opMu.Unlock()
	select {
	case ok := <-result:
		if !ok {
			t.Fatal("stale IP accepted")
		}
	case <-ctx.Done():
		t.Fatal("start failed to cancel outstanding request")
	}
}
