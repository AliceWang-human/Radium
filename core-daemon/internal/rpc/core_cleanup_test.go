package rpc

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// The engine tests exercise a real blocking Close. Here we deliver its
// timeout and completion signal directly to the RPC transition, without a
// live proxy, a TUN device, or a fault injection endpoint.
func TestRPCCleanupBlocksLifecycleUntilClose(t *testing.T) {
	s := newIsolatedRPCServer(t)
	restores := 0
	s.sysProxy = &sysProxyDriver{
		isActive: func() bool { return false },
		disable:  func(string) error { restores++; return nil },
	}
	done := make(chan struct{})
	s.opMu.Lock()
	s.state = model.StateRunning
	s.tunActive = true
	s.activeProfileID = 42
	s.activeProfile = "old profile"
	s.connectedSinceMs = 1
	s.publishEngineStoppedLocked(engine.ErrStopTimeout, done)
	cached := s.probeStatusSnapshot()
	idle := s.macRestoreIdleLocked()
	s.wantRunningAfterRecovery = true
	recoverable := s.isRecoveryTargetLocked()
	s.opMu.Unlock()
	if idle || recoverable || cached["coreCleanupPending"] != true || cached["state"] != string(model.StateStopping) {
		t.Fatalf("cleanup admitted restore/recovery or lost cached status: %t %t %v", idle, recoverable, cached)
	}
	st := s.stateSnapshot().Status
	if st.State != model.StateStopping || !st.CoreCleanupPending || st.TunActive || st.SystemProxyActive ||
		st.MacStopDeferred || st.ProxyRecoveryPending || st.ActiveProfileId != -1 || st.ActiveProfileName != "" ||
		st.ConnectedSinceMs != 0 || !strings.Contains(st.LastError, "core_stop_timeout") || !strings.Contains(st.LastError, "TUN") {
		t.Fatalf("incorrect status during cleanup: %+v", st)
	}
	raw, err := json.Marshal(st)
	if err != nil || !strings.Contains(string(raw), `"coreCleanupPending":true`) {
		t.Fatal("wire status omits pending cleanup")
	}
	if err := s.revokeMacService(func(string) error { t.Fatal("uninstall during cleanup"); return nil }); !errors.Is(err, errMacServiceBusy) {
		t.Fatalf("revoke during cleanup: %v", err)
	}
	for _, method := range []string{"core/stop", "core/stop", "core/start", "core/reload", "settings/update"} {
		if _, err := s.dispatch(method, json.RawMessage(`{}`)); !errors.Is(err, engine.ErrStopTimeout) {
			t.Fatalf("%s while cleanup pending returned %v", method, err)
		}
	}
	s.opMu.Lock()
	recoveryErr := s.recoverCoreLocked()
	s.opMu.Unlock()
	if !errors.Is(recoveryErr, engine.ErrStopTimeout) || restores != 0 || s.probeStatusSnapshot()["coreCleanupPending"] != true {
		t.Fatalf("unsafe recovery %v, restores %d", recoveryErr, restores)
	}
	close(done)
	awaitCleanStatus(t, s, st.StatusRevision, "")
	if err := s.stopCore(); err != nil {
		t.Fatalf("retry after completed close: %v", err)
	}
	if !s.macRestoreIdleLocked() {
		t.Fatal("core still blocks restore after cleanup")
	}
}

func TestRPCCleanupPreservesSubsequentError(t *testing.T) {
	s := newIsolatedRPCServer(t)
	s.sysProxy = &sysProxyDriver{isActive: func() bool { return false }}
	done := make(chan struct{})
	s.opMu.Lock()
	s.publishEngineStoppedLocked(engine.ErrStartTimeout, done)
	rev := s.statusRev
	s.lastError = "new diagnostic"
	s.opMu.Unlock()
	close(done)
	awaitCleanStatus(t, s, rev, "new diagnostic")
}

func awaitCleanStatus(t *testing.T, s *Server, after uint64, expectedError string) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		st := s.lastStatus.Load()
		if st != nil && st.StatusRevision > after && st.State == model.StateStopped && !st.CoreCleanupPending {
			raw, err := json.Marshal(st)
			if err != nil || !strings.Contains(string(raw), `"coreCleanupPending":false`) || st.LastError != expectedError {
				t.Fatalf("stale cleanup status after close: %+v", st)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("completion did not publish a clean status")
}
