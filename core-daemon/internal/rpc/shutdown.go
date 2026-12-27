package rpc

import (
	"errors"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// ShutdownReport contains no operating-system messages, endpoint names or paths.
// EOF, service callbacks and termination signals all observe one cleanup.
type ShutdownReport struct {
	RecoveryPending  bool
	TrafficPending   bool
	DeadlineExceeded bool
}

func (r ShutdownReport) Exit() (int, string) {
	switch {
	case r.DeadlineExceeded:
		return 75, "core_shutdown_timeout"
	case r.RecoveryPending && r.TrafficPending:
		return 70, "core_network_and_traffic_pending"
	case r.RecoveryPending:
		return 70, "core_network_recovery_pending"
	case r.TrafficPending:
		return 74, "core_traffic_persist_pending"
	default:
		return 0, ""
	}
}

func (s *Server) Shutdown() { s.ShutdownWithin(0) }
func (s *Server) ShutdownWithin(budget time.Duration) ShutdownReport {
	s.stopOnce.Do(func() {
		s.shutdownDone = make(chan struct{})
		s.operations.Close()
		if s.stopCh != nil {
			close(s.stopCh)
		}
		go func() {
			defer close(s.shutdownDone)
			s.shutdownResult = s.cleanup()
		}()
	})
	if budget <= 0 {
		<-s.shutdownDone
	} else {
		select {
		case <-s.shutdownDone:
		case <-time.After(budget):
			return ShutdownReport{DeadlineExceeded: true}
		}
	}
	return s.shutdownResult
}
func (s *Server) cleanup() ShutdownReport {
	defer s.closeEndpoint()
	s.cancelBackgroundProxy()
	s.clearDetachedProxyOnShutdown()
	s.clientsMu.Lock()
	for c := range s.clients {
		c.closeAsync()
	}
	s.clientsMu.Unlock()
	err := s.stopCore()
	if model.IsMacRelease() && err != nil && s.proxyRecoveryPending.Load() {
		// Reuse the normal owner-checked restore. Do not discard the recovery
		// record or force the user's network preferences after a failed retry.
		time.Sleep(150 * time.Millisecond)
		err = s.stopCore()
	}
	if errors.Is(err, engine.ErrStopTimeout) {
		if done := s.engine.PendingCleanup(); done != nil {
			select {
			case <-done:
				s.finishDetachedTraffic()
				err = nil
			case <-time.After(time.Second):
			}
		}
	}
	s.trafficMu.Lock()
	s.collectLocked(time.Now(), s.engine.TrafficSource())
	s.trafficMu.Unlock()
	return ShutdownReport{
		RecoveryPending: err != nil || s.proxyRecoveryPending.Load() || s.engine.IsRunning(),
		TrafficPending:  !s.flushTrafficWithin(1500 * time.Millisecond),
	}
}
