package rpc

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

type trafficSampler struct {
	previous model.CoreStatsSnapshot
	at       time.Time
}

func (s *trafficSampler) sample(now time.Time, current model.CoreStatsSnapshot) model.CoreStatsSnapshot {
	previous := s.previous
	ms := now.Sub(s.at).Milliseconds()
	if current.TrackerID != previous.TrackerID || !current.Running || !previous.Running {
		previous = model.CoreStatsSnapshot{}
		ms = 1000
	}
	if ms < 100 {
		ms = 1000
	}
	s.at, s.previous = now, current
	rate := func(total, before int64) int64 { return max(0, total-before) * 1000 / ms }
	current.ProxyUpRate = rate(current.ProxyUplinkTotal, previous.ProxyUplinkTotal)
	current.ProxyDownRate = rate(current.ProxyDownlinkTotal, previous.ProxyDownlinkTotal)
	current.DirectUpRate = rate(current.DirectUplinkTotal, previous.DirectUplinkTotal)
	current.DirectDownRate = rate(current.DirectDownlinkTotal, previous.DirectDownlinkTotal)
	current.UplinkRate = current.ProxyUpRate + current.DirectUpRate
	current.DownlinkRate = current.ProxyDownRate + current.DirectDownRate
	return current
}

// Map each connection's delta exactly once into both counter families. The
// selected node at poll time has no bearing on an already-open connection.
func (s *Server) recordTrafficLocked(now time.Time, apps []model.AppTrafficDelta, domains []model.DomainTrafficDelta) {
	for _, a := range apps {
		s.addNodeTrafficLocked(a.ProfileID, a.ProxyUp, a.ProxyDown)
	}
	if s.traffic != nil {
		s.traffic.Record(now, apps)
		s.traffic.RecordDomains(now, domains)
	}
}
func (s *Server) addNodeTrafficLocked(id, up, down int64) {
	if id <= 0 || up <= 0 && down <= 0 {
		return
	}
	if s.traffic != nil {
		id = s.traffic.CurrentNode(id)
	}
	if s.pendingProfileTraffic == nil {
		s.pendingProfileTraffic = make(map[int64][2]int64)
	}
	old := s.pendingProfileTraffic[id]
	s.pendingProfileTraffic[id] = [2]int64{old[0] + max(up, 0), old[1] + max(down, 0)}
}

func (s *Server) collectLocked(now time.Time, source *engine.TrafficTracker) {
	if source == nil {
		return
	}
	apps, domains := source.DrainTrafficDeltas()
	s.recordTrafficLocked(now, apps, domains)
}
func (s *Server) projectLocked() {
	if s.store != nil && len(s.pendingProfileTraffic) > 0 {
		s.store.ProjectProfileTraffic(s.pendingProfileTraffic)
		s.pendingProfileTraffic = nil
	}
}
func (s *Server) persistTraffic(profiles, history bool) error {
	var err error
	if profiles && s.store != nil {
		err = s.store.FlushProfileTraffic()
	}
	if history && s.traffic != nil {
		err = errors.Join(err, s.traffic.Flush())
	}
	return err
}

// The synchronous path is reserved for explicit data transactions. A chart
// read never performs I/O. Periodic and terminal saves share a coalescing writer.
func (s *Server) settleTrafficSnapshotLocked(now time.Time, flushProfile, flushDisk bool) error {
	s.collectLocked(now, s.engine.TrafficSource())
	if flushProfile {
		s.projectLocked()
	}
	return s.persistTraffic(flushProfile, flushDisk)
}

type trafficWriter struct {
	mu     sync.Mutex
	done   chan struct{}
	again  bool
	full   bool
	failed atomic.Bool
}

func (s *Server) reportTrafficFailure() {
	if !s.writer.failed.Swap(true) && s.engine != nil {
		s.engine.LogHub().AppendSystem(3, "traffic_persist_pending")
	}
}
func (s *Server) queueTrafficSave() <-chan struct{} {
	return s.enqueueTrafficWrite(false)
}

func (s *Server) enqueueTrafficWrite(full bool) <-chan struct{} {
	w := &s.writer
	w.mu.Lock()
	defer w.mu.Unlock()
	w.full = w.full || full
	if w.done != nil {
		w.again = true
		return w.done
	}
	done := make(chan struct{})
	w.done = done
	go func() {
		for {
			w.mu.Lock()
			final := w.full
			w.full = false
			w.mu.Unlock()
			s.trafficMu.Lock()
			s.projectLocked()
			s.trafficMu.Unlock()
			var err error
			if !final && s.store != nil {
				err = s.store.CheckpointProfileTraffic()
			}
			if s.persistTraffic(final, true) != nil || err != nil {
				s.reportTrafficFailure()
			} else {
				w.failed.Store(false)
			}
			w.mu.Lock()
			if !w.again {
				w.done = nil
				close(done)
				w.mu.Unlock()
				return
			}
			w.again = false
			w.mu.Unlock()
		}
	}()
	return done
}
func (s *Server) flushTrafficWithin(budget time.Duration) bool {
	select {
	case <-s.enqueueTrafficWrite(true):
		return !s.writer.failed.Load()
	case <-time.After(budget):
		s.reportTrafficFailure()
		return false
	}
}
func (s *Server) queryTraffic(period string, now time.Time) model.TrafficStatsResponse {
	if s.traffic == nil {
		return model.TrafficStatsResponse{Range: "day"}
	}
	if s.trafficMu.TryLock() {
		s.collectLocked(now, s.engine.TrafficSource())
		s.trafficMu.Unlock()
	}
	result := s.traffic.Query(period, now)
	result.PersistencePending = s.writer.failed.Load()
	return result
}

// Caller owns opMu. Release network resources first. A short-lived tracker
// can open and close entirely between monitor ticks, so drain after detaching.
func (s *Server) stopMeasured() error {
	source := s.engine.TrafficSource()
	err := s.engine.Stop()
	s.trafficMu.Lock()
	s.collectLocked(time.Now(), source)
	s.sampler = trafficSampler{}
	if source != nil && s.engine.PendingCleanup() != nil {
		s.detachedTraffic = source
	}
	s.trafficMu.Unlock()
	s.flushTrafficWithin(750 * time.Millisecond)
	return err
}
func (s *Server) finishDetachedTraffic() {
	s.trafficMu.Lock()
	s.collectLocked(time.Now(), s.detachedTraffic)
	s.detachedTraffic = nil
	s.trafficMu.Unlock()
	s.enqueueTrafficWrite(true)
}

// Publish node history only for a validated, committed subscription. A failed
// traffic flush remains dirty for the next poll and cannot undo a config commit.
func (s *Server) commitSubscription(commit func() error, remap map[int64]int64) error {
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()
	if err := commit(); err != nil {
		return err
	}
	s.remapTrafficLocked(remap)
	return nil
}

// Caller holds trafficMu. Pending per-profile samples and daily totals must
// be redirected at the same point, only after the store commit succeeds.
func (s *Server) remapTrafficLocked(remap map[int64]int64) {
	if len(remap) == 0 {
		return
	}
	if len(s.pendingProfileTraffic) > 0 {
		pending := make(map[int64][2]int64, len(s.pendingProfileTraffic))
		for id, pair := range s.pendingProfileTraffic {
			if next := remap[id]; next > 0 {
				id = next
			}
			total := pending[id]
			pending[id] = [2]int64{total[0] + pair[0], total[1] + pair[1]}
		}
		s.pendingProfileTraffic = pending
	}
	if s.traffic != nil {
		s.traffic.RemapNodes(remap)
		if err := s.traffic.Flush(); err != nil {
			s.reportTrafficFailure()
		}
	}
}

func (s *Server) resetTrafficAll(resetAppHistory, resetProfileCounters bool) error {
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()

	// Cut both projections at one point, before clearing just the requested
	// scope. Session totals are always the counters since the tracker started.
	now := time.Now()
	baseline := s.engine.Stats()
	s.collectLocked(now, s.engine.TrafficSource())
	s.collectLocked(now, s.detachedTraffic)
	var prevProfileTraffic map[int64][2]int64
	if resetProfileCounters {
		prevProfileTraffic = s.store.SnapshotProfileTraffic()
		if err := s.store.ResetAllProfileTraffic(); err != nil {
			return err
		}
	}
	if resetAppHistory && s.traffic != nil {
		if err := s.traffic.Reset(); err != nil {
			if resetProfileCounters {
				if rbErr := s.store.RestoreProfileTraffic(prevProfileTraffic); rbErr != nil {
					return fmt.Errorf("%w (rollback profile traffic failed: %v)", err, rbErr)
				}
			}
			return err
		}
	}
	// Commit in-memory generations and pending buffers only after persistent writes succeed.
	if resetProfileCounters {
		s.pendingProfileTraffic = nil
	}
	s.sampler = trafficSampler{baseline, now}
	return nil
}

func (s *Server) monitorLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	lastWall := time.Now().Round(0)
	tickCount := 0

	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			wallNow := now.Round(0)
			wallGap := wallNow.Sub(lastWall)
			lastWall = wallNow
			if shouldTreatAsSleepGap(wallGap) {
				s.HandlePowerEvent("resume", fmt.Sprintf("clock-gap-%ds", int(wallGap.Seconds())))
			}
			s.tickRecoveryWatchdog(wallNow)

			tickCount++
			s.trafficMu.Lock()
			stats := s.sampler.sample(now, s.engine.Stats())
			if stats.Running && tickCount%3 == 0 {
				s.collectLocked(wallNow, s.engine.TrafficSource())
			}
			s.trafficMu.Unlock()
			if stats.Running {
				s.broadcast("event/stats", stats)
				if tickCount%5 == 0 {
					s.observeProxy()
				}
			}
			if tickCount%10 == 0 && (stats.Running || s.writer.failed.Load()) {
				s.queueTrafficSave()
			}
		}
	}
}
