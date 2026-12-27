package rpc

import "time"

// Inject a node delta at the same boundary as the tracker without opening sockets.
func (s *Server) accumulateProfileTraffic(profileID, txDelta, rxDelta int64) {
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()
	s.addNodeTrafficLocked(profileID, txDelta, rxDelta)
}

func (s *Server) settleTrafficSnapshot(now time.Time, flushProfile, flushDisk bool) error {
	s.trafficMu.Lock()
	defer s.trafficMu.Unlock()
	return s.settleTrafficSnapshotLocked(now, flushProfile, flushDisk)
}
