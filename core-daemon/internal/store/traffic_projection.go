package store

import (
	"maps"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// The staged map is immutable to the caller and is published only after a
// successful store commit, under the traffic writer's lock.
func (s *Store) MergedProfiles() map[int64]int64 { return maps.Clone(s.mergedProfiles) }

// The candidate includes the old totals. Under the live store lock, rebuild
// only the affected totals from the same source IDs, exactly once per ID.
// This covers both late samples and a counter reset during preflight.
func (s *Store) reconcileMergedTraffic(next *persistedData, base, live map[int64]*model.ProxyProfile) error {
	if len(s.mergedProfiles) == 0 {
		return nil
	}
	survivors := profilesByID(next.Profiles)
	summed := make(map[int64]bool)
	for from, to := range s.mergedProfiles {
		keep := survivors[to]
		if keep == nil || from == to || survivors[from] != nil {
			return ErrStagedRevisionConflict
		}
		for _, id := range []int64{from, to} {
			if live[id] == nil || base[id] == nil || !sameProfileEndpoint(*base[id], *live[id]) {
				return ErrStagedRevisionConflict
			}
		}
		if !summed[to] {
			keep.TxBytes, keep.RxBytes = live[to].TxBytes, live[to].RxBytes
			summed[to] = true
		}
		keep.TxBytes += live[from].TxBytes
		keep.RxBytes += live[from].RxBytes
	}
	return nil
}

// ProjectProfileTraffic folds an entire interval into the authoritative in-memory
// state. This is measurement data, so it does not invalidate open editors.
// Historic node IDs no longer in this store remain in TrafficStore only.
func (s *Store) ProjectProfileTraffic(deltas map[int64][2]int64) {
	if len(deltas) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Profiles {
		p := &s.data.Profiles[i]
		if d, ok := deltas[p.ID]; ok && (d[0] > 0 || d[1] > 0) {
			p.TxBytes += max(d[0], 0)
			p.RxBytes += max(d[1], 0)
			s.profileTrafficDirty = true
		}
	}
}

// All saves serialize on the same lock, including edits and imports. A
// successful edit also commits pending bytes. Retrying never adds them twice.
func (s *Store) FlushProfileTraffic() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.profileTrafficDirty && !s.profileCheckpointed {
		return nil
	}
	return s.saveLocked()
}
