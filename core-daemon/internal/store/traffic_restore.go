package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"reflect"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/userfile"
)

// Profile IDs are strictly positive. The zero bucket holds local history
// whose original endpoint cannot be identified safely after a restore.
const archivedNodeID int64 = 0

// Keep the pre-restore counters intact until the new configuration is durable.
// Only the random transaction ID and numeric moves go into the traffic file.
type trafficRestore struct {
	ID    string          `json:"id"`
	Moves map[int64]int64 `json:"moves"`
}

// OpenTrafficStore resolves an interrupted restore before the server is able
// to serve a query or accept a new traffic sample.
func (st *Store) OpenTrafficStore() *TrafficStore {
	ts := OpenTrafficStore(filepath.Dir(st.filePath))
	if plan := ts.data.PendingRestore; plan != nil {
		st.mu.RLock()
		committed := plan.ID != "" && plan.ID == st.data.TrafficRestoreID
		st.mu.RUnlock()
		if committed {
			ts.moveHistory(plan.Moves)
		}
		ts.data.PendingRestore = nil
		ts.dirty = true
	}
	return ts
}

type trafficKey [sha256.Size]byte

// Use the same normalized protocol configuration as deduplication, including
// credentials. Neither the configuration nor its fingerprint is persisted here.
func trafficKeys(profiles []model.ProxyProfile) (map[int64]trafficKey, map[trafficKey]int64) {
	keys := make(map[int64]trafficKey, len(profiles))
	unique := make(map[trafficKey]int64, len(profiles))
	for _, p := range profiles {
		config := ProfileConfigFingerprint(p.Config)
		if p.ID <= 0 || config == "" {
			continue
		}
		key := sha256.Sum256([]byte(string(p.Protocol) + "\x00" + config))
		keys[p.ID] = key
		if _, seen := unique[key]; seen {
			unique[key] = 0 // ambiguous even if there are more than two copies
		} else {
			unique[key] = p.ID
		}
	}
	return keys, unique
}

// restoreSources maps each new ID to its prior local endpoint. A matching
// ID alone is insufficient, and a renumbered endpoint must be unambiguous
// in both snapshots. Use one decision for history, counters and selection.
func restoreSources(before, after *persistedData) map[int64]int64 {
	sources := make(map[int64]int64)
	oldKeys, oldUnique := trafficKeys(before.Profiles)
	newKeys, newUnique := trafficKeys(after.Profiles)
	sameTargets := maps.Equal(oldKeys, newKeys) && reflect.DeepEqual(before.PolicyGroups, after.PolicyGroups)
	for _, p := range before.Profiles {
		id := p.ID
		// A chain can have the same numeric references but different targets.
		if (len(p.Config.ChainHops) > 0 || p.Config.DetourRef != "") && !sameTargets {
			continue
		}
		key, known := oldKeys[id]
		if !known {
			continue
		}
		if k, ok := newKeys[id]; ok && k == key {
			sources[id] = id
		} else if oldUnique[key] == id && newUnique[key] > 0 {
			sources[newUnique[key]] = id
		}
	}
	return sources
}

func restoreMoves(sources map[int64]int64, daily map[string]map[int64]model.NodeTrafficTotal) map[int64]int64 {
	// Include deleted profiles as well: a restore can lower NextProfileID.
	moves := make(map[int64]int64)
	for _, nodes := range daily {
		for id := range nodes {
			if id > 0 {
				moves[id] = archivedNodeID
			}
		}
	}
	if len(moves) == 0 {
		return nil
	}
	for next, prior := range sources {
		if _, recorded := moves[prior]; !recorded {
			continue
		}
		if prior == next {
			delete(moves, prior)
		} else {
			moves[prior] = next
		}
	}
	return moves
}

// Build new buckets in one pass so swaps and collisions cannot overwrite rows.
// Never install subscription redirects: the old engine has already stopped.
func (s *TrafficStore) moveHistory(moves map[int64]int64) {
	for day, nodes := range s.data.DailyNodes {
		next := make(map[int64]model.NodeTrafficTotal, len(nodes))
		for id, row := range nodes {
			if target, ok := moves[id]; ok {
				id = target
			}
			total := next[id]
			total.TxBytes += row.TxBytes
			total.RxBytes += row.RxBytes
			next[id] = total
		}
		s.data.DailyNodes[day] = next
	}
}

// CommitRestore coordinates the confirmed, stopped-core import with the local
// history. A failed prepare never publishes configuration. A failed commit
// never changes attribution, even if cleaning up the intent also fails.
func (s *TrafficStore) CommitRestore(view *Store, commit func() error) error {
	if s == nil {
		return commit()
	}
	if view == nil || !view.staged || view.stageBase == nil {
		return errors.New("traffic restore requires a staged configuration")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return s.loadErr
	}
	sources := view.measurementSources
	if sources == nil && len(s.data.DailyNodes) != 0 {
		sources = restoreSources(view.stageBase, &view.data)
	}
	moves := restoreMoves(sources, s.data.DailyNodes)
	if len(moves) > 0 {
		intent := s.data
		intent.PendingRestore = &trafficRestore{ID: rand.Text(), Moves: moves}
		raw, err := json.Marshal(intent)
		if err != nil {
			return err
		}
		if err := userfile.ReplaceSynced(s.filePath, raw); err != nil {
			return err
		}
		view.data.TrafficRestoreID = intent.PendingRestore.ID
	}
	err := commit()
	if err == nil {
		s.redirects = nil
		if len(moves) > 0 {
			s.moveHistory(moves)
		}
	}
	if len(moves) > 0 {
		// The intent already covers a crash here. If compaction fails, retry
		// on the next regular Flush instead of reporting a false rollback.
		s.dataGen++
		raw, marshalErr := json.Marshal(s.data)
		s.dirty = marshalErr != nil || userfile.ReplaceSynced(s.filePath, raw) != nil
	}
	return err
}
