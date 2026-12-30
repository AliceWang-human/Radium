package store

import (
	"crypto/sha256"
	"encoding/json"
	"path/filepath"

	"github.com/hacrubin/hacbox/core-daemon/internal/userfile"
)

// Checkpoints contain only absolute counters for the current encrypted config.
// Edits, explicit saves and normal stops still produce a standalone state file.
type profileCheckpoint struct {
	Base   [sha256.Size]byte  `json:"base"`
	Totals map[int64][2]int64 `json:"totals"`
}

func (s *Store) checkpointPath() string {
	return filepath.Join(filepath.Dir(s.filePath), "radium-node-totals.json")
}

func (s *Store) CheckpointProfileTraffic() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.profileTrafficDirty || s.staged {
		return nil
	}
	if s.seal == nil || !stateUnchanged(s.filePath, s.seal.previous) {
		return errStateBusy
	}
	if err := s.seal.verifyDeviceKey(filepath.Dir(s.filePath)); err != nil {
		return err
	}
	raw, err := json.Marshal(profileCheckpoint{s.seal.base, s.profileTrafficLocked()})
	if err != nil {
		return err
	}
	encoded, err := s.seal.encode(raw)
	if err != nil {
		return err
	}
	if err := userfile.ReplaceSynced(s.checkpointPath(), encoded); err != nil {
		return err
	}
	s.profileTrafficDirty = false
	s.profileCheckpointed = true
	if s.onMutate != nil {
		s.onMutate()
	}
	return nil
}

func (s *Store) loadProfileCheckpoint() {
	raw, info, err := loadStateFile(s.checkpointPath())
	if err != nil || info == nil {
		return
	}
	plain, err := s.seal.decode(raw)
	var saved profileCheckpoint
	if err != nil || json.Unmarshal(plain, &saved) != nil || saved.Base != s.seal.base {
		return
	}
	for i := range s.data.Profiles {
		p := &s.data.Profiles[i]
		if pair, ok := saved.Totals[p.ID]; ok {
			p.TxBytes, p.RxBytes = pair[0], pair[1]
		}
	}
	s.profileCheckpointed = true
}
