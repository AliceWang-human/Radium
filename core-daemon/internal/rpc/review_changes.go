package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// Compare both effective configs. This also sees DNS rules and overrides.
// If either cannot be inspected, retain the normal validation/reload path.
func (s *Server) ruleSetsAffectRuntime(previous []engine.RuleSetFileBackup, candidate string) bool {
	active := s.activeConfigJSON
	refs := map[string]bool{}
	var collect func(any)
	collect = func(v any) {
		switch x := v.(type) {
		case string:
			name := strings.ToLower(filepath.Base(x))
			refs[name] = true
			if ext := filepath.Ext(name); ext == ".srs" || ext == ".json" {
				refs[strings.TrimSuffix(name, ext)] = true
			}
		case []any:
			for _, child := range x {
				collect(child)
			}
		case map[string]any:
			for _, child := range x {
				collect(child)
			}
		}
	}
	for _, raw := range []string{active, candidate} {
		var doc map[string]any
		if json.Unmarshal([]byte(raw), &doc) != nil || doc == nil {
			return true
		}
		collect(doc)
	}
	for _, old := range previous {
		if !refs[strings.ToLower(old.Tag)] {
			continue
		}
		if active != candidate {
			return true
		}
		now := s.rules.BackupLocalFiles(old.Tag)
		if old.Err() != nil || now.Err() != nil || old.HasSrs != now.HasSrs || old.HasJson != now.HasJson || !bytes.Equal(old.SrsData, now.SrsData) || !bytes.Equal(old.JsonData, now.JsonData) {
			return true
		}
	}
	return false
}

func switchExitNode(status model.TailscaleStatusSnapshot, target string, change func(context.Context, string) error, persist func() error) error {
	if !status.EndpointActive {
		return persist()
	}
	old := ""
	if status.ExitNode != nil {
		old = status.ExitNode.StableID
	}
	apply := func(id string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return change(ctx, id)
	}
	if err := apply(target); err != nil {
		return err
	}
	if err := persist(); err != nil {
		if restore := apply(old); restore != nil {
			return errors.New("tailscale_exit_restore_failed")
		}
		return err
	}
	return nil
}
