package rpc

import (
	"context"
	"encoding/json"

	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func (s *Server) backupsCommands(probeCtx context.Context, method string, rawParams json.RawMessage) (any, error) {
	switch method {
	case "backup/export":
		raw, err := s.store.ExportBackupJSON()
		if err != nil {
			return nil, err
		}
		return map[string]any{"json": raw}, nil

	case "backup/import":
		var p struct {
			JSON string `json:"json"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := s.applyStagedRuntimeMutation("backup import", func(staged *store.Store) (bool, error) {
			if err := staged.ImportBackupJSON(p.JSON); err != nil {
				return false, err
			}
			return true, nil
		}); err != nil {
			return nil, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return snap, nil

	case "sync/test":
		return s.handleSyncTest()

	case "sync/inspect":
		return s.handleSyncInspect()

	case "sync/push":
		var p struct {
			Token string `json:"token"`
		}
		if len(rawParams) > 0 && json.Unmarshal(rawParams, &p) != nil {
			return nil, errBackupInvalid
		}
		s.backupMu.Lock()
		defer s.backupMu.Unlock()
		return s.handleSyncPushContext(probeCtx, p.Token, "")

	case "sync/pull":
		return s.handleSyncPull()

	}
	return unknownCommand(method)
}
