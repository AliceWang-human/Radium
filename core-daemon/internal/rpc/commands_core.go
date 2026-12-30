package rpc

import (
	"context"
	"encoding/json"
	"os"

	"github.com/hacrubin/hacbox/core-daemon/internal/elevate"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func (s *Server) coreCommands(probeCtx context.Context, method string, rawParams json.RawMessage) (any, error) {
	switch method {
	case "core/start":
		if err := s.startCoreAt(s.macStopEpoch.Load(), rawParams); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "core/stop":
		if err := s.stopCore(); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "core/reload":
		if err := s.reloadCoreIfRunning(); err != nil {
			return nil, err
		}
		return s.stateSnapshot(), nil

	case "core/resetNetwork", "core/reclaimSystemProxy":
		return s.networkAction(method, rawParams)

	case "core/powerEvent":
		var p struct {
			Event  string `json:"event"`
			Source string `json:"source"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		s.HandlePowerEvent(p.Event, p.Source)
		return map[string]any{"ok": true}, nil

	case "core/checkConfig":
		var p struct {
			ConfigJson string `json:"configJson"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if err := s.engine.CheckConfig(p.ConfigJson); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil

	case "core/previewConfig":
		// A preview reads the same files that rule-set publication replaces.
		// Do not take the lifecycle lock while constructing a temporary core.
		s.ruleSetMu.Lock()
		defer s.ruleSetMu.Unlock()
		if err := probeCtx.Err(); err != nil {
			return nil, err
		}
		rev := s.store.ConfigRevision()
		var p struct {
			OverrideJson *string `json:"overrideJson"`
		}
		_ = json.Unmarshal(rawParams, &p)
		settings := s.store.Settings()
		ovJson := settings.OverrideJson
		if p.OverrideJson != nil {
			ovJson = *p.OverrideJson
		}
		previewSettings := settings
		previewSettings.Tailscale.AuthKey = ""
		built, _, err := s.buildCandidateRuntimeConfig(previewSettings, ovJson)
		if err != nil {
			return map[string]any{"configJson": "", "valid": false, "error": err.Error()}, nil
		}
		checkErr := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, settings.ExternalController, settings.TunEnabled)
		if rev != s.store.ConfigRevision() {
			return nil, ruleConflict()
		}
		errMsg := ""
		if checkErr != nil {
			errMsg = checkErr.Error()
		}
		return map[string]any{
			"configJson": built.ConfigJSON,
			"valid":      checkErr == nil,
			"error":      errMsg,
			"warnings":   built.Warnings,
		}, nil

	case "privilege/status":
		return elevate.Status(s.execPath), nil

	case "privilege/install":
		if err := elevate.RequestInstallService(s.execPath, s.dataDir, s.rulesetDir); err != nil {
			return nil, err
		}
		return elevate.Status(s.execPath), nil

	case "privilege/uninstall":
		if model.IsMacRelease() {
			if err := s.revokeMacService(elevate.RequestUninstallService); err != nil {
				return nil, err
			}
			return elevate.Status(s.execPath), nil
		}
		// Migrate existing root-owned state before relaunching without setuid.
		if os.Getuid() != os.Geteuid() {
			if err := s.store.Flush(); err != nil {
				return nil, err
			}
		}
		if err := elevate.RequestUninstallService(s.execPath); err != nil {
			return nil, err
		}
		return elevate.Status(s.execPath), nil

	}
	return unknownCommand(method)
}
