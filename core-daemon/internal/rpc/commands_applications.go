package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"

	"github.com/hacrubin/hacbox/core-daemon/internal/appbundle"
	"github.com/hacrubin/hacbox/core-daemon/internal/appscan"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func (s *Server) applicationsCommands(probeCtx context.Context, method string, rawParams json.RawMessage) (any, error) {
	switch method {
	case "apps/installed":
		force := true
		if len(rawParams) > 0 && string(rawParams) != "null" {
			var p struct {
				Refresh *bool `json:"refresh"`
			}
			if json.Unmarshal(rawParams, &p) == nil && p.Refresh != nil {
				force = *p.Refresh
			}
		}
		return s.getInstalledAppsCachedWithErr(force)

	case "apps/running":
		return appscan.ListRunningProcesses(s.dataDir)

	case "apps/bundles":
		var p struct {
			Refresh bool   `json:"refresh"`
			Scope   string `json:"scope"`
		}
		_ = json.Unmarshal(rawParams, &p)
		settings := s.store.Settings()
		installed, err := s.getInstalledAppsCachedWithErr(p.Refresh)
		if err != nil && p.Refresh {
			return nil, err
		}
		return appbundle.ListBundles(s.dataDir, s.enabledBundlesForScope(settings, p.Scope), installed), nil

	case "apps/syncLocalTool":
		if runtime.GOOS == "darwin" {
			s.settingsMu.Lock()
			defer s.settingsMu.Unlock()
		}
		var p struct {
			ID           string `json:"id"`
			Enable       *bool  `json:"enable"`
			Scope        string `json:"scope"`
			ExpectedPort *int   `json:"expectedPort"`
			Retry        bool   `json:"retry"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		settings := s.store.Settings()
		if runtime.GOOS == "darwin" && p.Enable == nil {
			return nil, errors.New("explicit tool action required")
		}
		enable := p.Enable != nil && *p.Enable
		if runtime.GOOS == "darwin" && enable {
			if p.ExpectedPort == nil {
				return nil, errLocalPortNotReady
			}
			// Keep the confirmed listener alive through the protected write.
			s.opMu.Lock()
			defer s.opMu.Unlock()
			if err := s.verifyLocalToolPort(*p.ExpectedPort, settings.MixedPort); err != nil {
				return nil, err
			}
		}
		if p.Retry && (runtime.GOOS != "darwin" || !enable || p.ExpectedPort == nil) {
			return nil, errors.New("retry requires a confirmed live port")
		}
		var syncErr error
		if p.Retry {
			syncErr = retryManagedTool(p.ID, s.dataDir, settings.MixedPort)
		} else {
			syncErr = appbundle.ApplyLocalToolSync(p.ID, s.dataDir, enable, settings.MixedPort)
		}
		if syncErr != nil {
			if errors.Is(syncErr, appbundle.ErrToolChanged) {
				return nil, errors.New("local_tool_changed")
			}
			if runtime.GOOS == "darwin" {
				return nil, errors.New("local_tool_failed")
			}
			return nil, syncErr
		}
		if runtime.GOOS == "darwin" {
			// A single tool action does not need an installed-app scan.
			active, target := appbundle.InspectLocalToolSync(p.ID, s.dataDir)
			return []model.AppBundleInfo{{ID: p.ID, SupportsSync: true, SyncActive: active, SyncTarget: target}}, nil
		}
		return appbundle.ListBundles(s.dataDir, s.enabledBundlesForScope(settings, p.Scope), s.getInstalledAppsCached(false)), nil

	}
	return unknownCommand(method)
}
