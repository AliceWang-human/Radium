package rpc

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/operation"
)

func (s *Server) dispatch(method string, rawParams json.RawMessage) (any, error) {
	return s.dispatchWithContext(context.Background(), method, rawParams)
}

func (s *Server) dispatchWithContext(probeCtx context.Context, method string, rawParams json.RawMessage) (reply any, dispatchErr error) {
	if recordable(method) {
		defer func() { s.changes.record(method, reply, dispatchErr) }()
	}
	if err := operation.From(probeCtx).Preparing(); err != nil {
		return nil, err
	}
	if runtime.GOOS == "darwin" {
		switch method {
		case "dashboard/open":
			return s.openDashboard()
		case "backup/export", "backup/preview", "backup/import":
			return s.macBackupRPC(probeCtx, method, rawParams)
		case "sync/inspect", "sync/pull":
			return s.macRemoteBackupRPC(probeCtx, method, rawParams)
		case "sync/test", "sync/push":
			return s.macSyncWriteRPC(probeCtx, method, rawParams)
		}
	}
	switch method {
	case "ping":
		return map[string]any{"pong": true, "version": engine.Version()}, nil

	case "state/get":
		return s.stateSnapshot(), nil

	case "localPort/check", "localPort/suggest", "localPort/tools", "localPort/forgetTool":
		return s.localPortRPC(method, rawParams)

	case "settings/preview":
		return s.previewSettings(rawParams)
	case "config/activity":
		return s.changes.list(), nil
	case "settings/update":
		return s.updateSettingsRPC(rawParams)
	case "ruleset/list", "ruleset/save", "ruleset/update", "ruleset/delete", "ruleset/updateAll":
		return s.ruleSetRPC(probeCtx, method, rawParams)

	case "profile/select", "group/activate", "policy/select":
		return s.selectionCommands(probeCtx, method, rawParams)
	}
	family, _, _ := strings.Cut(method, "/")
	switch family {
	case "core", "privilege":
		return s.coreCommands(probeCtx, method, rawParams)
	case "profile", "profiles", "group":
		return s.nodesCommands(probeCtx, method, rawParams)
	case "traffic", "connections", "logs", "egress":
		return s.statisticsCommands(probeCtx, method, rawParams)
	case "tailscale":
		return s.tailscaleCommands(probeCtx, method, rawParams)
	case "subscription", "import":
		return s.importsCommands(probeCtx, method, rawParams)
	case "rule", "config", "routingProfile":
		return s.routesCommands(probeCtx, method, rawParams)
	case "urltest":
		return s.probesCommands(probeCtx, method, rawParams)
	case "apps":
		return s.applicationsCommands(probeCtx, method, rawParams)
	case "backup", "sync":
		return s.backupsCommands(probeCtx, method, rawParams)
	case "policy":
		return s.policiesCommands(probeCtx, method, rawParams)
	}
	return unknownCommand(method)
}
func unknownCommand(method string) (any, error) {
	return nil, fmt.Errorf("unknown RPC method: %s", method)
}
