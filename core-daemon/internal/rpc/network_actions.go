package rpc

import (
	"encoding/json"
	"fmt"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// The existing traffic ticker only observes the dynamic store. A changed
// endpoint is never a reason to enable a proxy or alter someone else's PAC.
func (s *Server) observeProxy() {
	if !model.IsMacRelease() || !s.opMu.TryLock() {
		return
	}
	defer s.opMu.Unlock()
	if s.state != model.StateRunning || !s.activeSysProxy || s.proxyRecoveryPending.Load() {
		return
	}
	probe := s.sysProxyOps().observe
	if probe == nil {
		return
	}
	state := probe(s.store.Settings().MixedPort)
	if state == "" {
		return
	}
	if state == "ours" {
		state = ""
	}
	if state != s.proxyChange {
		s.proxyChange = state
		s.broadcastStatus(s.commitStatusLocked())
	}
}

func (s *Server) networkAction(method string, params json.RawMessage) (any, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if s.state != model.StateRunning || !s.engine.IsRunning() || s.macStops.Load() != 0 {
		return map[string]any{"ok": false, "reason": "inactive"}, nil
	}
	if method == "core/resetNetwork" {
		// Notify sing-box only. No change to macOS DNS, routes, or preferences.
		return map[string]any{"ok": s.engine.ResetNetwork()}, nil
	}
	var p struct {
		Instance string
		Revision uint64
	}
	if json.Unmarshal(params, &p) != nil || p.Instance == "" || s.instanceID != p.Instance || s.statusRev != p.Revision {
		return nil, ruleConflict()
	}
	d := s.sysProxyOps()
	settings := s.store.Settings()
	if !model.IsMacRelease() || !settings.SystemProxyEnabled || s.proxyChange == "" || d.observe == nil || s.proxyRecoveryPending.Load() {
		return map[string]any{"ok": false, "reason": "changed"}, nil
	}
	// Re-check immediately. The service then checks all persistent and dynamic
	// endpoints again in its normal transaction before it can write.
	if d.observe(settings.MixedPort) != "disabled" {
		return map[string]any{"ok": false, "reason": "external"}, nil
	}
	if err := s.disableProxy(); err != nil {
		s.broadcastStatus(s.commitStatusLocked())
		return nil, err
	}
	s.activeSysProxy, s.activeSysProxyTarget = false, ""
	err := s.enableProxy(s.store, settings, s.activeConfigJSON)
	if err == nil {
		s.activeSysProxy = true
		s.activeSysProxyTarget = fmt.Sprintf("127.0.0.1:%d", settings.MixedPort)
	}
	status := s.commitStatusLocked()
	s.broadcastStatus(status)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": status.SystemProxyActive}, nil
}
