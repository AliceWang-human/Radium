package rpc

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func (s *Server) tailscaleCommands(probeCtx context.Context, method string, rawParams json.RawMessage) (any, error) {
	switch method {
	case "tailscale/status":
		if s.engine == nil {
			return model.TailscaleStatusSnapshot{Peers: []model.TailscalePeerStatus{}}, nil
		}
		return s.engine.TailscaleStatus(), nil

	case "tailscale/setExitNode":
		var p struct {
			StableID string `json:"stableId"`
			ExitNode string `json:"exitNode"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		s.settingsMu.Lock()
		defer s.settingsMu.Unlock()
		var status model.TailscaleStatusSnapshot
		if s.engine != nil {
			status = s.engine.TailscaleStatus()
		}
		stable := strings.TrimSpace(p.StableID)
		exitVal := strings.TrimSpace(p.ExitNode)
		if stable == "" {
			exitVal = ""
		}
		err := switchExitNode(status, stable, s.engine.SetTailscaleExitNode, func() error {
			_, err := s.store.UpdateSettings(func(st *model.AppSettings) { st.Tailscale.ExitNode = exitVal })
			return err
		})
		if err != nil {
			s.broadcast("event/stateSync", s.stateSnapshot())
			return nil, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{
			"status": snap.TailscaleStatus,
			"state":  snap,
		}, nil

	case "tailscale/ping":
		var p struct {
			PeerIP    string `json:"peerIp"`
			TimeoutMs int    `json:"timeoutMs"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		if s.engine == nil {
			return nil, fmt.Errorf("core is not running")
		}
		timeout := time.Duration(p.TimeoutMs) * time.Millisecond
		if timeout <= 0 || timeout > 30*time.Second {
			timeout = 8 * time.Second
		}
		ctx, cancel := context.WithTimeout(probeCtx, timeout+2*time.Second)
		defer cancel()
		return s.engine.PingTailscalePeer(ctx, p.PeerIP, timeout)

	case "tailscale/logout":
		if s.engine == nil {
			return nil, fmt.Errorf("core is not running")
		}
		s.settingsMu.Lock()
		defer s.settingsMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := s.engine.LogoutTailscale(ctx); err != nil {
			return nil, err
		}
		if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
			st.Tailscale.AuthKey = ""
			st.Tailscale.ExitNode = ""
		}); err != nil {
			return nil, err
		}
		snap := s.stateSnapshot()
		s.broadcast("event/stateSync", snap)
		return map[string]any{
			"status": snap.TailscaleStatus,
			"state":  snap,
		}, nil

	}
	return unknownCommand(method)
}
