package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	N "github.com/sagernet/sing/common/network"
)

type egressPeerKey struct{}

// Previews go only to the requesting desktop, including for a named policy
// group. The final RPC reply remains authoritative if a preview is dropped.
func (s *Server) egressPreview(ctx context.Context, id uint64, direct bool) func(model.EgressIpInfo) {
	peer, _ := ctx.Value(egressPeerKey{}).(*clientConn)
	if id == 0 || peer == nil {
		return nil
	}
	return func(info model.EgressIpInfo) {
		if ctx.Err() != nil {
			return
		}
		info.IsDirect = info.IsDirect || direct
		frame, err := marshalNotificationFrame("event/egressPreview", map[string]any{"previewId": id, "info": info})
		if err == nil {
			peer.enqueueNotification(frame, false, s.stopCh, false)
		}
	}
}

func (s *Server) statisticsCommands(probeCtx context.Context, method string, rawParams json.RawMessage) (any, error) {
	switch method {
	case "traffic/stats":
		var p struct {
			Range string `json:"range"`
		}
		_ = json.Unmarshal(rawParams, &p)
		now := time.Now()
		return s.queryTraffic(p.Range, now), nil

	case "traffic/reset":
		// Older clients send {} for history only. A malformed or unknown scope
		// must never turn into a successful destructive default.
		var params map[string]*bool
		if err := json.Unmarshal(rawParams, &params); err != nil || params == nil || len(params) > 1 ||
			(len(params) == 1 && params["includeProfiles"] == nil) {
			return nil, errors.New("invalid traffic reset scope")
		}
		include := params["includeProfiles"]
		if err := s.resetTrafficAll(true, include != nil && *include); err != nil {
			return nil, err
		}
		if s.traffic != nil {
			return s.traffic.Query("day", time.Now()), nil
		}
		return model.TrafficStatsResponse{Range: "day"}, nil

	case "connections/list":
		return s.engine.Connections(), nil

	case "connections/close":
		var p struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(rawParams, &p); err != nil {
			return nil, err
		}
		return map[string]any{"closed": s.engine.CloseConnection(p.ID)}, nil

	case "connections/closeAll":
		s.engine.CloseAllConnections()
		return map[string]any{"ok": true}, nil

	case "logs/recent":
		return s.engine.LogHub().Recent(), nil

	case "logs/clear":
		s.engine.LogHub().Clear()
		return map[string]any{"ok": true}, nil

	case "egress/inspect":
		var p struct {
			OutboundTag string `json:"outboundTag"`
			IdleOnce    bool   `json:"idleOnce"`
			PreviewID   uint64 `json:"previewId"`
		}
		if len(rawParams) > 0 {
			if err := json.Unmarshal(rawParams, &p); err != nil {
				return nil, err
			}
		}
		if p.IdleOnce {
			if runtime.GOOS != "darwin" || !model.IsMacRelease() || p.OutboundTag != "" {
				return nil, errMacServiceBusy
			}
			return s.inspectIdleEgress(probeCtx, engine.InspectIdleEgressIP)
		}
		settings := s.store.Settings()
		ctx, cancel := context.WithTimeout(probeCtx, 12*time.Second)
		defer cancel()
		proxyPort := 0
		var proxyDialer N.Dialer
		targetTag := strings.TrimSpace(p.OutboundTag)
		isDirectTarget := false
		if s.engine.IsRunning() && !strings.EqualFold(settings.OutboundMode, "DIRECT") {
			proxyPort = settings.MixedPort
			var err error
			proxyDialer, err = s.engine.EgressDialer(ctx, targetTag)
			if err != nil {
				return nil, err
			}
			isDirectTarget = s.engine.IsOutboundDirect(targetTag)
		}
		info, err := engine.InspectEgressIP(ctx, proxyPort, proxyDialer, s.egressPreview(ctx, p.PreviewID, isDirectTarget))
		if err != nil {
			return nil, err
		}
		if probeCtx.Err() != nil {
			return nil, probeCtx.Err()
		}
		if isDirectTarget {
			info.IsDirect = true
		}
		if targetTag == "" {
			s.broadcast("event/egressIp", info)
		}
		return info, nil

	}
	return unknownCommand(method)
}
