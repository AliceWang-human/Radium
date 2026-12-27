package rpc

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	N "github.com/sagernet/sing/common/network"
)

func (s *Server) activeProxyDialer() N.Dialer {
	st := s.store.Settings()
	if s.engine.IsRunning() && !strings.EqualFold(st.OutboundMode, "DIRECT") {
		return s.engine.ProxyDialer()
	}
	return nil
}

func (s *Server) handleSyncTest() (any, error) {
	st := s.store.Settings()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	detail, err := cloudsync.TestProvider(ctx, &st, s.activeProxyDialer())
	if err != nil {
		return nil, err
	}
	snap := s.stateSnapshot()
	s.broadcast("event/stateSync", snap)
	return map[string]any{
		"ok":     true,
		"detail": detail,
		"state":  snap,
	}, nil
}

func (s *Server) handleSyncInspect() (any, error) {
	st := s.store.Settings()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	raw, err := cloudsync.DownloadRaw(ctx, &st, s.activeProxyDialer())
	if err != nil {
		if errors.Is(err, cloudsync.ErrRemoteNotFound) {
			return &cloudsync.RemoteMeta{Exists: false}, nil
		}
		return nil, err
	}
	return cloudsync.ParseRemoteMeta(raw)
}

func (s *Server) handleSyncPull() (any, error) {
	st := s.store.Settings()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	raw, err := cloudsync.DownloadRaw(ctx, &st, s.activeProxyDialer())
	if err != nil {
		return nil, err
	}
	payload, err := cloudsync.DecodeEnvelope(raw, st.SyncEncryptionPassword)
	if err != nil {
		return nil, err
	}
	if err := s.applyStagedRuntimeMutation("cloud sync pull", func(staged *store.Store) (bool, error) {
		mergedSettings := cloudsync.MergePayloadIntoSettings(staged.Settings(), payload)
		if err := staged.ReplaceSyncedDataWithRoutingProfiles(mergedSettings, payload.Groups, payload.Profiles, payload.Rules, payload.PolicyGroups, payload.RoutingProfiles); err != nil {
			return false, err
		}
		for _, entry := range payload.CustomRuleSets {
			if _, err := engine.ValidateRuleSetTag(entry.Tag); err != nil || engine.IsBundledRuleSetTag(entry.Tag) {
				return false, errBackupInvalid
			}
			if _, err := staged.SaveCustomRuleSet(portableRuleEntry(entry)); err != nil {
				return false, err
			}
		}
		return true, staged.RecordRemoteBase(syncTarget(st), remoteVersion(raw))
	}); err != nil {
		return nil, err
	}
	snap := s.stateSnapshot()
	s.broadcast("event/stateSync", snap)
	return map[string]any{
		"ok":           true,
		"updatedAtMs":  payload.UpdatedAtMs,
		"deviceName":   payload.DeviceName,
		"platform":     payload.Platform,
		"groupCount":   len(payload.Groups),
		"profileCount": len(payload.Profiles),
		"ruleCount":    len(payload.Rules),
		"state":        snap,
	}, nil
}
