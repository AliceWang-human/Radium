package rpc

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/elevate"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

type runtimeSnapshotReader func() ([]model.OutboundGroupSnapshot, model.TailscaleStatusSnapshot)

func (s *Server) stateSnapshot() model.StateSnapshot {
	return s.snapshotWithRuntime(func() ([]model.OutboundGroupSnapshot, model.TailscaleStatusSnapshot) {
		if s.engine == nil {
			return nil, model.TailscaleStatusSnapshot{Peers: []model.TailscalePeerStatus{}}
		}
		return s.engine.OutboundGroups(), s.engine.TailscaleStatus()
	})
}

func (s *Server) snapshotWithRuntime(read runtimeSnapshotReader) model.StateSnapshot {
	snap := s.captureSnapshot(read)
	if snap.RuntimePending {
		return s.captureSnapshot(read)
	}
	return snap
}

func (s *Server) captureSnapshot(read runtimeSnapshotReader) model.StateSnapshot {
	s.opMu.Lock()
	var (
		ss          store.StoreSnapshot
		capturedRev uint64
	)
	if s.store != nil {
		// Capture stateRev while holding store.mu.RLock so concurrent store mutations cannot
		// advance stateRev between copying persisted data and reading its revision.
		ss, capturedRev = s.store.SnapshotWithRev(s.stateRev.Load)
	} else {
		capturedRev = s.stateRev.Load()
	}
	var deferred []int64
	if len(s.deferredSubscriptions) > 0 {
		for _, g := range ss.Groups {
			if g.AutoUpdate && s.deferredSubscriptions[g.ID] {
				deferred = append(deferred, g.ID)
			}
		}
	}
	privilege := elevate.Status(s.execPath)
	status := s.currentStatusWithSettingsAndRev(ss.Settings, capturedRev, privilege)
	var undoKind, undoToken string
	if s.undo.Available(ss.ConfigRevision) {
		undoKind = s.undo.Kind
		undoToken = fmt.Sprintf("%s/%d/%s", s.instanceID, ss.ConfigRevision, undoKind)
	} else if s.undo != nil {
		s.undo = nil
	}
	instID := s.instanceID
	generation := s.runtimeGen
	statusVersion := s.statusRev
	s.opMu.Unlock()

	// Network calls never hold the lifecycle lock. Validate before exposing
	// anything returned by this potentially slow read.
	runtimeGroups, tailscaleStatus := read()
	s.opMu.Lock()
	pending := generation != s.runtimeGen || statusVersion != s.statusRev || s.store != nil && s.store.ConfigRevision() != ss.ConfigRevision
	s.opMu.Unlock()
	if pending {
		runtimeGroups = []model.OutboundGroupSnapshot{}
		tailscaleStatus = model.TailscaleStatusSnapshot{Peers: []model.TailscalePeerStatus{}}
	}
	var hasWebDAV, hasEncryption, hasTailscaleKey bool
	if runtime.GOOS == "darwin" {
		hasTailscaleKey = ss.Settings.Tailscale.AuthKey != ""
		ss.Settings.Tailscale.AuthKey = ""
		hasWebDAV = ss.Settings.WebdavPassword != ""
		hasEncryption = strings.TrimSpace(ss.Settings.SyncEncryptionPassword) != ""
		ss.Settings.WebdavPassword = ""
		ss.Settings.SyncEncryptionPassword = ""
		ss.Settings.WebdavUrl = cloudsync.PublicMacWebDAVURL(ss.Settings.WebdavUrl)
	}
	for i := range ss.Groups {
		ss.Groups[i].EditRevision = groupEditRevision(instID, ss.Groups[i])
	}
	return model.StateSnapshot{
		OperationProtocol: 1, RuntimePending: pending, RuntimeGeneration: generation,
		ConfigRevision: ss.ConfigRevision, UndoToken: undoToken, UndoKind: undoKind,
		TailscaleAuthKeySet:       hasTailscaleKey,
		WebdavPasswordSet:         hasWebDAV,
		SyncEncryptionPasswordSet: hasEncryption,
		DeferredSubscriptionIDs:   deferred,
		SnapshotRevision:          status.StatusRevision,
		ServerInstanceId:          instID,
		Settings:                  ss.Settings,
		Groups:                    ss.Groups,
		Profiles:                  ss.Profiles,
		Rules:                     ss.Rules,
		RoutingProfiles:           ss.RoutingProfiles,
		EffectiveSysProxyBypass:   s.bypassExtras(ss.RoutingSource(), ss.Settings),
		PolicyGroups:              ss.PolicyGroups,
		RuntimeGroups:             runtimeGroups,
		Status:                    status,
		TailscaleStatus:           tailscaleStatus,
		Privilege:                 privilege,
		Timestamp:                 model.NowMs(),
	}
}
