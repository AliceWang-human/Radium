package rpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/operation"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func (s *Server) handleSyncPush(confirm string) (any, error) {
	return s.handleSyncPushContext(context.Background(), confirm, cloudsync.Full)
}

func (s *Server) handleSyncPushContext(parent context.Context, confirm string, content cloudsync.Content) (any, error) {
	return s.pushTo(parent, confirm, remoteIO{content: content,
		get: func(ctx context.Context, st *model.AppSettings, etag *string) ([]byte, error) {
			return cloudsync.DownloadRaw(ctx, st, s.activeProxyDialer(), etag)
		},
		put: func(ctx context.Context, st *model.AppSettings, data []byte, etag string) error {
			return cloudsync.UploadRaw(ctx, st, s.activeProxyDialer(), data, etag)
		},
	})
}

type remoteIO struct {
	content cloudsync.Content
	get     func(context.Context, *model.AppSettings, *string) ([]byte, error)
	put     func(context.Context, *model.AppSettings, []byte, string) error
}

func (s *Server) pushTo(parent context.Context, confirm string, remote remoteIO) (any, error) {
	job := operation.From(parent)
	if err := job.Preparing(); err != nil {
		return nil, err
	}
	// Keep the upload account, credentials and content in one atomic snapshot.
	view, commit := s.store.PrepareSubscription()
	st, err := remote.content.File(view.Settings())
	if err != nil {
		return nil, errBackupInvalid
	}
	if runtime.GOOS == "darwin" && strings.TrimSpace(st.SyncEncryptionPassword) == "" {
		return nil, errBackupPassword
	}
	ctx, cancel := context.WithTimeout(parent, 35*time.Second)
	defer cancel()

	// Preserve existing other-platform snapshots (e.g. Android per-app packages).
	// Only treat REMOTE_NOT_FOUND as an empty first-time remote; fail closed on network/auth/decrypt errors.
	payload := cloudsync.BuildPayload(st, view.Groups(), view.Profiles(), view.Rules(), nil, view.PolicyGroups())
	payload.RoutingProfiles = view.RoutingProfiles()
	if err := store.SelectContent(&payload, remote.content); err != nil {
		return nil, errSyncContent
	}
	var etag string
	prevRaw, dlErr := remote.get(ctx, &st, &etag)
	if err := job.Preparing(); err != nil {
		return nil, err
	}
	if dlErr != nil {
		if !errors.Is(dlErr, cloudsync.ErrRemoteNotFound) {
			return nil, fmt.Errorf("read existing remote snapshot before push: %w", dlErr)
		}
		// A 404 after a possibly successful upload may mean the remote
		// was deliberately removed. Require a fresh, revision-bound choice.
		if view.PendingUpload(syncTarget(st)) != "" {
			identity, _ := json.Marshal([]string{syncTarget(st), "missing"})
			if confirm == "" {
				return map[string]any{"conflict": true, "missing": true, "token": s.pushPreview.issue(view, identity),
					"groupCount": 0, "profileCount": 0, "ruleCount": 0,
					"localGroups": len(payload.Groups), "localProfiles": len(payload.Profiles), "localRules": len(payload.Rules)}, nil
			}
			if !s.pushPreview.consume(view, identity, confirm) {
				return nil, cloudsync.ErrRemoteConflict
			}
		} else if confirm != "" {
			return nil, cloudsync.ErrRemoteConflict
		}
	} else {
		prevPayload, decErr := cloudsync.DecodeEnvelope(prevRaw, st.SyncEncryptionPassword)
		if decErr != nil {
			return nil, fmt.Errorf("decode existing remote snapshot before push: %w", decErr)
		}
		if prevPayload != nil {
			if prevPayload.Content != remote.content || (runtime.GOOS == "darwin" && validateMacCloudPayload(prevPayload) != nil) {
				return nil, errBackupInvalid
			}
			// A previous PUT may have succeeded even when the client saw an
			// error. Reconcile only an exact read-back. Do not issue another PUT.
			if runtime.GOOS == "darwin" && view.PendingUpload(syncTarget(st)) == remoteVersion(prevRaw) {
				if err := job.Commit(); err != nil {
					return nil, err
				}
				return s.finishUpload(view, commit, prevPayload, remoteVersion(prevRaw), true)
			}
			if runtime.GOOS == "darwin" && len(prevPayload.Profiles) > 0 && len(payload.Profiles) == 0 {
				return nil, errBackupInvalid
			}
			if !cloudsync.StrongETag(etag) {
				return nil, cloudsync.ErrNoValidator
			}
			// Bind the confirmation to the complete remote response, target and local revision.
			identity, _ := json.Marshal([]string{syncTarget(st), etag, remoteVersion(prevRaw)})
			if confirm != "" {
				if !s.pushPreview.consume(view, identity, confirm) {
					return nil, cloudsync.ErrRemoteConflict
				}
			} else if view.PendingUpload(syncTarget(st)) != "" || view.RemoteBase(syncTarget(st)) != remoteVersion(prevRaw) {
				return map[string]any{"conflict": true, "token": s.pushPreview.issue(view, identity),
					"groupCount": len(prevPayload.Groups), "profileCount": len(prevPayload.Profiles), "ruleCount": len(prevPayload.Rules),
					"localGroups": len(payload.Groups), "localProfiles": len(payload.Profiles), "localRules": len(payload.Rules),
					"updatedAtMs": prevPayload.UpdatedAtMs}, nil
			}
			if remote.content == cloudsync.Full {
				for k, v := range prevPayload.PlatformSnapshots {
					if len(v) > 0 && (runtime.GOOS != "darwin" || !strings.EqualFold(k, "darwin")) && k != runtime.GOOS {
						payload.PlatformSnapshots[k] = v
					}
				}
			}
		}
	}

	if remote.content != cloudsync.Subscriptions {
		entries := view.CustomRuleSets()
		if runtime.GOOS == "darwin" {
			payload.RuleSetScope = cloudsync.RuleSetScopeReplace
			payload.CustomRuleSets = make([]model.RuleSetEntry, 0, len(entries))
		}
		for _, e := range entries {
			payload.CustomRuleSets = append(payload.CustomRuleSets, portableRuleEntry(e))
		}
		if st.SyncEncryptionPassword != "" {
			s.ruleSetMu.Lock()
			payload.RuleFiles = s.collectRuleFiles(entries)
			s.ruleSetMu.Unlock()
		}
	}
	if runtime.GOOS == "darwin" && validateMacCloudPayload(&payload) != nil {
		if remote.content != "" {
			return nil, errSyncContent
		}
		return nil, errBackupInvalid
	}
	encoded, err := cloudsync.EncodeEnvelope(payload, st.SyncEncryptionPassword)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "darwin" {
		if len(encoded) > backupMaxFile {
			return nil, errBackupSize
		}
		// Commit the intent before sending. A concurrent configuration edit
		// invalidates this view, including any outstanding overwrite ticket.
		if err := job.Preparing(); err != nil {
			return nil, err
		}
		if err := view.MarkUpload(syncTarget(st), remoteVersion(encoded)); err != nil {
			return nil, err
		}
		if err := commit(); err != nil {
			if errors.Is(err, store.ErrStagedRevisionConflict) {
				return nil, errBackupStale
			}
			return nil, err
		}
		expected := view.StageRevision() + 1
		view, commit = s.store.PrepareSubscription()
		if view.StageRevision() != expected || view.PendingUpload(syncTarget(st)) != remoteVersion(encoded) {
			return nil, errBackupStale
		}
	}
	if err := job.Commit(); err != nil {
		return nil, err
	}
	if err := remote.put(ctx, &st, encoded, etag); err != nil {
		if errors.Is(err, cloudsync.ErrUploadUnconfirmed) || errors.Is(err, context.DeadlineExceeded) {
			return nil, operation.ErrUnknown
		}
		return nil, err
	}

	return s.finishUpload(view, commit, &payload, remoteVersion(encoded), false)
}

var errUploadReceipt = errors.New("sync_remote_written_local_pending")

func (s *Server) finishUpload(view *store.Store, commit func() error, payload *cloudsync.SyncPayload, digest string, reconciled bool) (any, error) {
	st, err := payload.Content.File(view.Settings())
	if err != nil {
		return nil, errBackupInvalid
	}
	if _, err := view.UpdateSettings(func(cur *model.AppSettings) {
		cur.SyncProvider = cloudsync.ProviderWebDAV
		cur.SyncLastAtMs = payload.UpdatedAtMs
		cur.SyncLastDevice = payload.DeviceName
	}); err != nil {
		return nil, errors.Join(errUploadReceipt, err)
	}
	if err := view.RecordRemoteBase(syncTarget(st), digest); err != nil {
		return nil, errors.Join(errUploadReceipt, err)
	}
	if err := commit(); err != nil {
		return nil, errors.Join(errUploadReceipt, err)
	}
	snap := s.stateSnapshot()
	s.broadcast("event/stateSync", snap)
	return map[string]any{
		"ok": true, "reconciled": reconciled,
		"updatedAtMs":  payload.UpdatedAtMs,
		"groupCount":   len(payload.Groups),
		"profileCount": len(payload.Profiles),
		"ruleCount":    len(payload.Rules),
		"encrypted":    strings.TrimSpace(st.SyncEncryptionPassword) != "",
		"state":        snap,
	}, nil
}
