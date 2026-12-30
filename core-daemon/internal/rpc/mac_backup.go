package rpc

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/operation"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

const (
	backupFormat   = "boreal-backup"
	backupMaxFile  = 32 << 20
	backupMaxPlain = 20 << 20
)

var (
	errBackupInvalid  = errors.New("backup_invalid")
	errBackupPassword = errors.New("backup_password")
	errBackupSize     = errors.New("backup_too_large")
	errBackupStale    = errors.New("backup_stale")
	errBackupRunning  = errors.New("backup_requires_stopped")
	errBackupFailed   = errors.New("backup_failed")
)

// The format version fixes the KDF parameters. No work factor or algorithm
// is accepted from a file. NewGCMWithRandomNonce stores the nonce in Data.
type backupFile struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	Salt    []byte `json:"salt"`
	Data    []byte `json:"data"`
}

func backupCipher(password string, salt []byte) (cipher.AEAD, error) {
	if len(password) > 1024 || utf8.RuneCountInString(password) < 12 || strings.TrimSpace(password) == "" {
		return nil, errBackupPassword
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, 600000, 32)
	if err != nil {
		return nil, errBackupFailed
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errBackupFailed
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func sealBackup(plain string, password string) (string, error) {
	if len(plain) > backupMaxPlain {
		return "", errBackupSize
	}
	file := backupFile{Format: backupFormat, Version: 1, Salt: make([]byte, 16)}
	if _, err := rand.Read(file.Salt); err != nil {
		return "", errBackupFailed
	}
	gcm, err := backupCipher(password, file.Salt)
	if err != nil {
		return "", err
	}
	file.Data = gcm.Seal(nil, nil, []byte(plain), []byte("boreal-backup/v1"))
	data, err := json.Marshal(file)
	if err != nil {
		return "", errBackupFailed
	}
	return string(data), nil
}

func openBackup(raw, password string) (string, bool, error) {
	if len(raw) > backupMaxFile {
		return "", false, errBackupSize
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &fields) != nil || fields == nil {
		return "", false, errBackupInvalid
	}
	if fields["format"] == nil && fields["data"] == nil && fields["salt"] == nil {
		if len(raw) > backupMaxPlain {
			return "", false, errBackupSize
		}
		// Legacy desktop JSON is validated by ImportBackupJSON in the isolated view.
		return raw, false, nil
	}
	var file backupFile
	if len(fields) != 4 || model.ValidateMacJSON([]byte(raw)) != nil || json.Unmarshal([]byte(raw), &file) != nil ||
		file.Format != backupFormat || file.Version != 1 || len(file.Salt) != 16 || len(file.Data) < 28 || len(file.Data) > backupMaxPlain+28 {
		return "", false, errBackupInvalid
	}
	gcm, err := backupCipher(password, file.Salt)
	if err != nil {
		return "", true, err
	}
	plain, err := gcm.Open(nil, nil, file.Data, []byte("boreal-backup/v1"))
	if err != nil {
		return "", true, errBackupPassword
	}
	defer clear(plain)
	return string(plain), true, nil
}

// Only the fingerprint and a one-use random ticket survive a preview.
// backupMu serializes preview, confirmation and the relatively expensive KDF.
type backupTicket struct {
	token    string
	revision uint64
	digest   [sha256.Size]byte
	files    [sha256.Size]byte
	expires  time.Time
}

func (t *backupTicket) issue(view *store.Store, raw []byte) string {
	secret := make([]byte, 32)
	rand.Read(secret)
	*t = backupTicket{token: base64.RawURLEncoding.EncodeToString(secret), revision: view.StageRevision(), digest: sha256.Sum256(raw), expires: time.Now().Add(5 * time.Minute)}
	return t.token
}

func (t *backupTicket) consume(view *store.Store, raw []byte, token string) bool {
	if token == "" || t.token != token {
		return false
	}
	defer func() { *t = backupTicket{} }()
	return time.Now().Before(t.expires) && t.revision == view.StageRevision() && t.digest == sha256.Sum256(raw)
}

// Capture rules and settings together, then release the rules lock before
// deriving the backup key. The backup lock still serializes user approvals.
func (s *Server) snapshotLocalBackup() (string, error) {
	s.ruleSetMu.Lock()
	defer s.ruleSetMu.Unlock()
	raw, err := s.store.ExportBackupJSON()
	if err != nil {
		return "", err
	}
	return s.attachRuleFiles(raw)
}

func (s *Server) macBackupRPC(ctx context.Context, method string, params json.RawMessage) (any, error) {
	var p struct {
		GroupID  int64  `json:"groupId"`
		JSON     string `json:"json"`
		Password string `json:"password"`
		Token    string `json:"token"`
		Confirm  bool   `json:"confirm"`
	}
	if json.Unmarshal(params, &p) != nil {
		return nil, errBackupInvalid
	}
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	if p.GroupID != 0 {
		view, _ := s.store.PrepareSubscription()
		bundle, plan, err := view.ExportGroup(p.GroupID)
		if err != nil {
			return nil, errors.New("backup_missing_node")
		}
		raw, err := json.Marshal(bundle)
		if err != nil {
			return nil, errBackupInvalid
		}
		if method == "backup/preview" {
			plan.Token = s.groupPreview.issue(view, raw)
			return plan, nil
		}
		if method != "backup/export" || !s.groupPreview.consume(view, raw, p.Token) {
			return nil, errBackupStale
		}
		sealed, err := sealBackup(string(raw), p.Password)
		if err != nil {
			return nil, err
		}
		return map[string]string{"json": sealed}, nil
	}
	if method == "backup/export" {
		raw, err := s.snapshotLocalBackup()
		if errors.Is(err, store.ErrReferenced) {
			return nil, errors.New("backup_missing_node")
		}
		if err != nil {
			return nil, errBackupFailed
		}
		sealed, err := sealBackup(raw, p.Password)
		if err != nil {
			return nil, err
		}
		return map[string]string{"json": sealed}, nil
	}
	view, commit := s.store.PrepareSubscription()
	if method == "backup/import" && (!p.Confirm || !s.localPreview.consume(view, []byte(p.JSON), p.Token)) {
		return nil, errBackupStale
	}
	plain, encrypted, err := openBackup(p.JSON, p.Password)
	if err != nil {
		return nil, err
	}
	var extra struct {
		Group *int                          `json:"radiumGroup"`
		Files map[string]cloudsync.RuleFile `json:"ruleFiles"`
	}
	if json.Unmarshal([]byte(plain), &extra) != nil {
		return nil, errBackupInvalid
	}
	if extra.Group != nil {
		if !encrypted {
			return nil, errBackupInvalid
		}
		counts, err := view.ImportGroup(plain)
		if err != nil {
			return nil, errBackupInvalid
		}
		if method == "backup/preview" {
			return map[string]any{"appendGroup": true, "profiles": counts.Profiles, "policyGroups": counts.PolicyGroups,
				"groups": 1, "rules": 0, "encrypted": true, "token": s.localPreview.issue(view, []byte(p.JSON))}, nil
		}
		s.ruleSetMu.Lock()
		defer s.ruleSetMu.Unlock()
		return s.commitMacBackup(ctx, view, commit, ruleRestore{})
	}
	if err := view.ImportBackupJSON(plain); err != nil {
		return nil, errBackupInvalid
	}
	// Parsing and password verification do not use live rule files.
	s.ruleSetMu.Lock()
	defer s.ruleSetMu.Unlock()
	if !s.store.StageCurrent(view) {
		return nil, errBackupStale
	}
	plan, err := s.planRuleRestore(view.CustomRuleSets(), view.Rules(), extra.Files)
	if err != nil {
		return nil, err
	}
	if method == "backup/preview" {
		return map[string]any{
			"ruleDependencies": plan.dependencies,
			"encrypted":        encrypted, "profiles": len(view.Profiles()), "groups": len(view.Groups()),
			"rules": len(view.Rules()), "policyGroups": len(view.PolicyGroups()), "token": s.localPreview.issue(view, []byte(p.JSON)),
		}, nil
	}
	return s.commitMacBackup(ctx, view, commit, plan)
}

func (s *Server) macRestoreIdleLocked() bool {
	return s.state == model.StateStopped && !s.engine.IsRunning() && !s.activeSysProxy &&
		!s.proxyRecoveryPending.Load() && !s.wantRunningAfterRecovery && !s.pendingResume.active && !s.pendingHeal.active
}

// Neither backup path can stop, restart, reconfigure or take over a running core.
// Do not automatically retry a conflict: the user approved one specific revision.
func (s *Server) commitMacBackup(ctx context.Context, view *store.Store, commit func() error, plan ruleRestore) (model.StateSnapshot, error) {
	err := func() (result error) {
		s.settingsMu.Lock()
		defer s.settingsMu.Unlock()
		s.opMu.Lock()
		defer s.opMu.Unlock()
		if !s.macRestoreIdleLocked() {
			return errBackupRunning
		}
		if !s.store.StageCurrent(view) {
			return errBackupStale
		}
		if err := operation.From(ctx).Commit(); err != nil {
			return err
		}
		undoFiles, err := plan.install(s.rules)
		if err != nil {
			return err
		}
		defer func() {
			if result != nil && undoFiles() != nil {
				result = errBackupFailed
			}
		}()
		if len(view.Profiles()) == 0 && !strings.EqualFold(view.Settings().OutboundMode, "DIRECT") {
			// A pristine installation can recover a rules-only or empty backup.
			// Never replace usable proxy nodes with a non-runnable configuration.
			if len(s.store.Profiles()) != 0 {
				return errBackupInvalid
			}
		} else if _, _, _, err := s.buildAndCheckStagedRuntimeLocked("backup", view); err != nil {
			return errBackupInvalid
		}
		// Finish old-session accounting under the old IDs. Block late samples
		// across both state publication and the node-history remap.
		s.trafficMu.Lock()
		defer s.trafficMu.Unlock()
		if err := s.settleTrafficSnapshotLocked(time.Now(), true, false); err != nil {
			return errBackupFailed
		}
		if err := s.traffic.CommitRestore(view, commit); err != nil {
			if errors.Is(err, store.ErrStagedRevisionConflict) {
				return errBackupStale
			}
			return errBackupFailed
		}
		s.ruleSetGeneration++
		s.pendingProfileTraffic = nil
		s.deferredSubscriptions = nil
		return nil
	}()
	if err != nil {
		return model.StateSnapshot{}, err
	}
	snap := s.stateSnapshot()
	s.broadcast("event/stateSync", snap)
	return snap, nil
}

// A redacted snapshot may be posted back by an older client. Only an
// explicit per-field patch is allowed to replace or clear a password.
func protectMacSyncSettings(prev model.AppSettings, next *model.AppSettings, fields []string) error {
	if !slices.Contains(fields, "syncEncryptionPassword") {
		next.SyncEncryptionPassword = prev.SyncEncryptionPassword
	}
	if !slices.Contains(fields, "webdavPassword") {
		if prev.WebdavPassword != "" && (next.WebdavUrl != prev.WebdavUrl || next.WebdavUsername != prev.WebdavUsername) {
			return errors.New("WebDAV account changed; re-enter or clear its password")
		}
		next.WebdavPassword = prev.WebdavPassword
	}
	if next.WebdavUrl != prev.WebdavUrl && next.WebdavUrl != "" && cloudsync.PublicMacWebDAVURL(next.WebdavUrl) == "" {
		return errors.New("invalid HTTPS WebDAV directory")
	}
	return nil
}

// Keep remote restores on the same confirmation and commit path as file restores.
// Download occurs before taking any runtime lock; a change during download invalidates the preview.
var errSyncContent = errors.New("sync_content_conflict")

func (s *Server) macRemoteBackupRPC(parent context.Context, method string, params json.RawMessage) (any, error) {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	var p struct {
		Content cloudsync.Content
		Token   string
		Confirm bool
	}
	if len(params) > 0 && json.Unmarshal(params, &p) != nil {
		return nil, errBackupInvalid
	}
	pulling := method == "sync/pull"
	if pulling {
		if !p.Confirm || p.Token == "" || p.Token != s.cloudPreview.token {
			return nil, errBackupStale
		}
		s.opMu.Lock()
		idle := s.macRestoreIdleLocked()
		s.opMu.Unlock()
		if !idle {
			return nil, errBackupRunning
		}
	}
	view, commit := s.store.PrepareSubscription()
	if pulling && (s.cloudPreview.revision != view.StageRevision() || !time.Now().Before(s.cloudPreview.expires)) {
		return nil, errBackupStale
	}
	st, err := p.Content.File(view.Settings())
	if err != nil {
		return nil, errBackupInvalid
	}
	ctx, cancel := context.WithTimeout(parent, 28*time.Second)
	defer cancel()
	raw, err := cloudsync.DownloadRaw(ctx, &st, s.activeProxyDialer())
	if err != nil {
		if !pulling && errors.Is(err, cloudsync.ErrRemoteNotFound) {
			return &cloudsync.RemoteMeta{}, nil
		}
		return nil, macSyncError(err)
	}
	return s.restoreContent(parent, raw, view, commit, pulling, p.Token, p.Content)
}

func validateMacCloudPayload(p *cloudsync.SyncPayload) error {
	if p == nil || (p.RuleSetScope != "" && (p.RuleSetScope != cloudsync.RuleSetScopeReplace || p.CustomRuleSets == nil)) {
		return errBackupInvalid
	}
	if p.Content == cloudsync.Subscriptions && (len(p.Rules)+len(p.PolicyGroups)+len(p.RoutingProfiles)+len(p.CustomRuleSets)+len(p.RuleFiles) != 0 || p.RuleSetScope != "") {
		return errBackupInvalid
	}
	shared := p.SharedSettings
	settings := model.AppSettings{OutboundMode: shared.OutboundMode, ActiveRoutingProfileID: shared.ActiveRoutingProfileID, OverrideJson: shared.OverrideJson}
	return store.ValidateMacCollections(settings, p.Groups, p.Profiles, p.Rules, p.RoutingProfiles, p.PolicyGroups)
}

func (s *Server) processMacRemoteBackup(raw []byte, view *store.Store, commit func() error, pulling bool, token string) (any, error) {
	return s.restoreContent(context.Background(), raw, view, commit, pulling, token, cloudsync.Full)
}

func (s *Server) restoreContent(ctx context.Context, raw []byte, view *store.Store, commit func() error, pulling bool, token string, content cloudsync.Content) (any, error) {
	// Enforce the raw digest before accepting or installing a remote change.
	if pulling && (token == "" || token != s.cloudPreview.token || s.cloudPreview.digest != sha256.Sum256(raw)) {
		return nil, errBackupStale
	}
	st, err := content.File(view.Settings())
	if err != nil {
		return nil, errBackupInvalid
	}
	payload, err := cloudsync.DecodeEnvelope(raw, st.SyncEncryptionPassword)
	if errors.Is(err, cloudsync.ErrDecryptFailed) || errors.Is(err, cloudsync.ErrPasswordNeeded) {
		return nil, errBackupPassword
	}
	if err != nil || validateMacCloudPayload(payload) != nil || payload.Content != content {
		return nil, errBackupInvalid
	}
	s.ruleSetMu.Lock()
	defer s.ruleSetMu.Unlock()
	if !s.store.StageCurrent(view) {
		return nil, errBackupStale
	}
	if content != cloudsync.Full {
		if err := view.MergeContent(payload); err != nil {
			return nil, errSyncContent
		}
	}
	var changes cloudsync.RuleSetChanges
	var plan ruleRestore
	var entries []model.RuleSetEntry
	if content != cloudsync.Subscriptions {
		entries, changes, plan, err = s.cloudRulePlan(view.CustomRuleSets(), payload)
	}
	if err != nil {
		return nil, err
	}
	proof := plan.fingerprint(s.ruleSetGeneration)
	if !pulling {
		meta, err := cloudsync.ParseRemoteMeta(raw)
		if err != nil {
			return nil, errBackupInvalid
		}
		meta.GroupCount, meta.ProfileCount, meta.RuleCount = len(payload.Groups), len(payload.Profiles), len(payload.Rules)
		meta.DeviceName, meta.UpdatedAtMs, meta.Platform = payload.DeviceName, payload.UpdatedAtMs, payload.Platform
		meta.RuleDependencies = plan.dependencies
		meta.RuleSetChanges = &changes
		meta.Token = s.cloudPreview.issue(view, raw)
		s.cloudPreview.files = proof
		return meta, nil
	}
	if s.cloudPreview.files != proof || !s.cloudPreview.consume(view, raw, token) {
		return nil, errBackupStale
	}
	if content == cloudsync.Full {
		merged := cloudsync.MergePayloadIntoSettings(st, payload)
		if err := view.ReplaceSyncedDataWithRoutingProfiles(merged, payload.Groups, payload.Profiles, payload.Rules, payload.PolicyGroups, payload.RoutingProfiles); err != nil {
			return nil, errBackupInvalid
		}
	}
	if content != cloudsync.Subscriptions {
		if err := view.ReplaceCustomRuleSets(entries, nil); err != nil {
			return nil, errBackupInvalid
		}
	}
	if err := view.RecordRemoteBase(syncTarget(st), remoteVersion(raw)); err != nil {
		return nil, err
	}
	snap, err := s.commitMacBackup(ctx, view, commit, plan)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "state": snap, "updatedAtMs": payload.UpdatedAtMs, "deviceName": payload.DeviceName, "platform": payload.Platform,
		"groupCount": len(payload.Groups), "profileCount": len(payload.Profiles), "ruleCount": len(payload.Rules)}, nil
}

func remoteVersion(raw []byte) string {
	hash := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(hash[:])
}
func syncTarget(st model.AppSettings) string {
	fields, _ := json.Marshal([]string{st.WebdavUrl, st.WebdavUsername, st.SyncFileName})
	return remoteVersion(fields)
}

func (s *Server) macSyncWriteRPC(ctx context.Context, method string, raw json.RawMessage) (any, error) {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	if method == "sync/test" {
		result, err := s.handleSyncTest()
		if err != nil {
			return nil, macSyncError(err)
		}
		return result, nil
	}
	if strings.TrimSpace(s.store.Settings().SyncEncryptionPassword) == "" {
		return nil, errBackupPassword
	}
	var p struct {
		Content cloudsync.Content `json:"content"`
		Token   string            `json:"token"`
	}
	if len(raw) > 0 && json.Unmarshal(raw, &p) != nil {
		return nil, errBackupStale
	}
	result, err := s.handleSyncPushContext(ctx, p.Token, p.Content)
	return result, macSyncError(err)
}

// Never return the URL, HTTP status text or credentials from a wrapped
// transport error. Both desktop clients translate the same stable codes.
func macSyncError(err error) error {
	if err == nil {
		return nil
	}
	for _, public := range []error{errSyncContent, cloudsync.ErrDAVAuth, cloudsync.ErrNoValidator, cloudsync.ErrRemoteConflict, operation.ErrUnknown, operation.ErrCancelled, errUploadReceipt, errBackupStale, errBackupInvalid, errBackupSize, errBackupPassword} {
		if errors.Is(err, public) {
			return public
		}
	}
	switch {
	case errors.Is(err, cloudsync.ErrPasswordNeeded), errors.Is(err, cloudsync.ErrDecryptFailed):
		return errBackupPassword
	case errors.Is(err, cloudsync.ErrDocumentTooLarge):
		return errBackupSize
	default:
		return errors.New("webdav_failed")
	}
}
