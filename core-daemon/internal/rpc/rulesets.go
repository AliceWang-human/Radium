package rpc

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/operation"
)

// validateAndReloadLocked checks the candidate before stopping the live core
// and restarts the previous configuration if the new one fails to start.
func (s *Server) validateAndReloadLocked(reason string, rollback func() error, previous []engine.RuleSetFileBackup) error {
	if s.coreCleanup != nil {
		if rollback != nil {
			return errors.Join(engine.ErrStopTimeout, rollback())
		}
		return engine.ErrStopTimeout
	}
	if s.state != model.StateRunning {
		return nil
	}
	settings := s.store.Settings()
	isDirect := strings.EqualFold(settings.OutboundMode, "DIRECT")
	activeID := int64(-1)
	if !isDirect {
		prof, ok := s.store.GetProfile(settings.SelectedProfileId)
		if !ok {
			if all := s.store.Profiles(); len(all) > 0 {
				prof = all[0]
				ok = true
			}
		}
		if !ok {
			if rollback != nil {
				if rbErr := rollback(); rbErr != nil {
					return fmt.Errorf("no proxy node selected for running core (rollback failed: %v)", rbErr)
				}
			}
			return fmt.Errorf("no proxy node selected for running core")
		}
		activeID = prof.ID
	}
	useWinBridge := runtime.GOOS == "windows" && settings.WinBridgeEnabled && !settings.TunEnabled && !isDirect
	coreSettings := s.resolveTunPerApp(settings)
	if useWinBridge {
		coreSettings.PerAppEnabled = false
	}
	built, err := s.buildActiveRuntimeWithOverrides(activeID, coreSettings, settings.OverrideJson)
	if err != nil {
		if rollback != nil {
			if rbErr := rollback(); rbErr != nil {
				return fmt.Errorf("%w (rollback failed: %v)", err, rbErr)
			}
		}
		return err
	}
	if len(previous) > 0 && !s.ruleSetsAffectRuntime(previous, built.ConfigJSON) {
		return nil
	}
	if err := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, settings.ExternalController, settings.TunEnabled); err != nil {
		if rollback != nil {
			if rbErr := rollback(); rbErr != nil {
				return fmt.Errorf("%s validation failed: %w (rollback failed: %v)", reason, err, rbErr)
			}
		}
		return fmt.Errorf("%s validation failed: %w", reason, err)
	}
	s.resetRecoveryCycleLocked()
	if startErr := s.startCoreLocked(); startErr != nil {
		var rbErr error
		if rollback != nil {
			rbErr = rollback()
		}
		if model.IsMacRelease() && s.state == model.StateRunning && s.engine.IsRunning() {
			return errors.Join(startErr, rbErr)
		}
		restartErr := s.startCoreLocked()
		switch {
		case rbErr != nil && restartErr != nil:
			return fmt.Errorf("reload after %s failed: %w (rollback failed: %v; core restore failed: %v)", reason, startErr, rbErr, restartErr)
		case rbErr != nil:
			return fmt.Errorf("reload after %s failed: %w (rollback failed: %v)", reason, startErr, rbErr)
		case restartErr != nil:
			return fmt.Errorf("reload after %s failed: %w (previous core restart failed: %v)", reason, startErr, restartErr)
		default:
			return fmt.Errorf("reload after %s failed (restored previous core): %w", reason, startErr)
		}
	}
	return nil
}

func (s *Server) findRulesReferencingRuleSet(tag string) []string {
	target := strings.ToLower(strings.TrimSpace(tag))
	if target == "" {
		return nil
	}
	var names []string
	for _, r := range s.store.Rules() {
		for _, tok := range config.SplitTokens(r.RuleSets) {
			if strings.EqualFold(strings.TrimSpace(tok), target) {
				label := strings.TrimSpace(r.Name)
				if label == "" {
					label = fmt.Sprintf("#%d", r.ID)
				}
				names = append(names, label)
				break
			}
		}
	}
	return names
}

// A plan owns the file generations it observed and never writes the live
// catalog during network I/O. A concurrent restore invalidates even an ABA edit.
type ruleFileVersion struct {
	binary, source       [sha256.Size]byte
	hasBinary, hasSource bool
}

func fileVersion(b engine.RuleSetFileBackup) ruleFileVersion {
	return ruleFileVersion{sha256.Sum256(b.SrsData), sha256.Sum256(b.JsonData), b.HasSrs, b.HasJson}
}

type rulePlan struct {
	generation        uint64
	source            string
	previous, desired []model.RuleSetEntry
	versions          map[string]ruleFileVersion
	changed           []string
	remove            string
}

func indexOfRule(entries []model.RuleSetEntry, tag string) int {
	return slices.IndexFunc(entries, func(e model.RuleSetEntry) bool { return strings.EqualFold(tag, e.Tag) })
}

func (p *rulePlan) set(entry model.RuleSetEntry) {
	if engine.IsBundledRuleSetTag(entry.Tag) {
		return
	}
	if i := indexOfRule(p.desired, entry.Tag); i >= 0 {
		p.desired[i] = entry
	} else {
		p.desired = append(p.desired, entry)
	}
}

func (s *Server) beginRulePlan() (rulePlan, string, int) {
	s.ruleSetMu.Lock()
	defer s.ruleSetMu.Unlock()
	settings := s.store.Settings()
	p := rulePlan{source: settings.RuleSetSource, generation: s.ruleSetGeneration, previous: s.store.CustomRuleSets(), versions: map[string]ruleFileVersion{}}
	p.desired = slices.Clone(p.previous)
	proxyPort := 0
	if s.engine.IsRunning() && !strings.EqualFold(settings.OutboundMode, "DIRECT") {
		proxyPort = settings.MixedPort
	}
	return p, settings.RuleSetSource, proxyPort
}

func (s *Server) ruleSetRPC(parent context.Context, method string, params json.RawMessage) (any, error) {
	if method == "ruleset/list" {
		s.ruleSetMu.Lock()
		defer s.ruleSetMu.Unlock()
		return map[string]any{"entries": s.rules.ListEntries(s.store.CustomRuleSets()), "catalog": engine.RecommendedCatalog}, nil
	}
	p, source, proxyPort := s.beginRulePlan()
	timeout := 45 * time.Second
	var entry model.RuleSetEntry
	var tags []string
	if method == "ruleset/updateAll" {
		timeout = 90 * time.Second
		tags = slices.Clone(engine.BundledRuleSetTags)
		for _, e := range p.previous {
			tags = append(tags, e.Tag)
		}
	} else {
		if err := json.Unmarshal(params, &entry); err != nil {
			return nil, err
		}
		tag, err := engine.ValidateRuleSetTag(entry.Tag)
		if err != nil {
			return nil, err
		}
		entry.Tag = tag
		tags = []string{tag}
		i := indexOfRule(p.previous, tag)
		if engine.IsBundledRuleSetTag(tag) {
			if method != "ruleset/update" {
				return nil, fmt.Errorf("tag %q is reserved for bundled rule-set", tag)
			}
			entry = model.RuleSetEntry{Tag: tag, Name: tag, SourceType: "BUNDLED", Format: "binary", MirrorAware: true}
		} else if method == "ruleset/update" {
			if i < 0 {
				return nil, fmt.Errorf("rule-set %q not found", tag)
			}
			entry = p.previous[i]
		} else if method == "ruleset/delete" {
			p.remove = tag
			if i >= 0 {
				p.desired = slices.Delete(p.desired, i, i+1)
			}
		}
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	for _, tag := range tags {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b := s.rules.BackupLocalFiles(tag)
		if err := b.Err(); err != nil {
			return nil, err
		}
		p.versions[tag] = fileVersion(b)
	}
	if p.remove != "" {
		p.changed = tags
		if err := s.publishRules(ctx, p, nil); err != nil {
			return nil, err
		}
		return map[string]any{"deleted": p.remove}, nil
	}
	stage, cleanup, err := s.rules.NewStage()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	var result any
	if method == "ruleset/updateAll" {
		outcome, updated, err := stage.UpdateAll(ctx, source, proxyPort, p.previous...)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for _, e := range updated {
			p.set(e)
		}
		for _, tag := range outcome.FailedTags {
			format := "binary"
			if i := indexOfRule(p.previous, tag); i >= 0 {
				format = p.previous[i].Format
			}
			if _, ok := s.rules.LocalFileInfo(tag, format); ok {
				outcome.RetainedTags = append(outcome.RetainedTags, tag)
			}
		}
		p.changed = outcome.UpdatedTags
		result = outcome
	} else {
		updated, err := stage.DownloadEntry(ctx, entry, source, proxyPort)
		if err != nil {
			return nil, err
		}
		p.set(updated)
		p.changed = tags
		result = updated
	}
	if err := s.publishRules(ctx, p, stage); err != nil {
		return nil, err
	}
	return result, nil
}

// Publication lock order is ruleSetMu -> opMu -> store. Check every affected
// dependency before the first write. Commit only once, rollback only changed files.
func (s *Server) publishRules(ctx context.Context, p rulePlan, stage *engine.RuleSetManager) error {
	s.ruleSetMu.Lock()
	defer s.ruleSetMu.Unlock()
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	// Re-read dependencies under the publication lock. Changes to unrelated
	// settings during a download do not invalidate the staged data. The
	// final CAS still rejects a concurrent edit after this check.
	revision := s.store.ConfigRevision()
	if p.remove != "" {
		if refs := s.findRulesReferencingRuleSet(p.remove); len(refs) > 0 {
			return fmt.Errorf("rule-set %q is still referenced by routing rules: %s", p.remove, strings.Join(refs, ", "))
		}
	}
	if s.ruleSetGeneration != p.generation || (p.remove == "" && p.source != s.store.Settings().RuleSetSource) || !slices.Equal(p.previous, s.store.CustomRuleSets()) {
		return ruleConflict()
	}
	backups := make([]engine.RuleSetFileBackup, 0, len(p.changed))
	for tag, version := range p.versions {
		old := s.rules.BackupLocalFiles(tag)
		if err := old.Err(); err != nil {
			return err
		}
		if fileVersion(old) != version {
			return ruleConflict()
		}
		if slices.Contains(p.changed, tag) {
			backups = append(backups, old)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := operation.From(ctx).Commit(); err != nil {
		return err
	}
	written := 0
	catalogChanged := false
	rollback := func() error {
		var joined error
		for _, b := range backups[:written] {
			joined = errors.Join(joined, s.rules.RestoreLocalFiles(b))
		}
		if catalogChanged {
			joined = errors.Join(joined, s.store.ReplaceCustomRuleSets(p.previous, nil))
		}
		return joined
	}
	for _, old := range backups {
		var err error
		if p.remove != "" {
			written++
			err = s.rules.DeleteLocalFile(p.remove)
		} else {
			next := stage.BackupLocalFiles(old.Tag)
			if err = next.Err(); err == nil {
				if next.HasJson == next.HasSrs {
					return errors.Join(errors.New("invalid staged rule-set"), rollback())
				}
				written++
				err = s.rules.RestoreLocalFiles(next)
			}
		}
		if err != nil {
			return errors.Join(err, rollback())
		}
	}
	if err := s.store.ReplaceCustomRuleSets(p.desired, &revision); err != nil {
		return errors.Join(err, rollback())
	}
	catalogChanged = !slices.Equal(p.desired, p.previous)
	s.ruleSetGeneration++
	if len(backups) == 0 {
		return nil
	}
	return s.validateAndReloadLocked("rule-set update", rollback, backups)
}
