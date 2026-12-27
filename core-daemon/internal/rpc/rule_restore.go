package rpc

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/cloudsync"
	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// Never fetch a URL on behalf of a backup. Bundle validated custom files up
// to a shared budget, and retain the fingerprint when a file does not fit.
const ruleFileBudget = 8 << 20

type ruleRestore struct {
	versions     map[string]ruleFileVersion
	dependencies []cloudsync.RuleDependency
	files        []engine.RuleSetFileBackup
}

// A confirmation covers the exact local files used for the preview, not
// just the remote envelope and the local metadata revision.
func (p ruleRestore) fingerprint(generation uint64) [sha256.Size]byte {
	h := sha256.New()
	fmt.Fprintln(h, generation)
	keys := make([]string, 0, len(p.versions))
	for tag := range p.versions {
		keys = append(keys, tag)
	}
	sort.Strings(keys)
	for _, tag := range keys {
		v := p.versions[tag]
		fmt.Fprintf(h, "%s %t %x %t %x\n", tag, v.hasBinary, v.binary, v.hasSource, v.source)
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

// An old writer never authorizes removal. An explicit, confirmed catalog
// may remove local-only entries unless an incoming rule still needs one.
func (s *Server) cloudRulePlan(local []model.RuleSetEntry, payload *cloudsync.SyncPayload) ([]model.RuleSetEntry, cloudsync.RuleSetChanges, ruleRestore, error) {
	var changes cloudsync.RuleSetChanges
	invalid := func(err error) ([]model.RuleSetEntry, cloudsync.RuleSetChanges, ruleRestore, error) {
		return nil, changes, ruleRestore{}, err
	}
	referenced := map[string]bool{}
	for _, rule := range payload.Rules {
		for _, tag := range config.SplitTokens(rule.RuleSets) {
			referenced[strings.ToLower(strings.TrimSpace(tag))] = true
		}
	}
	entries := make([]model.RuleSetEntry, 0, len(payload.CustomRuleSets)+len(local))
	remote := map[string]bool{}
	for _, entry := range payload.CustomRuleSets {
		tag, err := engine.ValidateRuleSetTag(entry.Tag)
		if err != nil || remote[tag] || engine.IsBundledRuleSetTag(tag) {
			return invalid(errBackupInvalid)
		}
		remote[tag] = true
		entry = portableRuleEntry(entry)
		entry.Tag = tag
		if i := indexOfRule(local, tag); i < 0 {
			changes.Added = append(changes.Added, tag)
		} else if old := portableRuleEntry(local[i]); old != entry {
			changes.Replaced = append(changes.Replaced, tag)
			// A matching label cannot establish that local bytes came from a
			// changed remote source. Never silently bind them to that source.
			if (entry.URL != old.URL || entry.SourceType != old.SourceType || entry.Format != old.Format) && payload.RuleFiles[tag].Digest == "" {
				return invalid(errBackupInvalid)
			}
		} else {
			entry = local[i]
		}
		entries = append(entries, entry)
	}
	for tag := range payload.RuleFiles {
		if !remote[tag] {
			return invalid(errBackupInvalid)
		}
	}
	for _, entry := range local {
		tag, err := engine.ValidateRuleSetTag(entry.Tag)
		if err != nil || engine.IsBundledRuleSetTag(tag) {
			return invalid(errBackupInvalid)
		}
		if remote[tag] {
			continue
		}
		if referenced[tag] || payload.RuleSetScope != cloudsync.RuleSetScopeReplace {
			changes.Retained = append(changes.Retained, tag)
			entries = append(entries, entry)
		} else {
			changes.Removed = append(changes.Removed, tag)
		}
	}
	plan, err := s.planRuleRestore(entries, payload.Rules, payload.RuleFiles)
	if err != nil {
		return invalid(err)
	}
	for _, tag := range changes.Removed {
		if s.rules == nil {
			continue
		}
		old := s.rules.BackupLocalFiles(tag)
		if old.Err() != nil {
			return invalid(errBackupFailed)
		}
		plan.versions[tag] = fileVersion(old)
		if old.HasSrs || old.HasJson {
			plan.files = append(plan.files, engine.RuleSetFileBackup{Tag: tag, SrsAbsent: true, JsonAbsent: true})
		}
	}
	for _, d := range plan.dependencies {
		if d.Included && indexOfRule(local, d.Tag) >= 0 && !slices.Contains(changes.Replaced, d.Tag) {
			changes.Replaced = append(changes.Replaced, d.Tag)
		}
		// A missing replacement must not leave an existing file with an
		// unrelated digest active, even when the tag isn't in use today.
		if v := plan.versions[d.Tag]; !d.Included && d.Digest != "" && (v.hasBinary || v.hasSource) && len(d.Rules) == 0 {
			return invalid(errBackupInvalid)
		}
	}
	return entries, changes, plan, nil
}

func portableRuleEntry(e model.RuleSetEntry) model.RuleSetEntry {
	e.Ready, e.LastError, e.LastUpdatedMs, e.FileSizeBytes = false, "", 0, 0
	return e
}
func ruleData(b engine.RuleSetFileBackup, format string) []byte {
	if format == "source" {
		return b.JsonData
	}
	return b.SrsData
}
func (s *Server) collectRuleFiles(entries []model.RuleSetEntry) map[string]cloudsync.RuleFile {
	if s.rules == nil {
		return nil
	}
	budget := ruleFileBudget
	out := map[string]cloudsync.RuleFile{}
	for _, e := range entries {
		tag, err := engine.ValidateRuleSetTag(e.Tag)
		if err != nil || engine.IsBundledRuleSetTag(tag) {
			continue
		}
		format := engine.NormalizeRuleSetFormat(e.Format, e.URL)
		data := ruleData(s.rules.BackupLocalFiles(tag), format)
		if engine.ValidateRuleSetPayload(format, data) != nil {
			continue
		}
		f := cloudsync.RuleFile{Digest: remoteVersion(data)}
		if len(data) <= budget {
			budget -= len(data)
			f.Data = data
		}
		out[tag] = f
	}
	return out
}
func (s *Server) attachRuleFiles(raw string) (string, error) {
	var doc struct {
		Entries []model.RuleSetEntry `json:"customRuleSets"`
	}
	if json.Unmarshal([]byte(raw), &doc) != nil {
		return "", errBackupInvalid
	}
	files := s.collectRuleFiles(doc.Entries)
	if len(files) == 0 {
		return raw, nil
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &fields) != nil {
		return "", errBackupInvalid
	}
	fields["ruleFiles"], _ = json.Marshal(files)
	b, err := json.Marshal(fields)
	if err != nil {
		return "", errBackupInvalid
	}
	if len(b) > backupMaxPlain {
		return "", errBackupSize
	}
	return string(b), nil
}
func (s *Server) planRuleRestore(entries []model.RuleSetEntry, rules []model.RoutingRule, files map[string]cloudsync.RuleFile) (ruleRestore, error) {
	plan := ruleRestore{versions: map[string]ruleFileVersion{}}
	byTag := map[string]model.RuleSetEntry{}
	labels := map[string][]string{}
	for _, entry := range entries {
		tag, err := engine.ValidateRuleSetTag(entry.Tag)
		if _, dup := byTag[tag]; dup || err != nil || engine.IsBundledRuleSetTag(tag) {
			return plan, errBackupInvalid
		}
		if entry.URL != "" {
			u, err := url.Parse(entry.URL)
			if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
				return plan, errBackupInvalid
			}
		}
		byTag[tag] = entry
		labels[tag] = []string{}
	}
	for _, r := range rules {
		for _, name := range config.SplitTokens(r.RuleSets) {
			tag, err := engine.ValidateRuleSetTag(name)
			if err != nil {
				return plan, errBackupInvalid
			}
			if engine.IsBundledRuleSetTag(tag) {
				continue
			}
			label := strings.TrimSpace(r.Name)
			if label == "" {
				label = tag
			}
			labels[tag] = append(labels[tag], label)
		}
	}
	for tag := range files {
		if _, ok := byTag[tag]; !ok {
			return plan, errBackupInvalid
		}
	}
	budget := ruleFileBudget
	for tag, refs := range labels {
		e, known := byTag[tag]
		f := files[tag]
		format := engine.NormalizeRuleSetFormat(e.Format, e.URL)
		source := e.SourceType
		if u, err := url.Parse(e.URL); err == nil && u.Hostname() != "" {
			source = u.Hostname()
		}
		if len(f.Data) > 0 {
			budget -= len(f.Data)
			if budget < 0 || remoteVersion(f.Data) != f.Digest || engine.ValidateRuleSetPayload(format, f.Data) != nil {
				return plan, errBackupInvalid
			}
		}
		if s.rules != nil {
			old := s.rules.BackupLocalFiles(tag)
			if old.Err() != nil {
				return plan, errBackupFailed
			}
			plan.versions[tag] = fileVersion(old)
			data := ruleData(old, format)
			if !known && !old.HasSrs {
				format = "source"
				data = old.JsonData
			}
			if (f.Digest == "" || remoteVersion(data) == f.Digest) && engine.ValidateRuleSetPayload(format, data) == nil && !(format == "source" && old.HasSrs) {
				continue
			}
		}
		included := len(f.Data) > 0
		if included {
			file := engine.RuleSetFileBackup{Tag: tag}
			if format == "source" {
				file.HasJson = true
				file.JsonData = f.Data
				file.SrsAbsent = true
			} else {
				file.HasSrs = true
				file.SrsData = f.Data
				file.JsonAbsent = true
			}
			plan.files = append(plan.files, file)
		}
		plan.dependencies = append(plan.dependencies, cloudsync.RuleDependency{Tag: tag, Source: source, Digest: f.Digest, Rules: refs, Included: included})
	}
	sort.Slice(plan.dependencies, func(i, j int) bool { return plan.dependencies[i].Tag < plan.dependencies[j].Tag })
	return plan, nil
}

// Execute only after explicit confirmation, stopped-core and revision checks.
// Keep the old files until runtime validation and the store commit both pass.
func (p ruleRestore) install(m *engine.RuleSetManager) (func() error, error) {
	for _, d := range p.dependencies {
		if !d.Included && len(d.Rules) > 0 {
			return nil, errBackupInvalid
		}
	}
	var previous []engine.RuleSetFileBackup
	undo := func() error {
		var result error
		for _, v := range previous {
			if m.RestoreLocalFiles(v) != nil {
				result = errBackupFailed
			}
		}
		return result
	}
	for _, f := range p.files {
		if m == nil {
			return nil, errBackupFailed
		}
		old := m.BackupLocalFiles(f.Tag)
		expected, observed := p.versions[f.Tag]
		if old.Err() != nil || (observed && fileVersion(old) != expected) {
			_ = undo()
			return nil, errBackupFailed
		}
		previous = append(previous, old)
		if m.RestoreLocalFiles(f) != nil {
			_ = undo()
			return nil, errBackupFailed
		}
	}
	return undo, nil
}
