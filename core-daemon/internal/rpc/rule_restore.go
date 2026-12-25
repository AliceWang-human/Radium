package rpc

import (
	"encoding/json"
	"net/url"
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
	dependencies []cloudsync.RuleDependency
	files        []engine.RuleSetFileBackup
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
	var plan ruleRestore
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
		if old.Err() != nil {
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
