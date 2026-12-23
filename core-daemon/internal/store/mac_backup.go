package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/dnsaddress"
	"github.com/hacrubin/hacbox/core-shared/override"
)

const maxMacBackupBytes = 20 << 20

var (
	errMacBackupShape = errors.New("invalid or incomplete desktop backup")
	errMacVersion     = errors.New("unsupported desktop backup version")
	errMacSize        = errors.New("desktop backup exceeds 20 MiB")
	macRuleSetTag     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._!-]{0,63}$`)
)

// The explicit settings field shadows persistedData.Settings. Device-only
// values in an older full desktop backup never become live settings.
type macBackupDocument struct {
	persistedData
	Settings map[string]any `json:"settings"`
}

func exportMacBackup(d persistedData) (string, error) {
	// A staged copy may represent an empty slice as nil. Always emit arrays.
	if d.Profiles == nil {
		d.Profiles = []model.ProxyProfile{}
	}
	if d.Rules == nil {
		d.Rules = []model.RoutingRule{}
	}
	d.CustomRuleSets = append([]model.RuleSetEntry(nil), d.CustomRuleSets...)
	if err := validateMacBackup(&d); err != nil {
		if errors.Is(err, errMacBackupRef) {
			if deps := removalError(nil, &d); deps != nil {
				return "", fmt.Errorf("%w: %w", err, deps)
			}
		}
		return "", err
	}
	raw, err := json.MarshalIndent(macBackupDocument{d, model.MacPortableSettings(d.Settings)}, "", "  ")
	if err != nil {
		return "", errMacBackupShape
	}
	if len(raw) > maxMacBackupBytes {
		return "", errMacSize
	}
	return string(raw), nil
}

func decodeMacBackup(input string) (persistedData, error) {
	if len(input) > maxMacBackupBytes {
		return persistedData{}, errMacSize
	}
	raw := []byte(input)
	if err := model.ValidateMacJSON(raw); err != nil {
		return persistedData{}, err
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(raw, &doc) != nil {
		return persistedData{}, errMacBackupShape
	}
	for _, key := range []string{"version", "settings", "groups", "profiles", "rules"} {
		if _, ok := doc[key]; !ok {
			return persistedData{}, errMacBackupShape
		}
	}
	for _, value := range doc {
		if bytes.Equal(value, []byte("null")) {
			return persistedData{}, errMacBackupShape
		}
	}
	var d persistedData
	// Older desktops wrote full settings objects before routing profiles and
	// policy groups existed. Missing portable fields use conservative defaults.
	d.Settings = model.DefaultAppSettings()
	d.Settings.SelectedGroupId = 0 // normalized to the first group if omitted
	if err := json.Unmarshal(raw, &d); err != nil {
		return persistedData{}, errMacBackupShape
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(doc["settings"], &fields); err != nil {
		return persistedData{}, errMacBackupShape
	}
	known := false
	for field := range model.MacPortableSettings(d.Settings) {
		if value, ok := fields[field]; ok {
			if bytes.Equal(value, []byte("null")) {
				return persistedData{}, errMacBackupShape
			}
			known = true
		}
	}
	if !known {
		return persistedData{}, errMacBackupShape
	}
	if history, ok := fields["lastProfileByGroup"]; ok {
		var keys map[string]json.RawMessage
		if json.Unmarshal(history, &keys) != nil || keys == nil {
			return persistedData{}, errMacBackupShape
		}
		for k := range keys {
			id, err := strconv.ParseInt(k, 10, 64)
			if err != nil || strconv.FormatInt(id, 10) != k {
				return persistedData{}, errMacBackupRef
			}
		}
	}
	if err := validateMacBackup(&d); err != nil {
		return persistedData{}, err
	}
	return d, nil
}

func validateMacBackup(d *persistedData) error {
	if d.Version != 1 {
		return errMacVersion
	}
	if d.Profiles == nil || d.Rules == nil {
		return errMacBackupShape
	}
	for _, id := range []int64{d.NextGroupID, d.NextProfileID, d.NextRuleID, d.NextPolicyGroupID} {
		if id < 0 || id >= macMaxSafeID {
			return errMacBackupRecord
		}
	}
	idx, err := indexMacBackup(d.Groups, d.Profiles, d.Rules, d.RoutingProfiles, d.PolicyGroups)
	if err != nil {
		return err
	}
	st := &d.Settings
	switch st.OutboundMode {
	case "", "RULE", "GLOBAL", "DIRECT":
	default:
		return errMacBackupRecord
	}
	if (st.ActiveRoutingProfileID != "" && !idx.routing[st.ActiveRoutingProfileID]) ||
		(st.SelectedGroupId != 0 && !idx.groups[st.SelectedGroupId]) ||
		st.SelectedProfileId < -1 || (st.SelectedProfileId > 0 && idx.profiles[st.SelectedProfileId] == 0) {
		return errMacBackupRef
	}
	// Older releases left deleted nodes in the last-used cache. Retain only
	// entries that still belong to their group, without mutating a live map.
	if st.LastProfileByGroup != nil {
		history := make(map[int64]int64, len(st.LastProfileByGroup))
		for group, profile := range st.LastProfileByGroup {
			if idx.groups[group] && idx.profiles[profile] == group {
				history[group] = profile
			}
		}
		st.LastProfileByGroup = history
	}
	if err := idx.validatePortableSettings(*st); err != nil {
		return err
	}
	seen := make(map[string]bool)
	for i := range d.CustomRuleSets {
		entry := &d.CustomRuleSets[i]
		tag := strings.ToLower(entry.Tag)
		if !macRuleSetTag.MatchString(tag) || strings.Contains(tag, "..") || seen[tag] {
			return errMacBackupRecord
		}
		seen[tag] = true
		// Backups do not contain the local rule-set files or diagnostics.
		entry.Ready, entry.FileSizeBytes, entry.LastUpdatedMs, entry.LastError = false, 0, 0, ""
	}
	return nil
}

func (idx *macBackupIndex) validatePortableSettings(st model.AppSettings) error {
	if err := dnsaddress.ValidateOptional(st.DirectDns, st.RemoteDns); err != nil {
		return errMacBackupRecord
	}
	if input := st.OverrideJson; input != "" {
		var cfg override.Config
		if raw := []byte(input); model.ValidateMacJSON(raw) != nil || json.Unmarshal(raw, &cfg) != nil {
			return errMacBackupRecord
		}
		if cfg.Enabled && dnsaddress.ValidateOptional(cfg.DirectDns, cfg.RemoteDns) != nil {
			return errMacBackupRecord
		}
		if cfg.JsonMergePatch != "" && model.ValidateMacJSON([]byte(cfg.JsonMergePatch)) != nil {
			return errMacBackupRecord
		}
		for _, group := range cfg.AppendNodeGroups {
			for _, ref := range group.MemberRefs {
				if !idx.validTarget(ref, 0, 0) {
					return errMacBackupRef
				}
			}
		}
	}
	return nil
}

// Cloud payloads carry no local selection. A reused numeric ID alone does
// not identify an endpoint. Retain history only for unchanged endpoints.
func macCloudSettings(prev persistedData, incoming model.AppSettings, profiles []model.ProxyProfile) model.AppSettings {
	merged := model.MergeMacPortableSettings(prev.Settings, incoming)
	merged.SyncLastAtMs, merged.SyncLastDevice = incoming.SyncLastAtMs, incoming.SyncLastDevice
	merged.SelectedGroupId, merged.SelectedProfileId = 0, -1
	merged.LastProfileByGroup = make(map[int64]int64)
	old := make(map[int64]*model.ProxyProfile, len(prev.Profiles))
	for i := range prev.Profiles {
		p := &prev.Profiles[i]
		old[p.ID] = p
	}
	for i := range profiles {
		p := &profiles[i]
		if prior := old[p.ID]; prior == nil || !sameProfileEndpoint(*prior, *p) {
			continue
		}
		if prev.Settings.LastProfileByGroup[p.GroupID] == p.ID {
			merged.LastProfileByGroup[p.GroupID] = p.ID
		}
		if prev.Settings.SelectedProfileId == p.ID {
			merged.SelectedGroupId, merged.SelectedProfileId = p.GroupID, p.ID
		}
	}
	if merged.SelectedProfileId < 0 {
		if p, ok := PickDefaultProfile(profiles, 0); ok {
			merged.SelectedGroupId, merged.SelectedProfileId = p.GroupID, p.ID
		}
	}
	if merged.SelectedProfileId > 0 {
		merged.LastProfileByGroup[merged.SelectedGroupId] = merged.SelectedProfileId
	}
	return merged
}
