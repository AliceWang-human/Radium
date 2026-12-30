package rpc

import (
	"encoding/json"
	"reflect"
	"strings"
	"sync"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// A plan describes the settings the existing planner would actually change.
// It does not open listeners, contact a provider, or perform a trial apply.
func (s *Server) previewSettings(raw json.RawMessage) (any, error) {
	var request settingsUpdate
	if err := json.Unmarshal(raw, &request); err != nil {
		return nil, err
	}
	if len(request.Fields) == 0 {
		return nil, ruleConflict()
	}
	prev := s.store.Settings()
	plan, err := request.plan(prev, raw)
	if err != nil {
		return nil, err
	}
	var names []string
	var effective model.Intranet
	if plan != nil {
		effective, err = model.ParseIntranet(plan.candidate.IntranetBypass)
		if err != nil {
			return map[string]any{"valid": false, "issue": "intranet"}, nil
		}
		before, after := reflect.ValueOf(prev), reflect.ValueOf(plan.candidate)
		for i := 0; i < before.NumField(); i++ {
			if settingsFieldEqual(before.Field(i), after.Field(i)) {
				continue
			}
			name, _, _ := strings.Cut(before.Type().Field(i).Tag.Get("json"), ",")
			if name != "" && name != "-" {
				names = append(names, name)
			}
		}
	}
	return map[string]any{"valid": true, "fields": names, "mayReload": plan != nil && len(names) > 0 && plan.reload && s.engine.IsRunning(),
		"undo": false, "suffixCount": len(effective.Suffixes), "prefixCount": len(effective.Prefixes)}, nil
}

type changeEntry struct {
	When   int64  `json:"when"`
	Method string `json:"method"`
	Status string `json:"status"`
}

// Session-local activity contains only allow-listed action names and results.
// No payload, path, group, node, URL, error text, or backup survives here.
type changeHistory struct {
	mu      sync.Mutex
	entries []changeEntry
}

func recordable(method string) bool {
	switch method {
	case "settings/update", "rule/save", "rule/delete", "rule/resetDefaults", "rule/swapOrder", "config/undo",
		"policy/select", "subscription/add", "subscription/importRaw", "subscription/refresh", "group/importFile", "sync/pull", "sync/push", "backup/import",
		"core/resetNetwork", "core/reclaimSystemProxy":
		return true
	}
	return false
}
func (h *changeHistory) record(method string, result any, err error) {
	status := "completed"
	if err != nil {
		status = "failed"
	} else if reply, ok := result.(map[string]any); ok {
		if reply["needsConfirmation"] == true || reply["blocked"] == true {
			status = "review"
		}
		if reply["ok"] == false {
			status = "notApplied"
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.entries) == 32 {
		h.entries = h.entries[1:]
	}
	h.entries = append(h.entries, changeEntry{model.NowMs(), method, status})
}
func (h *changeHistory) list() []changeEntry {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]changeEntry{}, h.entries...)
}
