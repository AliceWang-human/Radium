package rpc

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMacChangesStayLocalAndRedacted(t *testing.T) {
	s := newIsolatedRPCServer(t)
	before := s.store.ConfigRevision()
	raw := map[string]any{"settings": map[string]any{"intranetBypass": "office.private, 10.90.0.0/20"}, "fields": []string{"intranetBypass"}, "reloadIfRunning": true}
	plan, err := auditRPC(t, s, "settings/preview", raw)
	if err != nil {
		t.Fatal(err)
	}
	result := plan.(map[string]any)
	if result["valid"] != true || result["prefixCount"] != 1 || result["suffixCount"] != 1 || s.store.ConfigRevision() != before || len(s.changes.list()) != 0 {
		t.Fatal("preview changed state", result)
	}
	raw["settings"] = map[string]any{"intranetBypass": "0.0.0.0/0"}
	if v, e := auditRPC(t, s, "settings/preview", raw); e != nil || v.(map[string]any)["valid"] != false {
		t.Fatal("invalid bypass preview")
	}
	if _, err := auditRPC(t, s, "settings/update", raw); err == nil {
		t.Fatal("invalid bypass applied")
	}
	for range 40 {
		s.changes.record("rule/save", raw, nil)
	}
	v, e := auditRPC(t, s, "config/activity", nil)
	data, _ := json.Marshal(v)
	if e != nil || len(v.([]changeEntry)) != 32 || strings.Contains(string(data), "0.0.0.0") {
		t.Fatal("activity is unbounded or exposes input")
	}
}
