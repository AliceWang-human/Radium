package rpc

import (
	_ "embed"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/operation"
)

// The desktop, native bridge and handler use the same command descriptions.
// Extra keys are forward-compatible. Nested setting semantics stay in planSettings.
//
//go:embed write_contract.json
var contractSource []byte

type shape map[string]string
type writeSchema struct {
	Params  shape
	Results []shape
}

var writeSchemas = func() map[string]writeSchema {
	var c map[string]writeSchema
	if err := json.Unmarshal(contractSource, &c); err != nil {
		panic(err)
	}
	return c
}()

func (s shape) matches(v any) bool {
	obj, ok := v.(map[string]any)
	for key, kind := range s {
		if key == "$" {
			return fieldMatches(kind, v)
		}
		field, optional := strings.CutSuffix(key, "?")
		value, exists := obj[field]
		if !ok || (!optional || exists) && !fieldMatches(kind, value) {
			return false
		}
	}
	return true
}

func fieldMatches(kind string, v any) bool {
	switch kind {
	case "snapshot":
		// Typed replies stay typed, no extra serialization of node credentials.
		if s, ok := v.(model.StateSnapshot); ok {
			return s.SnapshotRevision == s.Status.StatusRevision && s.SnapshotRevision < 1<<53 && s.ConfigRevision < 1<<53
		}
		m, _ := v.(map[string]any)
		st, _ := m["status"].(map[string]any)
		return fieldMatches("object", m["settings"]) && fieldMatches("uint", m["snapshotRevision"]) && fieldMatches("uint", m["configRevision"]) && m["snapshotRevision"] == st["statusRevision"]
	case "uint":
		switch n := v.(type) {
		case int:
			return n >= 0 && uint64(n) < 1<<53
		case float64:
			return n >= 0 && n < 1<<53 && n == math.Trunc(n)
		}
		return false
	case "strings":
		if _, ok := v.([]string); ok {
			return true
		}
		a, ok := v.([]any)
		return ok && !slices.ContainsFunc(a, func(x any) bool { _, ok := x.(string); return !ok })
	case "object":
		switch v.(type) {
		case map[string]any, model.ProxyGroup:
			return true
		}
		return false
	case "bool":
		_, ok := v.(bool)
		return ok
	case "true", "false":
		return v == (kind == "true")
	case "string":
		_, ok := v.(string)
		return ok
	case "text":
		s, ok := v.(string)
		return ok && strings.TrimSpace(s) != ""
	default:
		s, ok := v.(string)
		return ok && slices.Contains(strings.Split(kind, "|"), s)
	}
}

func (w writeSchema) action(params json.RawMessage, dispatch action) action {
	return func() (any, error) {
		var input map[string]any
		if json.Unmarshal(params, &input) != nil || !w.Params.matches(input) {
			return nil, errors.New("invalid_command_fields")
		}
		result, err := dispatch()
		if err == nil && !slices.ContainsFunc(w.Results, func(s shape) bool { return s.matches(result) }) {
			return nil, operation.ErrUnknown
		}
		return result, err
	}
}
