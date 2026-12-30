package override

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hacrubin/hacbox/core-shared/rulematch"
	"github.com/hacrubin/hacbox/core-shared/subscription"
)

// RuleSetTags includes dependencies referenced exclusively by override lines,
// including nested logical rules in native JSON.
func (c Config) RuleSetTags() []string {
	if !c.Enabled {
		return nil
	}
	var tags []string
	collect := func(raw string) {
		if v := strings.ToLower(strings.TrimSpace(raw)); v != "" {
			tags = append(tags, v)
		}
	}
	var visit func(map[string]any)
	visit = func(m map[string]any) {
		switch v := m["rule_set"].(type) {
		case string:
			collect(v)
		case []any:
			for _, item := range v {
				if t, ok := item.(string); ok {
					collect(t)
				}
			}
		}
		children, _ := m["rules"].([]any)
		for _, r := range children {
			if sub, ok := r.(map[string]any); ok {
				visit(sub)
			}
		}
	}
	for _, lines := range [][]string{c.PrependRules, c.AppendRules} {
		for _, line := range lines {
			if strings.HasPrefix(strings.TrimSpace(line), "{") {
				var v map[string]any
				if json.Unmarshal([]byte(line), &v) == nil {
					visit(v)
				}
				continue
			}
			atom, ok := subscription.ParseMihomoRuleLine(line)
			if !ok {
				continue
			}
			switch atom.Kind {
			case "RULE-SET":
				collect(atom.Value)
			case "GEOSITE", "GEOIP":
				collect(subscription.MapBuiltinRuleSetTag(atom.Kind, atom.Value))
			}
		}
	}
	return tags
}

func (c Config) ValidateMatchers() error {
	if !c.Enabled {
		return nil
	}
	for _, block := range []struct {
		kind  string
		lines []string
	}{{"prependRules", c.PrependRules}, {"appendRules", c.AppendRules}} {
		for i, line := range block.lines {
			if strings.HasPrefix(strings.TrimSpace(line), "{") {
				continue
			}
			atom, ok := subscription.ParseMihomoRuleLine(line)
			var err error
			switch atom.Kind {
			case "DST-PORT":
				_, err = rulematch.ParsePorts(atom.Value)
			case "DOMAIN-REGEX", "PROCESS-PATH-REGEX", "PROCESS-NAME-REGEX":
				_, err = subscription.MatcherExpression(atom.Kind, atom.Value)
			default:
				continue
			}
			if !ok || err != nil {
				return fmt.Errorf("%s #%d: invalid %s matcher", block.kind, i+1, atom.Kind)
			}
		}
	}
	return nil
}

func needsProcessLookup(v any) bool {
	rules, _ := v.([]any)
	for _, raw := range rules {
		r, _ := raw.(map[string]any)
		if r["process_name"] != nil || r["process_path"] != nil || r["process_path_regex"] != nil || needsProcessLookup(r["rules"]) {
			return true
		}
	}
	return false
}
