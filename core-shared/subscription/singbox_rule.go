package subscription

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/hacrubin/hacbox/core-shared/rulematch"
)

// Only accept fields the compact desktop rule can preserve. In particular,
// dropping a matcher from an otherwise supported rule can broaden a reject.
type singBoxRouteRule struct {
	Type             string                     `json:"type"`
	Action           string                     `json:"action"`
	Outbound         string                     `json:"outbound"`
	Method           string                     `json:"method"`
	NoDrop           *bool                      `json:"no_drop"`
	Invert           bool                       `json:"invert"`
	Domain           badoption.Listable[string] `json:"domain"`
	DomainSuffix     badoption.Listable[string] `json:"domain_suffix"`
	DomainRegex      badoption.Listable[string] `json:"domain_regex"`
	DomainKeyword    badoption.Listable[string] `json:"domain_keyword"`
	IPCIDR           badoption.Listable[string] `json:"ip_cidr"`
	PortRange        badoption.Listable[string] `json:"port_range"`
	Port             badoption.Listable[uint16] `json:"port"`
	Network          badoption.Listable[string] `json:"network"`
	ProcessName      badoption.Listable[string] `json:"process_name"`
	ProcessPath      badoption.Listable[string] `json:"process_path"`
	ProcessPathRegex badoption.Listable[string] `json:"process_path_regex"`
	RuleSet          badoption.Listable[string] `json:"rule_set"`
}

func isDefaultDNSHijack(rule map[string]any) bool {
	if len(rule) != 2 {
		return false
	}
	single := func(value any) any {
		if list, ok := value.([]any); ok && len(list) == 1 {
			return list[0]
		}
		return value
	}
	return single(rule["protocol"]) == "dns" || single(rule["port"]) == float64(53)
}

// RouteRuleError identifies the 1-based rule without requiring callers to
// copy parser messages (which can contain user-provided configuration).
type RouteRuleError struct {
	Number int
	cause  error
}

func (e *RouteRuleError) Error() string {
	return fmt.Sprintf("sing-box route rule #%d: %v", e.Number, e.cause)
}
func (e *RouteRuleError) Unwrap() error { return e.cause }

func parseSingBoxRules(bundle *ParsedBundle, raw any) error {
	if raw == nil {
		return nil
	}
	rules, ok := raw.([]any)
	if !ok {
		return fmt.Errorf("sing-box route.rules must be an array")
	}
	for i, value := range rules {
		m, _ := value.(map[string]any)
		action, _ := m["action"].(string)
		// The desktop emits its own unconditional initialization rules.
		// Never discard a conditional action or a custom action option.
		if ((action == "sniff" || action == "resolve" || action == "hijack-dns") && len(m) == 1) ||
			(action == "hijack-dns" && isDefaultDNSHijack(m)) {
			bundle.warn("route.rules", i+1, action+" 将由桌面端设置控制，原配置中的此项会被跳过", false)
			continue
		}
		rule, err := parseSingBoxRule(m)
		if err != nil {
			return &RouteRuleError{Number: i + 1, cause: err}
		}
		rule.Name = fmt.Sprintf("%s #%d", rule.Outbound, i+1)
		bundle.Rules = append(bundle.Rules, rule)
	}
	return nil
}

// A disjunction of identical matcher kinds is representable by one list.
// Do not flatten mixed fields, inverted children or nested actions.
func flattenRuleAlternatives(m map[string]any) (map[string]any, error) {
	children, _ := m["rules"].([]any)
	if m["mode"] != "or" || len(children) == 0 {
		return nil, fmt.Errorf("unsupported logical rule")
	}
	merged := make(map[string]any, len(m))
	for key, value := range m {
		switch key {
		case "type", "mode", "rules":
		case "action", "outbound", "method", "no_drop", "invert":
			merged[key] = value
		default:
			return nil, fmt.Errorf("unexpected condition on logical rule")
		}
	}
	var field string
	var values []any
	for _, item := range children {
		child, ok := item.(map[string]any)
		if !ok || len(child) != 1 {
			return nil, fmt.Errorf("cannot flatten compound condition")
		}
		for key, value := range child {
			switch key {
			case "domain", "domain_suffix", "domain_keyword", "domain_regex", "port", "port_range", "ip_cidr", "network", "process_name", "process_path", "process_path_regex":
			default:
				return nil, fmt.Errorf("cannot flatten this condition")
			}
			if field != "" && key != field {
				return nil, fmt.Errorf("cannot flatten different matcher kinds")
			}
			field = key
			if list, ok := value.([]any); ok {
				if len(list) == 0 {
					return nil, fmt.Errorf("empty logical condition")
				}
				values = append(values, list...)
			} else {
				values = append(values, value)
			}
		}
	}
	merged[field] = values
	return merged, nil
}

func parseSingBoxRule(m map[string]any) (ParsedRule, error) {
	var r ParsedRule
	if m["type"] == "logical" {
		flat, err := flattenRuleAlternatives(m)
		if err != nil {
			return r, err
		}
		m = flat
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return r, err
	}
	var src singBoxRouteRule
	if err := singjson.UnmarshalDisallowUnknownFields(raw, &src); err != nil {
		return r, fmt.Errorf("unsupported or invalid rule: %w", err)
	}
	if src.Type != "" && src.Type != "default" {
		return r, fmt.Errorf("unsupported rule type %q", src.Type)
	}
	switch src.Action {
	case "", "route":
		if strings.TrimSpace(src.Outbound) == "" || src.Method != "" || src.NoDrop != nil {
			return r, fmt.Errorf("route requires an outbound without reject options")
		}
		r.Outbound = strings.TrimSpace(src.Outbound)
	case "reject":
		if src.Outbound != "" || (src.Method != "" && src.Method != "default" && src.Method != "drop" && src.Method != "reply") {
			return r, fmt.Errorf("unsupported reject options")
		}
		r.Reject, r.Outbound = true, "REJECT"
		r.AllowDrop = src.NoDrop == nil || !*src.NoDrop
		if src.Method == "drop" && !r.AllowDrop {
			return r, fmt.Errorf("incompatible reject method drop and no_drop")
		}
		r.RejectMethod = src.Method
	default:
		return r, fmt.Errorf("unsupported action %q", src.Action)
	}
	for _, network := range src.Network {
		if network != "tcp" && network != "udp" && network != "icmp" {
			return r, fmt.Errorf("unsupported network %q", network)
		}
	}
	for _, expr := range src.DomainRegex {
		if _, err := MatcherExpression("DOMAIN-REGEX", expr); err != nil {
			return r, fmt.Errorf("invalid domain_regex: %w", err)
		}
	}
	r.DomainRegexes = strings.Join(src.DomainRegex, "\n")
	for _, expr := range src.ProcessPathRegex {
		if expr == "" || strings.TrimSpace(expr) != expr || strings.ContainsAny(expr, "\r\n") {
			return r, fmt.Errorf("invalid process_path_regex line")
		}
		if _, err := regexp.Compile(expr); err != nil {
			return r, fmt.Errorf("invalid process_path_regex: %w", err)
		}
	}
	r.ProcessPathRegexes = strings.Join(src.ProcessPathRegex, "\n")
	// Other desktop rule fields are delimiter-separated. Reject an ambiguous literal
	// rather than splitting a path or regex into several independent conditions.
	for _, field := range []struct {
		values []string
		dest   *string
	}{
		{src.Domain, &r.Domains},
		{src.DomainSuffix, &r.DomainSuffixes},
		{src.DomainKeyword, &r.DomainKeywords},
		{src.IPCIDR, &r.IpCidrs},
		{src.RuleSet, &r.RuleSets},
		{src.ProcessName, &r.ProcessNames},
		{src.ProcessPath, &r.ProcessPaths},
		{src.Network, &r.Network},
	} {
		for _, value := range field.values {
			if value == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, ",;\r\n") {
				return r, fmt.Errorf("cannot represent empty, padded or delimiter-containing matcher")
			}
		}
		*field.dest = strings.Join(field.values, ",")
	}
	if r.RuleSets != "" && (r.Domains != "" || r.DomainSuffixes != "" || r.DomainKeywords != "" || r.DomainRegexes != "" || r.IpCidrs != "") {
		return r, fmt.Errorf("cannot split a rule combining rule_set with explicit address matchers")
	}
	ports := make([]string, 0, len(src.Port))
	for _, port := range src.Port {
		if port == 0 {
			return r, fmt.Errorf("unsupported port 0")
		}
		ports = append(ports, strconv.Itoa(int(port)))
	}
	for _, v := range src.PortRange {
		if ps, err := rulematch.ParsePorts(v); err != nil || len(ps) != 1 || !strings.Contains(v, ":") {
			return r, fmt.Errorf("invalid port_range")
		}
		ports = append(ports, v)
	}
	r.Ports = strings.Join(ports, ",")
	if r.Domains == "" && r.DomainSuffixes == "" && r.DomainKeywords == "" && r.DomainRegexes == "" && r.IpCidrs == "" &&
		r.RuleSets == "" && r.Ports == "" && r.Network == "" && r.ProcessNames == "" &&
		r.ProcessPaths == "" && r.ProcessPathRegexes == "" {
		return r, fmt.Errorf("unconditional rules require an explicit route.final")
	}
	r.Enabled, r.Invert = true, src.Invert
	return r, nil
}
