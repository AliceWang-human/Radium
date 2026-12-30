package override

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/hacrubin/hacbox/core-shared/dnsaddress"
	"github.com/hacrubin/hacbox/core-shared/rulematch"
	"github.com/hacrubin/hacbox/core-shared/subscription"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

var overrideNodeRefPattern = regexp.MustCompile(`(?i)node:(\d+)`)

// UnparseableOverrideProtectedNodeIDs returns node IDs that appear inside raw overrideJSON
// when raw overrideJSON cannot be safely parsed as a structured JSON object, so callers
// such as deduplication can avoid deleting nodes that an unparseable override may depend on.
func UnparseableOverrideProtectedNodeIDs(overrideJSON string) map[int64]bool {
	trimmed := strings.TrimSpace(overrideJSON)
	if trimmed == "" {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err == nil && obj != nil {
		return nil
	}
	matches := overrideNodeRefPattern.FindAllStringSubmatch(trimmed, -1)
	if len(matches) == 0 {
		return nil
	}
	out := make(map[int64]bool, len(matches))
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		if id, err := strconv.ParseInt(m[1], 10, 64); err == nil && id > 0 {
			out[id] = true
		}
	}
	return out
}

// RemapAppendNodeGroupRefs rewrites node:<id> references inside overrideJSON.appendNodeGroups
// (whether enabled or temporarily disabled) using remapped, preserving order and deduplicating
// memberRefs while leaving all other override fields untouched.
func RemapAppendNodeGroupRefs(overrideJSON string, remapped map[int64]int64) (string, bool) {
	trimmed := strings.TrimSpace(overrideJSON)
	if trimmed == "" || len(remapped) == 0 {
		return overrideJSON, false
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(trimmed), &root); err != nil || root == nil {
		return overrideJSON, false
	}
	rawGroups, ok := root["appendNodeGroups"].([]any)
	if !ok || len(rawGroups) == 0 {
		return overrideJSON, false
	}
	anyChanged := false
	for i, item := range rawGroups {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		rawRefs, ok := entry["memberRefs"].([]any)
		if !ok || len(rawRefs) == 0 {
			continue
		}
		seen := make(map[string]bool, len(rawRefs))
		nextRefs := make([]any, 0, len(rawRefs))
		entryChanged := false
		for _, r := range rawRefs {
			s, ok := r.(string)
			if !ok {
				nextRefs = append(nextRefs, r)
				continue
			}
			clean := strings.TrimSpace(s)
			mapped := clean
			if strings.HasPrefix(strings.ToLower(clean), "node:") {
				if id, err := strconv.ParseInt(strings.TrimSpace(clean[5:]), 10, 64); err == nil {
					if nextID, exists := remapped[id]; exists && nextID != id {
						mapped = fmt.Sprintf("node:%d", nextID)
						entryChanged = true
					}
				}
			}
			if mapped == "" {
				continue
			}
			if !seen[mapped] {
				seen[mapped] = true
				nextRefs = append(nextRefs, mapped)
			} else {
				entryChanged = true
			}
		}
		if entryChanged {
			entry["memberRefs"] = nextRefs
			rawGroups[i] = entry
			anyChanged = true
		}
	}
	if !anyChanged {
		return overrideJSON, false
	}
	root["appendNodeGroups"] = rawGroups
	encoded, err := json.Marshal(root)
	if err != nil {
		return overrideJSON, false
	}
	return string(encoded), true
}

// GroupNodeAppend injects custom/chain node refs into target policy group(s) on every compile,
// surviving subscription refreshes in FULL_CONFIG or NODES_ONLY mode.
type GroupNodeAppend struct {
	TargetGroupTag string   `json:"targetGroupTag"` // exact group tag or "*" for all selector groups
	MemberRefs     []string `json:"memberRefs"`     // canonical refs such as "node:42"
}

// Config is the portable user override layer applied cleanly on top of compiled sing-box configs
// across Android, Windows, macOS, and CloudSync.
type Config struct {
	Enabled          bool                `json:"enabled"`
	PrependRules     []string            `json:"prependRules,omitempty"`
	AppendRules      []string            `json:"appendRules,omitempty"`
	Hosts            map[string][]string `json:"hosts,omitempty"`
	DirectDns        string              `json:"directDns,omitempty"`
	RemoteDns        string              `json:"remoteDns,omitempty"`
	AppendNodeGroups []GroupNodeAppend   `json:"appendNodeGroups,omitempty"`
	JsonMergePatch   string              `json:"jsonMergePatch,omitempty"`
}

// HasActiveChanges reports whether cfg has anything to apply.
func (c Config) HasActiveChanges() bool {
	if !c.Enabled {
		return false
	}
	return len(c.PrependRules) > 0 ||
		len(c.AppendRules) > 0 ||
		len(c.Hosts) > 0 ||
		strings.TrimSpace(c.DirectDns) != "" ||
		strings.TrimSpace(c.RemoteDns) != "" ||
		len(c.AppendNodeGroups) > 0 ||
		strings.TrimSpace(c.JsonMergePatch) != ""
}

// ApplyToPolicyGroups returns a copy of groups with AppendNodeGroups injected (deduplicated).
func ApplyToPolicyGroups(groups []topology.PolicyGroupInput, cfg Config) []topology.PolicyGroupInput {
	if !cfg.Enabled || len(cfg.AppendNodeGroups) == 0 || len(groups) == 0 {
		return groups
	}
	out := make([]topology.PolicyGroupInput, len(groups))
	for i, g := range groups {
		cp := g
		cp.MemberRefs = append([]string(nil), g.MemberRefs...)
		seen := make(map[string]bool, len(cp.MemberRefs))
		for _, r := range cp.MemberRefs {
			seen[strings.TrimSpace(r)] = true
		}
		for _, rule := range cfg.AppendNodeGroups {
			target := strings.TrimSpace(rule.TargetGroupTag)
			match := false
			if target == "*" {
				match = strings.EqualFold(cp.Type, "selector") || cp.Type == ""
			} else if target != "" {
				match = cp.Tag == target
			}
			if !match {
				continue
			}
			for _, ref := range rule.MemberRefs {
				clean := strings.TrimSpace(ref)
				if clean == "" || seen[clean] {
					continue
				}
				seen[clean] = true
				cp.MemberRefs = append(cp.MemberRefs, clean)
			}
		}
		out[i] = cp
	}
	return out
}

// ApplyToSingBoxJSON layers subscription hosts plus user overrides (prepend/append rules, static hosts,
// DNS overrides, and RFC 7396 JSON Merge Patch) onto an already-compiled sing-box v1.14.6 JSON document.
func ApplyToSingBoxJSON(
	configJSON string,
	cfg Config,
	subHosts map[string][]string,
	primaryTag string,
) (string, []string, error) {
	return ApplyForMode(configJSON, cfg, subHosts, primaryTag, "RULE")
}

// ApplyForMode keeps the selected mode authoritative even for a merge patch.
// Hosts, DNS and other unrelated preferences still apply in every mode.
func ApplyForMode(configJSON string, cfg Config, subHosts map[string][]string, primaryTag, mode string) (string, []string, error) {
	allowRouting := strings.EqualFold(mode, "RULE") || mode == ""
	if allowRouting {
		if err := cfg.ValidateMatchers(); err != nil {
			return "", nil, err
		}
	}
	needHosts := len(subHosts) > 0 || (cfg.Enabled && len(cfg.Hosts) > 0)
	if !needHosts && !cfg.HasActiveChanges() {
		return configJSON, nil, nil
	}

	var root map[string]any
	if err := json.Unmarshal([]byte(configJSON), &root); err != nil {
		return "", nil, fmt.Errorf("override: invalid base sing-box JSON: %w", err)
	}
	var warnings []string

	// Collect known outbound tags so override rule targets validate cleanly.
	knownTags := map[string]bool{"direct": true}
	if obs, ok := root["outbounds"].([]any); ok {
		for _, item := range obs {
			if m, ok := item.(map[string]any); ok {
				if tag, ok := m["tag"].(string); ok && tag != "" {
					knownTags[tag] = true
				}
			}
		}
	}
	if eps, ok := root["endpoints"].([]any); ok {
		for _, item := range eps {
			if m, ok := item.(map[string]any); ok {
				if tag, ok := m["tag"].(string); ok && tag != "" {
					knownTags[tag] = true
				}
			}
		}
	}
	if strings.TrimSpace(primaryTag) == "" {
		if knownTags["proxy"] {
			primaryTag = "proxy"
		} else {
			primaryTag = "direct"
		}
	}

	// 1. Prepend / Append Mihomo rule lines
	if allowRouting && cfg.Enabled && (len(cfg.PrependRules) > 0 || len(cfg.AppendRules) > 0) {
		routeObj, _ := root["route"].(map[string]any)
		if routeObj == nil {
			routeObj = map[string]any{}
			root["route"] = routeObj
		}
		knownRuleSets := map[string]bool{}
		if rsList, ok := routeObj["rule_set"].([]any); ok {
			for _, item := range rsList {
				if m, ok := item.(map[string]any); ok {
					if tag, ok := m["tag"].(string); ok && tag != "" {
						knownRuleSets[tag] = true
					}
				}
			}
		}
		existingRules, _ := routeObj["rules"].([]any)
		prepended, _ := compileRuleLines(cfg.PrependRules, knownTags, knownRuleSets, primaryTag, false, &warnings)
		appended, appendFinal := compileRuleLines(cfg.AppendRules, knownTags, knownRuleSets, primaryTag, true, &warnings)

		if len(prepended) > 0 {
			insertAt := findPrependInsertIndex(existingRules)
			merged := make([]any, 0, len(existingRules)+len(prepended))
			merged = append(merged, existingRules[:insertAt]...)
			merged = append(merged, prepended...)
			merged = append(merged, existingRules[insertAt:]...)
			existingRules = merged
		}
		if len(appended) > 0 {
			existingRules = append(existingRules, appended...)
		}
		routeObj["rules"] = existingRules
		if appendFinal != "" {
			if appendFinal == "block" && !knownTags["block"] {
				// A terminal MATCH cannot use a rule action. Ensure its
				// outbound exists even if no selector includes a block member.
				obs, _ := root["outbounds"].([]any)
				root["outbounds"] = append(obs, map[string]any{"type": "block", "tag": "block"})
			}
			routeObj["final"] = appendFinal
		}
	}

	// 2. Merge static DNS hosts (subscription hosts + user override hosts)
	mergedHosts := make(map[string][]string)
	addHostMap(mergedHosts, subHosts, &warnings)
	if cfg.Enabled {
		addHostMap(mergedHosts, cfg.Hosts, &warnings)
	}
	if len(mergedHosts) > 0 {
		injectHostsDNS(root, mergedHosts)
	}

	// 3. Optional DNS server overrides (directDns / remoteDns)
	if cfg.Enabled {
		hasLocalDns := hasDnsServerTag(root, "dns-local")
		resolver := ""
		if hasLocalDns {
			resolver = "dns-local"
		}
		if d := strings.TrimSpace(cfg.DirectDns); d != "" {
			srv, err := dnsaddress.Server(d, "dns-direct", "", resolver)
			if err != nil {
				return "", warnings, fmt.Errorf("directDns override: %w", err)
			}
			replaceDnsServer(root, "dns-direct", srv)
		}
		if r := strings.TrimSpace(cfg.RemoteDns); r != "" {
			detour := primaryTag
			if detour == "direct" {
				detour = ""
			}
			srv, err := dnsaddress.Server(r, "dns-remote", detour, resolver)
			if err != nil {
				return "", warnings, fmt.Errorf("remoteDns override: %w", err)
			}
			replaceDnsServer(root, "dns-remote", srv)
		}
	}

	// 4. Advanced RFC 7396 JSON Merge Patch
	if cfg.Enabled && strings.TrimSpace(cfg.JsonMergePatch) != "" {
		var patch any
		if err := json.Unmarshal([]byte(cfg.JsonMergePatch), &patch); err != nil {
			return "", warnings, fmt.Errorf("override JSON patch syntax error: %w", err)
		}
		pm, ok := patch.(map[string]any)
		if !ok {
			return "", warnings, fmt.Errorf("override JSON patch must be a JSON object")
		}
		if !allowRouting {
			for key := range pm {
				switch strings.ToLower(key) {
				case "route", "outbounds", "endpoints":
					delete(pm, key)
				}
			}
		}
		root = mergePatchObject(root, pm)
	}

	if allowRouting {
		route, _ := root["route"].(map[string]any)
		if needsProcessLookup(route["rules"]) {
			route["find_process"] = true
		}
	}
	encoded, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return "", warnings, err
	}
	return string(encoded), warnings, nil
}

// ParseHostsText parses lines like "example.com = 1.2.3.4, 5.6.7.8" or "1.2.3.4 example.com".
func ParseHostsText(raw string) map[string][]string {
	out := make(map[string][]string)
	for _, line := range strings.Split(raw, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if idx := strings.IndexAny(s, "=:"); idx > 0 && !strings.Contains(s[:idx], " ") {
			host := strings.TrimSpace(s[:idx])
			rhs := strings.TrimSpace(s[idx+1:])
			// Guard against bare IPv6 address before space (e.g. "::1 localhost")
			if _, err := netip.ParseAddr(strings.Fields(s)[0]); err != nil && host != "" {
				for _, tok := range strings.FieldsFunc(rhs, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
					if addr, err := netip.ParseAddr(strings.TrimSpace(tok)); err == nil {
						out[host] = append(out[host], addr.String())
					}
				}
				continue
			}
		}
		fields := strings.Fields(s)
		if len(fields) >= 2 {
			if addr, err := netip.ParseAddr(fields[0]); err == nil {
				for _, h := range fields[1:] {
					if strings.HasPrefix(h, "#") {
						break
					}
					out[h] = append(out[h], addr.String())
				}
			} else {
				// Also accept "domain ip [ip2 ...]" format
				host := fields[0]
				for _, tok := range fields[1:] {
					if strings.HasPrefix(tok, "#") {
						break
					}
					if addr, err := netip.ParseAddr(strings.TrimRight(tok, ",")); err == nil {
						out[host] = append(out[host], addr.String())
					}
				}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func findPrependInsertIndex(rules []any) int {
	idx := 0
	for i, item := range rules {
		m, ok := item.(map[string]any)
		if !ok {
			break
		}
		action, _ := m["action"].(string)
		if action == "hijack-dns" || action == "sniff" || action == "resolve" {
			idx = i + 1
			continue
		}
		break
	}
	return idx
}

func compileRuleLines(
	lines []string,
	knownTags map[string]bool,
	knownRuleSets map[string]bool,
	primaryTag string,
	allowMatchFinal bool,
	warnings *[]string,
) ([]any, string) {
	var out []any
	finalOverride := ""
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Allow raw sing-box JSON rule object lines too
		if strings.HasPrefix(line, "{") {
			var obj map[string]any
			if err := json.Unmarshal([]byte(line), &obj); err == nil {
				out = append(out, obj)
				continue
			}
		}
		atom, ok := subscription.ParseMihomoRuleLine(line)
		if !ok {
			*warnings = append(*warnings, fmt.Sprintf("ignored unparseable override rule: %q", line))
			continue
		}
		if atom.Kind == "MATCH" {
			if !allowMatchFinal {
				*warnings = append(*warnings, fmt.Sprintf("ignored MATCH in prependRules (would swallow all traffic): %q", line))
				continue
			}
			t := strings.TrimSpace(atom.Outbound)
			switch strings.ToUpper(t) {
			case "DIRECT", "PASS":
				finalOverride = "direct"
			case "PROXY":
				finalOverride = primaryTag
			case "REJECT", "BLOCK", "REJECT-DROP":
				finalOverride = "block"
			default:
				clean := strings.TrimPrefix(t, "pg:")
				if knownTags[clean] {
					finalOverride = clean
				} else {
					*warnings = append(*warnings, fmt.Sprintf("override MATCH target %q not found; kept default final", t))
				}
			}
			continue
		}
		ruleObj := map[string]any{}
		switch atom.Kind {
		case "DOMAIN":
			ruleObj["domain"] = []string{atom.Value}
		case "DOMAIN-SUFFIX":
			ruleObj["domain_suffix"] = []string{strings.TrimPrefix(atom.Value, ".")}
		case "DOMAIN-KEYWORD":
			ruleObj["domain_keyword"] = []string{atom.Value}
		case "DOMAIN-REGEX", "PROCESS-PATH-REGEX", "PROCESS-NAME-REGEX":
			expr, err := subscription.MatcherExpression(atom.Kind, atom.Value)
			if err != nil {
				*warnings = append(*warnings, "invalid "+atom.Kind)
				continue
			}
			key := "process_path_regex"
			if atom.Kind == "DOMAIN-REGEX" {
				key = "domain_regex"
			}
			ruleObj[key] = []string{expr}
		case "PROCESS-PATH":
			ruleObj["process_path"] = []string{atom.Value}
		case "IP-CIDR", "IP-CIDR6":
			ruleObj["ip_cidr"] = []string{atom.Value}
		case "SRC-IP-CIDR":
			ruleObj["source_ip_cidr"] = []string{atom.Value}
		case "DST-PORT":
			ports, err := rulematch.ParsePorts(atom.Value)
			if err != nil {
				*warnings = append(*warnings, err.Error())
				continue
			}
			ports.Apply(ruleObj)
		case "PROCESS-NAME":
			ruleObj["process_name"] = []string{atom.Value}
		case "PACKAGE-NAME":
			ruleObj["package_name"] = []string{atom.Value}
		case "NETWORK":
			ruleObj["network"] = []string{strings.ToLower(atom.Value)}
		case "GEOIP", "GEOSITE":
			if prefixes := subscription.PrivateGeoIP(atom.Kind, atom.Value); prefixes != nil {
				ruleObj["ip_cidr"] = prefixes
				break
			}
			tag := subscription.MapBuiltinRuleSetTag(atom.Kind, atom.Value)
			if tag == "" {
				*warnings = append(*warnings, fmt.Sprintf("override rule %q: no bundled .srs for %s", line, atom.Value))
				continue
			}
			if !knownRuleSets[tag] {
				*warnings = append(*warnings, fmt.Sprintf("override rule %q: rule-set %q is not loaded in active config", line, tag))
				continue
			}
			ruleObj["rule_set"] = []string{tag}
		case "RULE-SET":
			atom.Value = strings.ToLower(atom.Value)
			if !knownRuleSets[atom.Value] {
				*warnings = append(*warnings, fmt.Sprintf("override rule %q: rule-set %q is not loaded in active config", line, atom.Value))
				continue
			}
			ruleObj["rule_set"] = []string{atom.Value}
		default:
			*warnings = append(*warnings, fmt.Sprintf("ignored unsupported override rule kind: %s", atom.Kind))
			continue
		}

		target := strings.TrimSpace(atom.Outbound)
		switch strings.ToUpper(target) {
		case "REJECT", "BLOCK":
			ruleObj["action"] = "reject"
			ruleObj["no_drop"] = true
		case "REJECT-DROP":
			ruleObj["action"] = "reject"
			ruleObj["method"] = "drop"
		case "DIRECT", "PASS":
			ruleObj["action"] = "route"
			ruleObj["outbound"] = "direct"
		case "PROXY":
			ruleObj["action"] = "route"
			ruleObj["outbound"] = primaryTag
		default:
			cleanTag := strings.TrimPrefix(target, "pg:")
			if knownTags[cleanTag] {
				ruleObj["action"] = "route"
				ruleObj["outbound"] = cleanTag
			} else {
				*warnings = append(*warnings, fmt.Sprintf("override rule target %q not found; routed to %s", target, primaryTag))
				ruleObj["action"] = "route"
				ruleObj["outbound"] = primaryTag
			}
		}
		out = append(out, ruleObj)
	}
	return out, finalOverride
}

func addHostMap(dst, src map[string][]string, warnings *[]string) {
	for rawHost, vals := range src {
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawHost)), ".")
		if host == "" {
			continue
		}
		var valid []string
		for _, v := range vals {
			if addr, err := netip.ParseAddr(strings.TrimSpace(v)); err == nil {
				valid = append(valid, addr.String())
			} else if strings.TrimSpace(v) != "" {
				*warnings = append(*warnings, fmt.Sprintf("ignored invalid host IP %q for %q", v, host))
			}
		}
		if len(valid) > 0 {
			dst[host] = valid
		}
	}
}

func injectHostsDNS(root map[string]any, hosts map[string][]string) {
	dnsObj, _ := root["dns"].(map[string]any)
	if dnsObj == nil {
		dnsObj = map[string]any{}
		root["dns"] = dnsObj
	}
	predefined := make(map[string]any, len(hosts))
	domains := make([]string, 0, len(hosts))
	for h, ips := range hosts {
		predefined[h] = ips
		domains = append(domains, h)
	}
	sort.Strings(domains)

	hostsServer := map[string]any{
		"type":       "hosts",
		"tag":        "dns-hosts",
		"predefined": predefined,
	}
	replaceOrPrependDnsServer(dnsObj, "dns-hosts", hostsServer)

	existingRules, _ := dnsObj["rules"].([]any)
	hostRule := map[string]any{
		"domain": domains,
		"server": "dns-hosts",
	}
	// Keep the system prefix (including client AAAA suppression) intact.
	// Late denials take priority over Hosts only for names present in Hosts.
	// Moving the denial itself would change the order for unrelated domains.
	pos := 0
	var blocks, priority []any
	for i, existing := range existingRules {
		rule, _ := existing.(map[string]any)
		deny := rule["action"] == "reject" || (rule["action"] == "predefined" && rule["query_type"] == nil)
		if i == pos && (deny || rule["preferred_by"] != nil ||
			(rule["action"] == "predefined" && rule["inbound"] != nil && rule["domain"] == nil && rule["rule_set"] == nil)) {
			pos++
			continue
		}
		if !deny {
			continue
		}
		match := maps.Clone(rule)
		action := map[string]any{}
		for _, key := range []string{"action", "rcode", "method", "no_drop", "answer", "ns", "extra"} {
			if v, ok := match[key]; ok {
				action[key] = v
				delete(match, key)
			}
		}
		// The builder can generate many NOERROR rules. Share one domain list.
		if action["action"] == "predefined" && action["rcode"] == "NOERROR" && len(action) == 2 {
			blocks = append(blocks, match)
		} else {
			priority = append(priority, hostsDenial(domains, match, action))
		}
	}
	if len(blocks) > 0 {
		priority = append(priority, hostsDenial(domains,
			map[string]any{"type": "logical", "mode": "or", "rules": blocks},
			map[string]any{"action": "predefined", "rcode": "NOERROR"}))
	}
	dnsObj["rules"] = slices.Insert(existingRules, pos, append(priority, hostRule)...)
}

func hostsDenial(domains []string, match, action map[string]any) map[string]any {
	action["type"], action["mode"] = "logical", "and"
	action["rules"] = []any{map[string]any{"domain": domains}, match}
	return action
}

func replaceOrPrependDnsServer(dnsObj map[string]any, tag string, srv map[string]any) {
	servers, _ := dnsObj["servers"].([]any)
	for i, item := range servers {
		if m, ok := item.(map[string]any); ok && m["tag"] == tag {
			servers[i] = srv
			dnsObj["servers"] = servers
			return
		}
	}
	dnsObj["servers"] = append([]any{srv}, servers...)
}

func replaceDnsServer(root map[string]any, tag string, srv map[string]any) {
	dnsObj, _ := root["dns"].(map[string]any)
	if dnsObj == nil {
		return
	}
	replaceOrPrependDnsServer(dnsObj, tag, srv)
}

func hasDnsServerTag(root map[string]any, tag string) bool {
	dnsObj, _ := root["dns"].(map[string]any)
	if dnsObj == nil {
		return false
	}
	servers, _ := dnsObj["servers"].([]any)
	for _, item := range servers {
		if m, ok := item.(map[string]any); ok && m["tag"] == tag {
			return true
		}
	}
	return false
}

// mergePatchObject implements RFC 7396 JSON Merge Patch.
func mergePatchObject(target, patch map[string]any) map[string]any {
	out := make(map[string]any, len(target)+len(patch))
	for k, v := range target {
		out[k] = v
	}
	for k, pv := range patch {
		if pv == nil {
			delete(out, k)
			continue
		}
		if pm, ok := pv.(map[string]any); ok {
			if tm, ok := out[k].(map[string]any); ok {
				out[k] = mergePatchObject(tm, pm)
				continue
			}
			out[k] = mergePatchObject(map[string]any{}, pm)
			continue
		}
		out[k] = pv
	}
	return out
}
