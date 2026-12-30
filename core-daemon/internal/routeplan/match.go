package routeplan

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	sbrule "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/service"
)

type evaluator struct {
	ctx       context.Context
	md        adapter.InboundContext
	sets      []definition
	read      LocalRules
	cache     map[string]previewSet
	resolving bool
}

// A missing process, unresolved address or unavailable set is neither true
// nor false. Negation must preserve that distinction.
type outcome string

const (
	yes outcome = "yes"
	no  outcome = "no"
)

func (v outcome) invert() outcome {
	if v == yes {
		return no
	}
	if v == no {
		return yes
	}
	return v
}
func (e *evaluator) match(m ruleMap) outcome {
	v := e.conditions(m)
	if m["invert"] == true {
		return v.invert()
	}
	return v
}
func (e *evaluator) conditions(m ruleMap) outcome {
	if m["type"] == "logical" {
		children, _ := m["rules"].([]any)
		if len(children) == 0 || m["mode"] != "or" && m["mode"] != "and" {
			return "condition"
		}
		target, other := yes, no
		if m["mode"] == "and" {
			target, other = no, yes
		}
		for _, v := range children {
			sub, ok := v.(ruleMap)
			if !ok {
				return "condition"
			}
			switch found := e.match(sub); found {
			case target:
				return target
			case yes, no:
			default:
				other = found
			}
		}
		return other
	}
	// Keep conditions together. In sing-box the address families and the
	// outer conditions of a local rule set can satisfy each other.
	native := ruleMap{}
	pending := yes
	addressPending := false
	for k, v := range m {
		switch k {
		case "action", "outbound", "type", "invert", "no_drop", "method", "strategy", "server", "timeout", "sniffer":
			continue
		case "ip_cidr", "ip_is_private":
			addressPending = addressPending || e.resolving
		case "ip_version":
			if e.resolving {
				pending = "dns"
				continue
			}
		case "process_name", "process_path", "process_path_regex":
			if e.md.ProcessInfo == nil {
				pending = "process"
				continue
			}
		case "preferred_by":
			// Endpoint preferences depend on live peer routes, not the existence
			// of a configured endpoint or the spelling of the destination.
			pending = "preference"
			continue
		case "protocol":
			if e.md.Protocol == "" {
				if m["action"] == "hijack-dns" {
					return no
				}
				pending = "protocol"
				continue
			}
		case "inbound", "network", "port", "port_range", "domain", "domain_suffix", "domain_keyword", "domain_regex", "rule_set":
		default:
			pending = "condition"
			continue
		}
		native[k] = v
	}
	if len(native) == 0 {
		return pending
	}
	result := e.evaluate(native)
	if result == no && addressPending {
		// The domain didn't match. A future address could still match,
		// unless a mandatory condition such as the port already failed.
		for _, key := range []string{"domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "ip_is_private"} {
			delete(native, key)
		}
		if len(native) == 0 || e.evaluate(native) != no {
			return "dns"
		}
	}
	if result != yes {
		return result
	}
	return pending
}

func (e *evaluator) evaluate(native ruleMap) outcome {
	native["action"], native["outbound"] = "route", "preview"
	raw, _ := json.Marshal(native)
	delete(native, "action")
	delete(native, "outbound")
	var opt option.Rule
	if opt.UnmarshalJSONContext(e.ctx, raw) != nil {
		return "condition"
	}
	ctx := e.ctx
	mixed := false
	if len(opt.DefaultOptions.RuleSet) > 0 {
		var missing outcome
		for _, tag := range opt.DefaultOptions.RuleSet {
			if v := e.prepareSet(tag); v != yes {
				missing = v
			}
			mixed = mixed || e.cache[tag].mixed
		}
		if missing != "" {
			if e.excluded(native) {
				return no
			}
			return missing
		}
		// The preview context is isolated. Only its RuleSet lookup is used.
		ctx = service.ContextWith[adapter.Router](service.ContextWithDefaultRegistry(ctx), &localRouter{sets: e.cache})
	}
	rule, err := sbrule.NewRule(ctx, nil, opt, false)
	if err != nil {
		return "condition"
	}
	defer rule.Close()
	if err := rule.Start(); err != nil {
		return "ruleset"
	}
	md := e.md
	// Use sing-box's own group merging. A matched domain can settle an
	// address alternative even when a neighbouring IP rule is deferred.
	md.IgnoreDestinationIPCIDRMatch = e.resolving
	if rule.Match(&md) {
		if md.DeferredIPCIDRMatchGroups != 0 {
			return "dns"
		}
		return yes
	}
	if e.resolving && mixed && !e.excluded(native) {
		return "dns"
	}
	return no
}

// Evaluate independent conditions before returning an unavailable-set
// warning. Address predicates are alternatives and must stay out of this pass.
func (e *evaluator) excluded(native ruleMap) bool {
	required := ruleMap{}
	for _, key := range []string{"port", "port_range", "inbound", "network", "protocol", "ip_version", "process_name", "process_path", "process_path_regex"} {
		if v, ok := native[key]; ok {
			required[key] = v
		}
	}
	return len(required) > 0 && e.evaluate(required) == no
}
func (e *evaluator) close() {
	for _, item := range e.cache {
		if item.set != nil {
			_ = item.set.Close()
		}
	}
}

type previewSet struct {
	set    adapter.RuleSet
	reason outcome
	mixed  bool
}
type localRouter struct {
	adapter.Router
	sets map[string]previewSet
}

func (r *localRouter) RuleSet(tag string) (adapter.RuleSet, bool) {
	v := r.sets[tag].set
	return v, v != nil
}
func (e *evaluator) prepareSet(tag string) outcome {
	if entry, ok := e.cache[tag]; ok {
		return entry.reason
	}
	entry := previewSet{reason: "ruleset"}
	defer func() { e.cache[tag] = entry }()
	i := slices.IndexFunc(e.sets, func(d definition) bool { return d.Tag == tag })
	if e.read == nil || i < 0 || e.sets[i].Type != "local" {
		return entry.reason
	}
	d := e.sets[i]
	rows, err := e.read(e.ctx, tag, d.Path, d.Format)
	if err != nil {
		return entry.reason
	}
	for _, r := range rows {
		if missing := e.incomplete(r, &entry); missing != "" {
			entry.reason = missing
			return missing
		}
	}
	set, err := sbrule.NewLocalRuleSet(e.ctx, nil, tag, option.RuleSet{Type: "inline", InlineOptions: option.PlainRuleSet{Rules: rows}})
	if err != nil {
		return entry.reason
	}
	entry.set, entry.reason = set, yes
	return yes
}

func (e *evaluator) incomplete(r option.HeadlessRule, entry *previewSet) outcome {
	for _, child := range r.LogicalOptions.Rules {
		if reason := e.incomplete(child, entry); reason != "" {
			return reason
		}
	}
	o := r.DefaultOptions
	if (len(o.IPCIDR) > 0 || o.IPSet != nil) && (len(o.Domain)+len(o.DomainSuffix)+len(o.DomainKeyword)+len(o.DomainRegex) > 0 || o.DomainMatcher != nil || o.AdGuardDomainMatcher != nil) {
		entry.mixed = true
	}
	if e.md.ProcessInfo == nil && len(o.ProcessName)+len(o.ProcessPath)+len(o.ProcessPathRegex) > 0 {
		return "process"
	}
	if len(o.NetworkType)+len(o.WIFISSID)+len(o.WIFIBSSID)+len(o.DefaultInterfaceAddress)+len(o.PackageName)+len(o.PackageNameRegex)+len(o.SourcePort)+len(o.SourcePortRange)+len(o.SourceIPCIDR)+len(o.QueryType) > 0 ||
		o.NetworkIsExpensive || o.NetworkIsConstrained || o.NetworkInterfaceAddress != nil || o.SourceIPSet != nil {
		return "condition"
	}
	return ""
}
