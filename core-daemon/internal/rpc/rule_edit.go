package rpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

// Creation keeps the original rule/save shape. Updates carry the original
// rule and only explicitly edited fields. Never replace a stale entire row.
type ruleEdit struct {
	model.RoutingRule
	Instance string                     `json:"instance"`
	Base     *model.RoutingRule         `json:"base"`
	Changes  map[string]json.RawMessage `json:"changes"`
}

var errInvalidRuleEdit = errors.New("invalid rule edit")

func mergeRuleValue[T comparable](dst *T, original T, value json.RawMessage) error {
	var next T
	if bytes.Equal(bytes.TrimSpace(value), []byte("null")) || json.Unmarshal(value, &next) != nil {
		return errInvalidRuleEdit
	}
	if *dst != original && *dst != next {
		return store.ErrStagedRevisionConflict
	}
	*dst = next
	return nil
}

func ruleValue(rule *model.RoutingRule, base model.RoutingRule, key string, raw json.RawMessage) error {
	switch key {
	case "name":
		return mergeRuleValue(&rule.Name, base.Name, raw)
	case "enabled":
		return mergeRuleValue(&rule.Enabled, base.Enabled, raw)
	case "domains":
		return mergeRuleValue(&rule.Domains, base.Domains, raw)
	case "domainSuffixes":
		return mergeRuleValue(&rule.DomainSuffixes, base.DomainSuffixes, raw)
	case "domainKeywords":
		return mergeRuleValue(&rule.DomainKeywords, base.DomainKeywords, raw)
	case "domainRegexes":
		return mergeRuleValue(&rule.DomainRegexes, base.DomainRegexes, raw)
	case "ipCidrs":
		return mergeRuleValue(&rule.IpCidrs, base.IpCidrs, raw)
	case "ruleSets":
		return mergeRuleValue(&rule.RuleSets, base.RuleSets, raw)
	case "ports":
		return mergeRuleValue(&rule.Ports, base.Ports, raw)
	case "packages":
		return mergeRuleValue(&rule.Packages, base.Packages, raw)
	case "network":
		return mergeRuleValue(&rule.Network, base.Network, raw)
	case "processNames":
		return mergeRuleValue(&rule.ProcessNames, base.ProcessNames, raw)
	case "processPaths":
		return mergeRuleValue(&rule.ProcessPaths, base.ProcessPaths, raw)
	case "processPathRegexes":
		return mergeRuleValue(&rule.ProcessPathRegexes, base.ProcessPathRegexes, raw)
	case "invert":
		return mergeRuleValue(&rule.Invert, base.Invert, raw)
	case "allowDrop":
		return mergeRuleValue(&rule.AllowDrop, base.AllowDrop, raw)
	case "rejectMethod":
		return mergeRuleValue(&rule.RejectMethod, base.RejectMethod, raw)
	case "outbound":
		return mergeRuleValue(&rule.Outbound, base.Outbound, raw)
	default:
		return errInvalidRuleEdit
	}
}

func (s *Server) stageRuleEdit(view *store.Store, edit ruleEdit) (bool, error) {
	if edit.ID < 0 {
		return false, errInvalidRuleEdit
	}
	if edit.ID == 0 {
		if edit.Base != nil || edit.Changes != nil {
			return false, errInvalidRuleEdit
		}
		if edit.OriginGroupId != 0 {
			g, ok := view.GetGroup(edit.OriginGroupId)
			if !ok || !strings.EqualFold(g.ImportMode, "FULL_CONFIG") {
				return false, store.ErrStagedRevisionConflict
			}
		} else if edit.ProfileID != "" && edit.ProfileID != model.DefaultRoutingProfileID {
			valid := false
			for _, p := range view.RoutingProfiles() {
				if p.ID == edit.ProfileID {
					valid = true
					break
				}
			}
			if !valid {
				return false, store.ErrStagedRevisionConflict
			}
		}
		_, err := view.SaveRule(edit.RoutingRule)
		return true, err
	}
	base := edit.Base
	if base == nil || edit.ID != base.ID || edit.Instance == "" || edit.Instance != s.instanceID || len(edit.Changes) == 0 {
		return false, store.ErrStagedRevisionConflict
	}
	for _, current := range view.Rules() {
		if current.ID != edit.ID {
			continue
		}
		if current.OriginGroupId != base.OriginGroupId || current.ProfileID != base.ProfileID || current.UserManaged != base.UserManaged {
			return false, store.ErrStagedRevisionConflict
		}
		if current.OriginGroupId != 0 {
			g, ok := view.GetGroup(current.OriginGroupId)
			if !ok || !strings.EqualFold(g.ImportMode, "FULL_CONFIG") {
				return false, store.ErrStagedRevisionConflict
			}
		}
		next := current
		for k, v := range edit.Changes {
			if err := ruleValue(&next, *base, k, v); err != nil {
				return false, err
			}
		}
		if next == current {
			return false, errNoMutation
		}
		_, err := view.SaveRule(next)
		return true, err
	}
	return false, store.ErrStagedRevisionConflict
}
