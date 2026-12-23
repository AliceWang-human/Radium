package store

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

var (
	errMacBackupRecord = errors.New("invalid or duplicate backup record")
	errMacBackupRef    = errors.New("invalid backup reference")
)

// IDs are also consumed as JavaScript numbers by the desktop client.
const macMaxSafeID = 1<<53 - 1

type macBackupIndex struct {
	groups   map[int64]bool
	profiles map[int64]int64 // profile ID -> owning group
	routing  map[string]bool
	policies map[int64]map[string]bool // policy tags are unique within a subscription
	tags     map[string]bool
}

// ValidateMacCollections checks the relations common to desktop backups and
// cloud sync before normalization could replace missing IDs or references.
// Each decoder checks its own required fields and legacy empty-list encoding.
func ValidateMacCollections(settings model.AppSettings, groups []model.ProxyGroup, profiles []model.ProxyProfile, rules []model.RoutingRule, routingProfiles []model.RoutingProfile, policyGroups []model.PolicyGroup) error {
	idx, err := indexMacBackup(groups, profiles, rules, routingProfiles, policyGroups)
	if err != nil {
		return err
	}
	if id := settings.ActiveRoutingProfileID; id != "" && !idx.routing[id] {
		return errMacBackupRef
	}
	switch settings.OutboundMode {
	case "", "GLOBAL", "RULE", "DIRECT":
		return idx.validatePortableSettings(settings)
	default:
		return errMacBackupRecord
	}
}

func indexMacBackup(groups []model.ProxyGroup, profiles []model.ProxyProfile, rules []model.RoutingRule, routingProfiles []model.RoutingProfile, policyGroups []model.PolicyGroup) (*macBackupIndex, error) {
	if len(groups) == 0 {
		return nil, errMacBackupRecord
	}
	idx := &macBackupIndex{
		groups:   make(map[int64]bool, len(groups)),
		profiles: make(map[int64]int64, len(profiles)),
		routing:  make(map[string]bool),
		policies: make(map[int64]map[string]bool),
		tags:     make(map[string]bool),
	}
	for _, g := range groups {
		if !validMacID(g.ID) || idx.groups[g.ID] || strings.TrimSpace(g.Name) == "" ||
			(g.Type != model.GroupManual && g.Type != model.GroupSubscription) {
			return nil, errMacBackupRecord
		}
		if g.HostsJson != "" {
			var hosts map[string][]string
			if raw := []byte(g.HostsJson); model.ValidateMacJSON(raw) != nil || json.Unmarshal(raw, &hosts) != nil {
				return nil, errMacBackupRecord
			}
		}
		idx.groups[g.ID] = true
	}
	for _, r := range routingProfiles {
		if r.ID == "" || strings.TrimSpace(r.ID) != r.ID || idx.routing[r.ID] ||
			(r.OriginGroupId != 0 && !idx.groups[r.OriginGroupId]) {
			return nil, errMacBackupRecord
		}
		idx.routing[r.ID] = true
	}
	// Version 1 predates routing profiles. The default is backfilled on load.
	idx.routing[model.DefaultRoutingProfileID] = true
	for _, g := range groups {
		if g.RoutingProfileID != "" && !idx.routing[g.RoutingProfileID] {
			return nil, errMacBackupRef
		}
	}
	for i := range profiles {
		p := &profiles[i]
		if !validMacID(p.ID) || idx.profiles[p.ID] != 0 || !idx.groups[p.GroupID] || !validMacProxy(p) {
			return nil, errMacBackupRecord
		}
		idx.profiles[p.ID] = p.GroupID
	}
	seenPolicyIDs := make(map[int64]bool, len(policyGroups))
	for _, pg := range policyGroups {
		scope := pg.OriginGroupId
		if !validMacID(pg.ID) || seenPolicyIDs[pg.ID] || (scope != 0 && !idx.groups[scope]) ||
			pg.Tag == "" || pg.Tag != strings.TrimSpace(pg.Tag) || idx.policies[scope][pg.Tag] {
			return nil, errMacBackupRecord
		}
		for _, id := range pg.SourceGroupIds {
			// -1 denotes the active group in the built-in templates.
			if id != -1 && !idx.groups[id] {
				return nil, errMacBackupRef
			}
		}
		for _, expr := range []string{pg.IncludeRegex, pg.ExcludeRegex} {
			if expr != "" {
				if _, err := regexp.Compile(expr); err != nil {
					return nil, errMacBackupRecord
				}
			}
		}
		if idx.policies[scope] == nil {
			idx.policies[scope] = make(map[string]bool)
		}
		idx.policies[scope][pg.Tag] = true
		idx.tags[pg.Tag] = true
		seenPolicyIDs[pg.ID] = true
	}
	// Subscription defaults are scoped to the document, never to a same-named
	// selector or a numeric node ID from another subscription.
	for _, g := range groups {
		ref := g.DefaultOutbound
		if ref == "" {
			continue
		}
		if !strings.EqualFold(g.ImportMode, "FULL_CONFIG") {
			return nil, errMacBackupRef
		}
		switch {
		case ref == "direct" || ref == "block":
		case strings.HasPrefix(ref, "pg:"):
			if !idx.policies[g.ID][strings.TrimPrefix(ref, "pg:")] {
				return nil, errMacBackupRef
			}
		case strings.HasPrefix(ref, "node:"):
			id, err := strconv.ParseInt(strings.TrimPrefix(ref, "node:"), 10, 64)
			if err != nil || idx.profiles[id] != g.ID {
				return nil, errMacBackupRef
			}
		default:
			return nil, errMacBackupRef
		}
	}
	for i := range profiles {
		p := &profiles[i]
		if ref := p.Config.DetourRef; ref != "" && !idx.validTarget(ref, p.GroupID, p.ID) {
			return nil, errMacBackupRef
		}
		for _, hop := range p.Config.ChainHops {
			if !idx.validTarget(hop, p.GroupID, p.ID) {
				return nil, errMacBackupRef
			}
		}
	}
	for _, pg := range policyGroups {
		if pg.Selected != "" && !idx.validTarget(pg.Selected, pg.OriginGroupId, 0) {
			return nil, errMacBackupRef
		}
		for _, ref := range pg.MemberRefs {
			if !idx.validTarget(ref, pg.OriginGroupId, 0) {
				return nil, errMacBackupRef
			}
		}
	}
	seenRules := make(map[int64]bool, len(rules))
	for _, r := range rules {
		if !validMacID(r.ID) || seenRules[r.ID] {
			return nil, errMacBackupRecord
		}
		if (r.OriginGroupId != 0 && !idx.groups[r.OriginGroupId]) ||
			(r.ProfileID != "" && !idx.routing[r.ProfileID] && !(r.OriginGroupId > 0 && r.ProfileID == "__user__")) ||
			!idx.validTarget(r.Outbound, r.OriginGroupId, 0) {
			return nil, errMacBackupRef
		}
		seenRules[r.ID] = true
	}
	return idx, nil
}

func validMacID(id int64) bool { return id > 0 && id < macMaxSafeID }

func validMacProxy(p *model.ProxyProfile) bool {
	cfg := &p.Config
	if strings.TrimSpace(p.Name) == "" || (p.Protocol != "" && p.Protocol != cfg.Protocol) {
		return false
	}
	switch cfg.Protocol {
	case model.ProtocolCustom:
		return model.ValidateCustomJSON(cfg.RawSingBoxJson) == nil
	case model.ProtocolChain:
		return len(cfg.ChainHops) != 0
	case model.ProtocolHysteria2:
		if cfg.RealmUrl != "" {
			return cfg.RealmId != ""
		}
	case model.ProtocolVLESS, model.ProtocolVMESS, model.ProtocolShadowsocks, model.ProtocolTrojan,
		model.ProtocolHysteria, model.ProtocolTUIC, model.ProtocolAnyTLS, model.ProtocolShadowTLS,
		model.ProtocolSSH, model.ProtocolSnell, model.ProtocolWireGuard, model.ProtocolNaive,
		model.ProtocolShadowsocksR, model.ProtocolJuicity, model.ProtocolMieru, model.ProtocolTrustTunnel,
		model.ProtocolMasque, model.ProtocolOpenVPN, model.ProtocolOpenConnect, model.ProtocolSOCKS5, model.ProtocolHTTP:
	default:
		return false
	}
	return strings.TrimSpace(cfg.Server) != "" && cfg.ServerPort > 0 && cfg.ServerPort <= 65535
}

func (idx *macBackupIndex) validTarget(raw string, origin, self int64) bool {
	ref := strings.TrimSpace(raw)
	switch strings.ToLower(ref) {
	case "direct", "proxy", "block", "reject":
		return true
	}
	if digits, ok := strings.CutPrefix(ref, "node:"); ok {
		id, err := strconv.ParseInt(digits, 10, 64)
		return err == nil && id != self && idx.profiles[id] != 0
	}
	if id, ok := topology.ParseProfileIDFromTag(ref); ok {
		return id != self && idx.profiles[id] != 0
	}
	tag := strings.TrimSpace(strings.TrimPrefix(ref, "pg:"))
	// A global rule may resolve against the active subscription. A private
	// group can only reference tags in its own scope or global user groups.
	return idx.policies[origin][tag] || idx.policies[0][tag] || (len(idx.policies[origin]) == 0 && idx.tags[tag])
}
