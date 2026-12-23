package topology

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// DynamicFilterProfileInput is the minimal profile view needed to evaluate regex-based
// dynamic policy group membership during deduplication.
type DynamicFilterProfileInput struct {
	ID         int64  `json:"id"`
	GroupID    int64  `json:"groupId"`
	Name       string `json:"name"`
	SourceName string `json:"sourceName,omitempty"`
}

// DynamicFilterSignatureRequest evaluates per-profile dynamic policy group match signatures
// using the exact Go RE2 engine and name-resolution rules used by the topology compiler.
type DynamicFilterSignatureRequest struct {
	Profiles     []DynamicFilterProfileInput `json:"profiles"`
	PolicyGroups []PolicyGroupInput          `json:"policyGroups"`
}

// DynamicFilterSignatureResult maps profile ID -> deterministic dynamic filter match signature.
type DynamicFilterSignatureResult struct {
	Signatures map[int64]string `json:"signatures"`
}

type compiledDynamicFilter struct {
	originGroupID  int64
	tag            string
	sourceGroupIDs map[int64]bool
	hasSourceLimit bool
	includeActive  bool
	includeRaw     string
	excludeRaw     string
	includeRe      *regexp.Regexp
	excludeRe      *regexp.Regexp
	regexInvalid   bool
}

// EvaluateDynamicFilterSignatures computes per-profile match signatures across all regex-filtered
// dynamic policy groups. Profiles with different signatures evaluate differently under at least
// one dynamic policy group and must not be merged by deduplication.
func EvaluateDynamicFilterSignatures(req DynamicFilterSignatureRequest) DynamicFilterSignatureResult {
	groups := make([]compiledDynamicFilter, 0, len(req.PolicyGroups))
	for _, pg := range req.PolicyGroups {
		incRaw := strings.TrimSpace(pg.IncludeRegex)
		excRaw := strings.TrimSpace(pg.ExcludeRegex)
		if !(pg.IncludeAllNodes || len(pg.SourceGroupIds) > 0) || (incRaw == "" && excRaw == "") {
			continue
		}
		cg := compiledDynamicFilter{
			originGroupID: pg.OriginGroupID,
			tag:           pg.Tag,
			includeRaw:    incRaw,
			excludeRaw:    excRaw,
		}
		if len(pg.SourceGroupIds) > 0 {
			cg.hasSourceLimit = true
			cg.sourceGroupIDs = make(map[int64]bool, len(pg.SourceGroupIds))
			for _, gid := range pg.SourceGroupIds {
				if gid == -1 {
					cg.includeActive = true
				} else if gid > 0 {
					cg.sourceGroupIDs[gid] = true
				}
			}
		}
		if incRaw != "" {
			re, err := regexp.Compile(incRaw)
			if err != nil {
				cg.regexInvalid = true
			} else {
				cg.includeRe = re
			}
		}
		if excRaw != "" {
			re, err := regexp.Compile(excRaw)
			if err != nil {
				cg.regexInvalid = true
			} else {
				cg.excludeRe = re
			}
		}
		groups = append(groups, cg)
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].originGroupID != groups[j].originGroupID {
			return groups[i].originGroupID < groups[j].originGroupID
		}
		if groups[i].tag != groups[j].tag {
			return groups[i].tag < groups[j].tag
		}
		if groups[i].includeRaw != groups[j].includeRaw {
			return groups[i].includeRaw < groups[j].includeRaw
		}
		return groups[i].excludeRaw < groups[j].excludeRaw
	})

	sigs := make(map[int64]string, len(req.Profiles))
	if len(groups) == 0 {
		for _, p := range req.Profiles {
			sigs[p.ID] = ""
		}
		return DynamicFilterSignatureResult{Signatures: sigs}
	}

	for _, p := range req.Profiles {
		var b strings.Builder
		for i, dg := range groups {
			if dg.hasSourceLimit {
				inScope := dg.sourceGroupIDs[p.GroupID] ||
					(dg.includeActive && (dg.originGroupID <= 0 || dg.originGroupID == p.GroupID))
				if !inScope {
					continue
				}
			}
			matchName := p.Name
			if dg.originGroupID > 0 {
				if raw := strings.TrimSpace(p.SourceName); raw != "" {
					matchName = raw
				}
			}
			if dg.regexInvalid {
				fmt.Fprintf(&b, "|%d:raw=%s", i, matchName)
				continue
			}
			matched := true
			if dg.includeRe != nil && !dg.includeRe.MatchString(matchName) {
				matched = false
			}
			if matched && dg.excludeRe != nil && dg.excludeRe.MatchString(matchName) {
				matched = false
			}
			if matched {
				fmt.Fprintf(&b, "|%d:1", i)
			} else {
				fmt.Fprintf(&b, "|%d:0", i)
			}
		}
		sigs[p.ID] = b.String()
	}
	return DynamicFilterSignatureResult{Signatures: sigs}
}
