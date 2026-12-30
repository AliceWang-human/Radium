package store

import (
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// ManualTarget is called on an isolated candidate. A subscription is an input,
// never the owner of an ad-hoc node. Preserve the user's current selection.
func (s *Store) ManualTarget(id int64, name string) (int64, error) {
	if !s.staged {
		return 0, errors.New("manual import requires a staged store")
	}
	name = strings.TrimSpace(name)
	if id > 0 {
		g, ok := s.GetGroup(id)
		if !ok {
			return 0, errors.New("import target no longer exists")
		}
		if g.Type == model.GroupManual {
			return id, nil
		}
	}
	if name == "" {
		if p, ok := s.GetProfile(s.Settings().SelectedProfileId); ok {
			if g, ok := s.GetGroup(p.GroupID); ok && g.Type == model.GroupManual {
				return g.ID, nil
			}
		}
		if g, ok := s.GetGroup(s.Settings().SelectedGroupId); ok && g.Type == model.GroupManual {
			return g.ID, nil
		}
		for _, g := range s.Groups() {
			if g.Type == model.GroupManual {
				return g.ID, nil
			}
		}
		name = "Local"
	}
	g, err := s.CreateGroup(model.ProxyGroup{Name: name, Type: model.GroupManual})
	return g.ID, err
}

type RuleBinding struct {
	ID       int64  `json:"id"`
	Previous string `json:"previous"`
	Target   string `json:"target"`
}

// Change only the chosen rule's target. Never replace the rest of a rule with
// the editor's older copy. Renames may already have repaired its reference.
func (s *Store) BindPolicyRules(group model.PolicyGroup, edits []RuleBinding) error {
	if !s.staged {
		return errors.New("bindings require staged policy save")
	}
	byID := make(map[int64]int, len(s.data.Rules))
	for i, r := range s.data.Rules {
		byID[r.ID] = i
	}
	for _, edit := range edits {
		i, ok := byID[edit.ID]
		if !ok {
			return ErrStagedRevisionConflict
		}
		delete(byID, edit.ID)
		r := &s.data.Rules[i]
		target := "pg:" + group.Tag
		if r.OriginGroupId != group.OriginGroupId || (r.Outbound != edit.Previous && r.Outbound != target && r.Outbound != group.Tag) {
			return ErrStagedRevisionConflict
		}
		if edit.Target != target && edit.Target != "direct" && edit.Target != "proxy" {
			return errors.New("invalid binding")
		}
		r.Outbound = edit.Target
	}
	return nil
}

// A single, session-local undo record. Never copy credentials from settings,
// roll back live counters, or recycle numeric IDs. A newer edit invalidates it.
type Undo struct {
	// Session-only, never serialized. Only group edits can restore group
	// membership and approval, and only until the next configuration write.
	groups          []model.ProxyGroup
	approvals       map[int64]string
	expiresMs       int64
	Kind            string
	Revision        uint64
	rules           []model.RoutingRule
	policies        []model.PolicyGroup
	removed         []model.ProxyProfile
	enabled         bool
	selected, group int64
	remembered      map[int64]int64
}

func (v *Store) UndoFor(kind string) *Undo {
	old := v.stageBase
	u := &Undo{Kind: kind, Revision: v.stageRevision + 1, expiresMs: model.NowMs() + 5*60*1000}
	if kind == "group" || kind == "subscription" {
		u.groups = old.Groups
		u.approvals = old.AcceptedSubscriptions
		u.rules, u.policies = old.Rules, old.PolicyGroups
	}
	if kind == "rules" || kind == "policies" {
		u.rules = old.Rules
	}
	if kind == "policies" || kind == "timeouts" || kind == "profile" {
		u.policies = old.PolicyGroups
		u.enabled = old.Settings.PolicyGroupsEnabled
	}
	if kind == "timeouts" || kind == "group" || kind == "profile" {
		present := map[int64]bool{}
		for _, p := range v.data.Profiles {
			present[p.ID] = true
		}
		for _, p := range old.Profiles {
			if !present[p.ID] {
				u.removed = append(u.removed, p)
			}
		}
		u.selected, u.group = old.Settings.SelectedProfileId, old.Settings.SelectedGroupId
		u.remembered = maps.Clone(old.Settings.LastProfileByGroup)
	}
	return u
}
func (u *Undo) Available(rev uint64) bool {
	return u != nil && u.Revision == rev && (u.expiresMs == 0 || model.NowMs() < u.expiresMs)
}

func (v *Store) RestoreUndo(u *Undo) error {
	if !v.staged || !u.Available(v.stageRevision) {
		return ErrStagedRevisionConflict
	}
	if u.Kind == "group" || u.Kind == "subscription" {
		v.data.Groups = slices.Clone(u.groups)
		v.data.AcceptedSubscriptions = maps.Clone(u.approvals)
		v.data.Rules = slices.Clone(u.rules)
		v.data.PolicyGroups = clonePolicyGroups(u.policies)
	}
	if u.Kind == "rules" || u.Kind == "policies" {
		v.data.Rules = slices.Clone(u.rules)
	}
	if u.Kind == "policies" || u.Kind == "timeouts" || u.Kind == "profile" {
		v.data.PolicyGroups = clonePolicyGroups(u.policies)
		v.data.Settings.PolicyGroupsEnabled = u.enabled
	}
	if u.Kind == "timeouts" || u.Kind == "group" || u.Kind == "profile" {
		v.data.Profiles = append(v.data.Profiles, cloneProxyProfiles(u.removed)...)
		v.data.Settings.SelectedProfileId, v.data.Settings.SelectedGroupId = u.selected, u.group
		v.data.Settings.LastProfileByGroup = maps.Clone(u.remembered)
	}
	return nil
}

// Local sync ancestry is never imported from another machine.
func (s *Store) RemoteBase(key string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data.SyncBases[key]
}

// Upload receipts are local only. SyncBases is omitted from exported backups
// and cloned in every staged edit. Both target and content are opaque digests.
func (s *Store) PendingUpload(target string) string { return s.RemoteBase("pending:" + target) }
func (s *Store) MarkUpload(target, digest string) error {
	if !s.staged || target == "" || digest == "" {
		return errors.New("invalid upload intent")
	}
	if s.data.SyncBases == nil {
		s.data.SyncBases = map[string]string{}
	}
	s.data.SyncBases["pending:"+target] = digest
	s.data.SyncBases["revision:"+target] = strconv.FormatUint(s.StageRevision(), 10)
	return nil
}

func (s *Store) RecordRemoteBase(key, digest string) error {
	if !s.staged {
		return errors.New("remote version requires a staged store")
	}
	if s.data.SyncBases == nil {
		s.data.SyncBases = map[string]string{}
	}
	delete(s.data.SyncBases, "revision:"+key)
	delete(s.data.SyncBases, "pending:"+key)
	s.data.SyncBases[key] = digest
	return nil
}

// Memory-only probe ownership. Loading an old backup cannot authorize cleanup.
func (s *Store) BeginProbe(ids []int64, run string) {
	if run == "" || len(ids) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A skipped or stale ID must not claim a future profile with that ID.
	s.ensureProbeIndexLocked()
	if s.probeRuns == nil {
		s.probeRuns = make(map[int64]string, min(len(ids), len(s.probeIndex)))
	}
	for _, id := range ids {
		if _, ok := s.probeIndex[id]; ok && id > 0 && id < s.data.NextProfileID {
			s.probeRuns[id] = run
		}
	}
}

func (s *Store) ensureProbeIndexLocked() {
	if s.probeIndex != nil && s.probeRevision == s.configRevision {
		return
	}
	s.probeIndex = make(map[int64]int, len(s.data.Profiles))
	for i := range s.data.Profiles {
		s.probeIndex[s.data.Profiles[i].ID] = i
	}
	s.probeRevision = s.configRevision
}

func (s *Store) ProbeTargets(ids []int64, run string) map[int64]model.ProxyProfile {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureProbeIndexLocked()
	result := make(map[int64]model.ProxyProfile, min(len(ids), len(s.probeIndex)))
	for _, id := range ids {
		if i, ok := s.probeIndex[id]; ok && s.probeRuns[id] == run {
			if _, found := result[id]; !found {
				result[id] = cloneProxyProfile(s.data.Profiles[i])
			}
		}
	}
	return result
}

func (s *Store) RecordProbe(expected model.ProxyProfile, ms int, run, reason string) (model.Measurement, bool) {
	return s.RecordTimedProbe(expected, ms, run, reason, model.ProbeTiming{})
}

func (s *Store) RecordTimedProbe(expected model.ProxyProfile, ms int, run, reason string, timing model.ProbeTiming) (model.Measurement, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if run == "" || s.probeRuns[expected.ID] != run {
		return model.Measurement{}, false
	}
	s.ensureProbeIndexLocked()
	if i, ok := s.probeIndex[expected.ID]; ok {
		p := &s.data.Profiles[i]
		if p.ID != expected.ID || !sameProfileEndpoint(*p, expected) {
			return model.Measurement{}, false
		}
		previous := p.Measurement.LastSuccess
		if p.LatencyMs > 0 {
			previous = p.LatencyMs
		}
		if ms > 0 {
			previous = ms
			reason = ""
		}
		p.LatencyMs = ms
		p.Measurement = model.Measurement{At: model.NowMs(), Run: run, Reason: reason, LastSuccess: previous, Timing: timing}
		if s.onMutate != nil {
			s.onMutate()
		}
		return p.Measurement, true
	}
	return model.Measurement{}, false
}

type ProbeDelta struct {
	ProfileID   int64             `json:"profileId"`
	LatencyMs   int               `json:"latencyMs"`
	Measurement model.Measurement `json:"measurement"`
}

// A reliable request reply carries a compact final projection even if a
// best-effort progress notification was coalesced or dropped.
func (s *Store) ProbeDeltas(run string) []ProbeDelta {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := []ProbeDelta{}
	if run == "" {
		return result
	}
	for i := range s.data.Profiles {
		p := &s.data.Profiles[i]
		if s.probeRuns[p.ID] == run && p.Measurement.Run == run {
			result = append(result, ProbeDelta{p.ID, p.LatencyMs, p.Measurement})
		}
	}
	return result
}
