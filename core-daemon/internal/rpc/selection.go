package rpc

import (
	"errors"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// Keep both causes for local diagnostics. Never serialize engine errors or group names.
var errSelectionRecovery = errors.New("policy_selection_reconcile_required")

type selectionFailure struct{ apply, restore error }

func (e *selectionFailure) Error() string   { return errSelectionRecovery.Error() }
func (e *selectionFailure) Unwrap() []error { return []error{errSelectionRecovery, e.apply, e.restore} }

// A fast selector switch must not restart existing streams. Storage is committed
// first, so compensate only after a successful first write.
func applySelection(save, selectLive, restore func() error) error {
	if err := save(); err != nil {
		return err
	}
	if selectLive == nil {
		return nil
	}
	if err := selectLive(); err != nil {
		if rb := restore(); rb != nil {
			return &selectionFailure{err, rb}
		}
		return err
	}
	return nil
}

func liveSelection(groups []model.OutboundGroupSnapshot, tag string) (string, bool) {
	for _, g := range groups {
		if g.Tag == tag {
			return g.Selected, true
		}
	}
	return "", false
}

// Both selectors use the same write/verify/compensate transaction. The node
// selector also updates the active and remembered IDs in the same store commit.
type selectionPlan struct {
	old                model.PolicyGroup
	target, ref        string
	revision           uint64
	prior              *model.AppSettings
	profileID, groupID int64
}

type selectionRuntime interface {
	OutboundGroups() []model.OutboundGroupSnapshot
	SelectOutbound(string, string) error
}
type selectionStore interface {
	SelectProfileAndPolicySelection(int64, int64, string, string, int64, ...uint64) error
	UpdatePolicyGroupSelectionForOrigin(string, string, int64, ...uint64) error
	RestorePolicySelection(model.PolicyGroup, *model.AppSettings, ...uint64) error
	PolicyGroups() []model.PolicyGroup
	Settings() model.AppSettings
}

func (p selectionPlan) matches(st selectionStore, restored bool) bool {
	selected, fromDefault := p.ref, false
	if restored {
		selected, fromDefault = p.old.Selected, p.old.SelectedByDefault
	}
	for _, group := range st.PolicyGroups() {
		if group.Tag != p.old.Tag || group.OriginGroupId != p.old.OriginGroupId {
			continue
		}
		if group.Selected != selected || group.SelectedByDefault != fromDefault {
			return false
		}
		if p.prior == nil {
			return true
		}
		current := st.Settings()
		remembered, exists := current.LastProfileByGroup[p.groupID]
		if !restored {
			return current.SelectedProfileId == p.profileID && current.SelectedGroupId == p.groupID &&
				exists && remembered == p.profileID
		}
		priorID, hadID := p.prior.LastProfileByGroup[p.groupID]
		return current.SelectedProfileId == p.prior.SelectedProfileId && current.SelectedGroupId == p.prior.SelectedGroupId &&
			exists == hadID && remembered == priorID
	}
	return false
}

func (p selectionPlan) execute(st selectionStore, runtime selectionRuntime) error {
	if p.old.Tag == "" {
		return errors.New("policy_group_missing")
	}
	save := func() error {
		if p.prior == nil {
			return st.UpdatePolicyGroupSelectionForOrigin(p.old.Tag, p.ref, p.old.OriginGroupId, p.revision)
		}
		return st.SelectProfileAndPolicySelection(p.profileID, p.groupID, p.old.Tag, p.ref, p.old.OriginGroupId, p.revision)
	}
	if runtime == nil {
		return save()
	}
	before, hadBefore := liveSelection(runtime.OutboundGroups(), p.old.Tag)
	return applySelection(save, func() error {
		if err := runtime.SelectOutbound(p.old.Tag, p.target); err != nil {
			return err
		}
		if current, ok := liveSelection(runtime.OutboundGroups(), p.old.Tag); !ok || current != p.target || !p.matches(st, false) {
			return errors.New("policy_selection_unverified")
		}
		return nil
	}, func() error {
		restoreErr := st.RestorePolicySelection(p.old, p.prior, p.revision+1)
		live, found := liveSelection(runtime.OutboundGroups(), p.old.Tag)
		if hadBefore && found && live != before && before != "" {
			restoreErr = errors.Join(restoreErr, runtime.SelectOutbound(p.old.Tag, before))
			live, found = liveSelection(runtime.OutboundGroups(), p.old.Tag)
		}
		if !p.matches(st, true) || !hadBefore || !found || before != live {
			return errors.Join(restoreErr, errSelectionRecovery)
		}
		return restoreErr
	})
}

// Caller holds opMu. A failed rollback fences further live switches until
// a stop or a new engine has loaded the persisted configuration.
func (s *Server) selectLocked(p selectionPlan) error {
	if s.state != model.StateRunning || !s.engine.IsRunning() {
		return p.execute(s.store, nil)
	}
	if s.selectionRecovery {
		return errSelectionRecovery
	}
	err := p.execute(s.store, s.engine)
	if errors.Is(err, errSelectionRecovery) {
		s.selectionRecovery = true
		s.lastError = errSelectionRecovery.Error()
		s.commitStatusLocked()
	}
	return err
}

func (s *Server) selectionReply(err error) (any, error) {
	snap := s.stateSnapshot()
	s.broadcast("event/stateSync", snap)
	return snap, err
}
