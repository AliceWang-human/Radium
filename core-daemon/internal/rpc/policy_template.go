package rpc

import (
	"errors"

	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

func (s *Server) applyPolicyTemplate(language string, revision *uint64) (result error) {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	s.opMu.Lock()
	defer s.opMu.Unlock()

	if language == "" {
		language = s.store.Settings().Language
	}
	view, commit := s.store.PrepareDefaultPolicyGroups(language)
	if revision != nil && *revision != view.StageRevision() {
		return store.ErrStagedRevisionConflict
	}
	defer func() {
		if result == nil {
			s.undo = view.UndoFor("policies")
		}
	}()
	candidate := view.Settings()
	if !s.engine.IsRunning() {
		built, hasNodeOrDirect, err := s.buildCandidateFromStore(view, candidate, candidate.OverrideJson)
		if err != nil {
			if hasNodeOrDirect {
				return err
			}
			if err := checkRawOverrideAgainstController(candidate.OverrideJson, candidate.ExternalController); err != nil {
				return err
			}
		} else if err := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, candidate.ExternalController, candidate.TunEnabled); err != nil {
			return err
		}
		return commit()
	}

	built, builtPathsSeq, builtDegraded, err := s.buildAndCheckStagedRuntimeLocked("policy template", view)
	if err != nil {
		return err
	}

	s.resetRecoveryCycleLocked()
	err = s.startCoreWithOptionsLocked(built, startCoreOptions{
		allowControllerFallback: true,
		sourceStore:             view,
		builtPathsSeq:           builtPathsSeq,
		hasBuiltPathsSeq:        true,
		builtAppsDegraded:       builtDegraded,
	})
	if err == nil {
		err = commit()
	}
	if err != nil {
		// The live store still holds the previous groups, selections and rule targets.
		return errors.Join(err, s.startCoreLocked())
	}
	return nil
}
