package rpc

import (
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

// applyStagedRuntimeMutation runs mutate on an isolated Store clone, pre-validates the
// resulting runtime config BEFORE touching disk or tearing down a live core, starts the
// new core from the staged view BEFORE committing to live storage (so a late OS-level start
// failure leaves live storage, concurrent commits, and settled traffic 100% untouched), and
// commits with optimistic revision checking and config-verified rebase on concurrent writes.
func (s *Server) applyStagedRuntimeMutation(
	reason string,
	mutate func(staged *store.Store) (needReload bool, err error),
) error {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	return s.applyStagedRuntimeMutationLocked(reason, mutate)
}

func (s *Server) buildAndCheckStagedRuntimeLocked(
	reason string,
	staged *store.Store,
) (*config.RuntimeBuildOutput, uint64, bool, error) {
	settings := staged.Settings()
	isDirect := strings.EqualFold(settings.OutboundMode, "DIRECT")
	activeID := int64(-1)
	if !isDirect {
		prof, ok := staged.GetProfile(settings.SelectedProfileId)
		if !ok {
			if all := staged.Profiles(); len(all) > 0 {
				prof = all[0]
				ok = true
			}
		}
		if !ok {
			return nil, 0, false, fmt.Errorf("no proxy node selected for running core")
		}
		activeID = prof.ID
	}
	useWinBridge := runtime.GOOS == "windows" && settings.WinBridgeEnabled && !settings.TunEnabled && !isDirect
	var (
		builtPathsSeq uint64
		builtDegraded bool
		coreSettings  = settings
	)
	if settings.TunEnabled && settings.PerAppEnabled && !useWinBridge && len(settings.TunAppBundles) > 0 {
		var installed []model.InstalledAppInfo
		installed, builtPathsSeq, builtDegraded = s.getInstalledAppsForCoreWithMeta()
		coreSettings = s.resolveTunPerAppWithInstalled(settings, installed)
	}
	if useWinBridge {
		coreSettings.PerAppEnabled = false
	}
	built, err := s.buildRuntimeFromStore(staged, activeID, coreSettings, settings.OverrideJson)
	if err != nil {
		return nil, 0, false, err
	}
	if err := s.validateProxyListener(built.ConfigJSON, settings); err != nil {
		return nil, 0, false, err
	}
	if err := s.engine.CheckConfigWithNetworkMode(built.ConfigJSON, settings.ExternalController, settings.TunEnabled); err != nil {
		return nil, 0, false, fmt.Errorf("%s validation failed: %w", reason, err)
	}
	return built, builtPathsSeq, builtDegraded, nil
}

func (s *Server) applyStagedRuntimeMutationLocked(
	reason string,
	mutate func(staged *store.Store) (needReload bool, err error),
) error {
	return s.applyMutationLocked(reason, false, mutate)
}

// Distinguish "do not write" from "commit without reloading". A rebase
// must still restore a running core if it started an obsolete candidate.
var errNoMutation = errors.New("no configuration change")

func (s *Server) applyMutationLocked(reason string, stopIfEmpty bool, mutate func(*store.Store) (bool, error)) error {
	prepare := func() (*store.Store, func() error, bool, error) {
		view, commit := s.store.PrepareSubscription()
		reload, err := mutate(view)
		if errors.Is(err, errNoMutation) {
			return view, func() error {
				if !s.store.StageCurrent(view) {
					return store.ErrStagedRevisionConflict
				}
				return nil
			}, false, nil
		}
		if err != nil {
			return view, nil, false, err
		}
		if remap := view.MergedProfiles(); len(remap) > 0 {
			// Lock traffic only at publish, never during runtime validation or
			// restart. The writer cannot flush a removed ID between these steps.
			persist := commit
			commit = func() error { return s.commitSubscription(persist, remap) }
		}
		return view, commit, reload, view.ValidateRemovals()
	}
	for attempt := 0; attempt < 3; attempt++ {
		staged, commit, needReload, err := prepare()
		if err != nil {
			return err
		}

		if needReload && s.coreCleanup != nil {
			return engine.ErrStopTimeout
		}
		if stopIfEmpty && s.state == model.StateRunning && len(staged.Profiles()) == 0 && !strings.EqualFold(staged.Settings().OutboundMode, "DIRECT") {
			return s.commitLastRemovalLocked(commit)
		}
		if !needReload || s.state != model.StateRunning {
			if err := commit(); err != nil {
				if errors.Is(err, store.ErrStagedRevisionConflict) && attempt < 2 {
					continue
				}
				return err
			}
			return nil
		}

		built, builtPathsSeq, builtDegraded, err := s.buildAndCheckStagedRuntimeLocked(reason, staged)
		if err != nil {
			return err
		}

		// Start the candidate core from staged BEFORE committing to s.store so any late start
		// failure (e.g. OS port conflict) never requires full-store rollback and never discards
		// concurrent commits or traffic settled from the previous core.
		s.resetRecoveryCycleLocked()
		if startErr := s.startCoreWithOptionsLocked(built, startCoreOptions{
			allowControllerFallback: true,
			sourceStore:             staged,
			builtPathsSeq:           builtPathsSeq,
			hasBuiltPathsSeq:        true,
			builtAppsDegraded:       builtDegraded,
		}); startErr != nil {
			if model.IsMacRelease() && s.state == model.StateRunning && s.engine.IsRunning() {
				return startErr // rejected before touching the live session
			}
			restartErr := s.startCoreLocked()
			if restartErr != nil {
				return fmt.Errorf("reload after %s failed: %w (previous core restart failed: %v)", reason, startErr, restartErr)
			}
			return fmt.Errorf("reload after %s failed (restored previous core): %w", reason, startErr)
		}

		commitErr := commit()
		for rebase := 0; errors.Is(commitErr, store.ErrStagedRevisionConflict) && rebase < 3; rebase++ {
			freshStaged, freshCommit, freshNeedReload, mErr := prepare()
			if mErr != nil {
				commitErr = mErr
				break
			}
			if !freshNeedReload {
				// Mutation became a no-op on the latest store (e.g. target group became empty):
				// commit if needed and restore the live core to match the committed store.
				if err := freshCommit(); err != nil {
					commitErr = err
					if errors.Is(err, store.ErrStagedRevisionConflict) {
						continue
					}
					break
				}
				if restartErr := s.startCoreLocked(); restartErr != nil {
					return fmt.Errorf("restore core after %s conflict failed: %w", reason, restartErr)
				}
				return nil
			}
			freshBuilt, freshPathsSeq, freshDegraded, bErr := s.buildAndCheckStagedRuntimeLocked(reason, freshStaged)
			if bErr != nil {
				commitErr = bErr
				break
			}
			// Only restart the core if the concurrent write actually altered the compiled runtime
			// config or selections; harmless concurrent writes (e.g. duplicating an inactive routing
			// profile) reuse the already-running instance with zero extra restart.
			if freshBuilt.ConfigJSON != built.ConfigJSON ||
				freshBuilt.PrimaryTag != built.PrimaryTag ||
				!reflect.DeepEqual(freshBuilt.DesiredSelections, built.DesiredSelections) {
				s.resetRecoveryCycleLocked()
				if startErr := s.startCoreWithOptionsLocked(freshBuilt, startCoreOptions{
					allowControllerFallback: true,
					sourceStore:             freshStaged,
					builtPathsSeq:           freshPathsSeq,
					hasBuiltPathsSeq:        true,
					builtAppsDegraded:       freshDegraded,
				}); startErr != nil {
					commitErr = startErr
					break
				}
				built = freshBuilt
			}
			commitErr = freshCommit()
		}
		if commitErr != nil {
			if restartErr := s.startCoreLocked(); restartErr != nil {
				return fmt.Errorf("commit after %s failed: %w (previous core restore failed: %v)", reason, commitErr, restartErr)
			}
			return fmt.Errorf("commit after %s failed (restored previous core): %w", reason, commitErr)
		}
		return nil
	}
	return store.ErrStagedRevisionConflict
}
