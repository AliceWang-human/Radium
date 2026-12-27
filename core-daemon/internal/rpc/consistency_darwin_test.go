package rpc

import (
	"errors"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

// Simulate a selector that may fail even after mutating its own state.
type selectionFixture struct {
	tag, selected string
	switchTo      func(string) error
	calls         int
}

func (f *selectionFixture) OutboundGroups() []model.OutboundGroupSnapshot {
	return []model.OutboundGroupSnapshot{{Tag: f.tag, Selected: f.selected}}
}
func (f *selectionFixture) SelectOutbound(tag, target string) error {
	f.calls++
	if tag != f.tag {
		return errors.New("unexpected selector")
	}
	return f.switchTo(target)
}

func TestReviewSelectionPersistenceAndCompensation(t *testing.T) {
	for _, method := range []string{"profile/select", "policy/select"} {
		for _, outcome := range []string{"first-write-conflict", "partial-apply", "readback-mismatch", "restore-conflict", "restore-runtime-failure", "success"} {
			t.Run(method+"/"+outcome, func(t *testing.T) {
				s := trafficRestoreFixture(t, "192.0.2.3", "192.0.2.4")
				old, err := s.store.SavePolicyGroup(model.PolicyGroup{Type: "selector", Tag: "example", Selected: "node:1",
					SelectedByDefault: true, MemberRefs: []string{"node:1", "node:2"}})
				if err != nil {
					t.Fatal(err)
				}
				before := s.store.Settings()
				p := selectionPlan{old: old, revision: s.store.ConfigRevision(), target: "node_2", ref: "node:2"}
				if method == "profile/select" {
					p.prior = &before
					p.profileID, p.groupID = 2, 1
				}
				if outcome == "first-write-conflict" {
					p.revision++
				}
				runtime := &selectionFixture{tag: old.Tag, selected: "node_1"}
				failure := errors.New("fake transport error")
				runtime.switchTo = func(target string) error {
					if target == "node_1" {
						if outcome == "restore-runtime-failure" {
							return errors.New("restore failed")
						}
						runtime.selected = target
						return nil
					}
					if outcome == "readback-mismatch" {
						return nil
					}
					runtime.selected = target
					if outcome == "success" {
						return nil
					}
					if outcome == "restore-conflict" {
						if _, err := s.store.UpdateSettings(func(v *model.AppSettings) { v.ThemeMode = "DARK" }); err != nil {
							t.Fatal(err)
						}
					}
					return failure
				}
				err = p.execute(s.store, runtime)
				failedRestore := outcome == "restore-conflict" || outcome == "restore-runtime-failure"
				if (err == nil) != (outcome == "success") || errors.Is(err, errSelectionRecovery) != failedRestore {
					t.Fatalf("unexpected outcome %v", err)
				}
				if failedRestore && (!errors.Is(err, failure) || rpcFailure(err).Message != "policy_selection_reconcile_required") {
					t.Fatal("lost compensation diagnosis")
				}
				if outcome == "first-write-conflict" && runtime.calls != 0 {
					t.Fatal("changed runtime despite rejected write")
				}
				reloaded, err := store.Open(s.dataDir)
				if err != nil {
					t.Fatal(err)
				}
				restored := outcome != "success" && outcome != "restore-conflict"
				if !p.matches(s.store, restored) || !p.matches(reloaded, restored) {
					t.Fatal("incorrect selected member or remembered profile")
				}
				if method == "policy/select" && reloaded.Settings().SelectedProfileId != before.SelectedProfileId {
					t.Fatal("policy switch changed selected profile")
				}
				if outcome == "restore-conflict" && reloaded.Settings().ThemeMode != "DARK" {
					t.Fatal("overwrote concurrent edit")
				}
				if (runtime.selected == "node_2") != (outcome == "success" || outcome == "restore-runtime-failure") {
					t.Fatal("runtime mismatch")
				}
			})
		}
	}
}

func TestReviewSnapshotGenerationAndBoundedRetry(t *testing.T) {
	for _, unstable := range []bool{false, true} {
		s := newTestRPCServer(t)
		n := 0
		snap := s.snapshotWithRuntime(func() ([]model.OutboundGroupSnapshot, model.TailscaleStatusSnapshot) {
			n++
			if n == 1 || unstable {
				changed := make(chan error, 1)
				go func() {
					s.opMu.Lock()
					s.runtimeGen++
					_, err := s.store.UpdateSettings(func(st *model.AppSettings) { st.ThemeMode = "DARK" })
					s.opMu.Unlock()
					changed <- err
				}()
				select {
				case err := <-changed:
					if err != nil {
						t.Fatal(err)
					}
				case <-time.After(time.Second):
					t.Fatal("runtime read blocked lifecycle lock")
				}
			}
			return []model.OutboundGroupSnapshot{{Tag: "route"}}, model.TailscaleStatusSnapshot{
				Peers: []model.TailscalePeerStatus{{}},
			}
		})
		if n != 2 || snap.RuntimePending != unstable || snap.Settings.ThemeMode != "DARK" {
			t.Fatalf("read count %d, pending %t", n, snap.RuntimePending)
		}
		if unstable {
			if len(snap.RuntimeGroups) != 0 || len(snap.TailscaleStatus.Peers) != 0 {
				t.Fatal("stale runtime data")
			}
		} else if len(snap.RuntimeGroups) != 1 || len(snap.TailscaleStatus.Peers) != 1 || snap.RuntimeGeneration != s.runtimeGen {
			t.Fatal("lost stable runtime data")
		}
	}
}

func TestReviewRecoveryFlagFollowsLiveSelectionFence(t *testing.T) {
	s := newTestRPCServer(t)
	s.opMu.Lock()
	s.selectionRecovery = true
	s.state = model.StateRunning
	s.lastError = errSelectionRecovery.Error()
	s.commitStatusLocked()
	s.opMu.Unlock()
	status := s.stateSnapshot().Status
	if !status.SelectionRecoveryPending || status.LastError != errSelectionRecovery.Error() {
		t.Fatal("selection mismatch is invisible to connected clients")
	}
	s.opMu.Lock()
	s.state = model.StateStopped
	s.commitStatusLocked()
	s.opMu.Unlock()
	if s.stateSnapshot().Status.SelectionRecoveryPending {
		t.Fatal("selection remained locked after stop")
	}
}
