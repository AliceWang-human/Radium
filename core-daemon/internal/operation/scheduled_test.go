package operation

import "testing"

func TestScheduledRefreshCanStopBeforeButNotDuringPublication(t *testing.T) {
	var r Registry
	ctx, ok := r.Scheduled()
	if !ok || !r.Freeze("desktop") || ctx.Err() == nil {
		t.Fatal("scheduler blocked shutdown")
	}
	if _, ok := r.Scheduled(); ok || r.Enter() {
		t.Fatal("scheduled after freeze")
	}
	r.Release("desktop")
	ctx, ok = r.Scheduled()
	if !ok || ctx.Err() != nil || !r.Enter() {
		t.Fatal("failed to resume")
	}
	if r.Freeze("desktop") || ctx.Err() != nil {
		t.Fatal("interrupted commit")
	}
	r.Leave()
	r.CancelScheduled()
	if ctx.Err() == nil {
		t.Fatal("stop did not cancel")
	}
	ctx, _ = r.Scheduled()
	r.Close()
	if ctx.Err() == nil {
		t.Fatal("close did not cancel")
	}
}
