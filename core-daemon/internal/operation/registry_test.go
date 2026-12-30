package operation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestAdmissionAndExpiry(t *testing.T) {
	var r Registry
	id := strings.Repeat("a", 32)
	a, b := new(int), new(int)
	first, e := r.Begin("ruleset/updateAll", id, nil, 1)
	if e != nil || r.Freeze(a) {
		t.Fatal("accepted handoff with writes pending")
	}
	<-first.Context().Done()
	if !errors.Is(first.Preparing(), context.DeadlineExceeded) || !errors.Is(first.Commit(), context.DeadlineExceeded) {
		t.Fatal("queued time was excluded")
	}
	first.Finish(nil, "operation_timeout")
	if !r.Freeze(a) || r.Freeze(b) || r.Enter() {
		t.Fatal("lost owner fence")
	}
	r.Release(b)
	if _, e := r.Begin("ruleset/updateAll", strings.Repeat("b", 32), nil, 0); !errors.Is(e, ErrBusy) {
		t.Fatalf("other client thawed barrier %v", e)
	}
	r.Release(a)
	if !r.Enter() {
		t.Fatal("not released")
	}
	r.Leave()
	if s, e := r.Get(id, false, false); e != nil || s.Phase != "failed" || s.Code != "operation_timeout" {
		t.Fatal(s, e)
	}
	if _, e := r.Begin("ruleset/updateAll", id, nil, 0); e == nil || e.Error() != "operation_registered" {
		t.Fatal("replayed retained id")
	}
	if _, e := r.Begin("ruleset/updateAll", id, []byte("changed"), 0); !errors.Is(e, ErrConflict) {
		t.Fatal("changed payload accepted")
	}
}
func TestCancellationBoundaryAndRetention(t *testing.T) {
	var r Registry
	for i := 0; i < 45; i++ {
		id := fmt.Sprintf("%032x", i)
		job, e := r.Begin("sync/push", id, nil, time.Minute)
		if e != nil || job.Preparing() != nil {
			t.Fatal(e)
		}
		if i == 0 {
			_, _ = r.Get(id, true, false)
			if !errors.Is(job.Commit(), ErrCancelled) {
				t.Fatal("cancelled job committed")
			}
			job.Finish(nil, ErrCancelled.Error())
			if s, e := r.Get(id, false, false); e != nil || s.Phase != "cancelled" {
				t.Fatal(s, e)
			}
			continue
		}
		if job.Commit() != nil {
			t.Fatal("commit refused")
		}
		s, _ := r.Get(id, true, false)
		if s.Stopping || job.Context().Err() != nil {
			t.Fatal("cancellation crossed commit")
		}
		job.Finish(json.RawMessage("true"), "")
		job.Finish(nil, "late")
		s, _ = r.Get(id, false, false)
		if !s.Finished || s.Code != "" || string(s.Result) != "true" {
			t.Fatal(s)
		}
	}
	if len(r.List()) != maxRetained || r.Busy() {
		t.Fatal("retention or finalization")
	}
	r.mu.Lock()
	for _, j := range r.items {
		j.ended = time.Now().Add(-retention)
	}
	r.mu.Unlock()
	if len(r.List()) != 0 {
		t.Fatal("expired summaries kept")
	}
}
func TestRefreshStopsOnlyAtBoundary(t *testing.T) {
	var r Registry
	id := strings.Repeat("b", 32)
	job, e := r.Begin("subscription/refreshAll", id, nil, 0)
	if e != nil || !job.Progress(0, 3) {
		t.Fatal(e)
	}
	_, _ = r.Get(id, true, false)
	if job.Context().Err() != nil || job.Progress(1, 3) {
		t.Fatal("cancelled in flight or started next")
	}
	job.Finish(json.RawMessage("{}"), "")
	if _, e := r.Get(id, false, true); e != nil || len(r.List()) > 0 {
		t.Fatal(e)
	}
}
