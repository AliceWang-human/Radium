package engine

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestReviewTrimOutsideStopDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var trimmer memoryTrimmer
		var calls atomic.Int32
		trim := func() { calls.Add(1) }
		for i := 0; i < 100; i++ {
			trimmer.schedule(trim)
		}
		synctest.Wait()
		if calls.Load() != 0 {
			t.Fatal("forced GC during stop")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("did not coalesce repeated requests")
		}
		trimmer.schedule(trim)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatal("later idle trim suppressed")
		}
	})
	calls := 0
	err := closeDetached(detachedState{cancel: func() { calls++ }})
	if err != nil || calls != 1 {
		t.Fatal("unexpected shutdown callbacks", err, calls)
	}
}
