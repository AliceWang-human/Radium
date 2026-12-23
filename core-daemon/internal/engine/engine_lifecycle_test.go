package engine

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// H1: a wedged Close must not freeze stop/state queries. The tracker entry
// closer blocks forever (until released), simulating a connection teardown
// that never returns.
type blockingCloser struct{ release chan struct{} }

func (b *blockingCloser) Close() error {
	<-b.release
	return nil
}

func TestStopWithTimeoutWedgedClose(t *testing.T) {
	e := New(t.TempDir(), t.TempDir())
	tr := NewTrafficTracker()
	closer := &blockingCloser{release: make(chan struct{})}
	entry := &trackedConnection{
		id:       "wedged",
		upload:   new(atomic.Int64),
		download: new(atomic.Int64),
		closer:   closer,
	}
	if !tr.addEntry(entry) {
		t.Fatal("addEntry rejected")
	}
	e.tracker.Store(tr)
	e.running.Store(true)

	start := time.Now()
	err := e.StopWithTimeout(100 * time.Millisecond)
	elapsed := time.Since(start)
	if !errors.Is(err, ErrStopTimeout) {
		t.Fatalf("StopWithTimeout err=%v want ErrStopTimeout", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("StopWithTimeout took %v, deadline not honoured", elapsed)
	}
	if e.IsRunning() {
		t.Fatal("IsRunning still true after abandoned stop")
	}
	done := e.PendingCleanup()
	if done == nil {
		t.Fatal("detached listener was reported idle before close")
	}
	// State queries must answer while the close is still wedged.
	statsDone := make(chan struct{})
	go func() {
		_ = e.Stats()
		_ = e.IsRunning()
		close(statsDone)
	}()
	select {
	case <-statsDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Stats/IsRunning blocked behind wedged close")
	}
	// A repeated stop must not report clean while the abandoned instance
	// is still closing (quarantine), but must return by its deadline.
	start = time.Now()
	if err := e.StopWithTimeout(100 * time.Millisecond); !errors.Is(err, ErrStopTimeout) {
		t.Fatalf("second stop during quarantine: %v want ErrStopTimeout", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("second stop blocked behind wedged close")
	}
	if e.PendingCleanup() != done {
		t.Fatal("repeated stop lost the original cleanup signal")
	}
	close(closer.release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("cleanup did not signal completion")
	}
	if e.PendingCleanup() != nil {
		t.Fatal("completed cleanup still blocks future starts")
	}
	// Once cleanup finishes, stop is clean again.
	if err := e.StopWithTimeout(2 * time.Second); err != nil {
		t.Fatalf("stop after cleanup: %v", err)
	}
}

// H1: stop arriving while a start is wedged (lifecycle semaphore held)
// times out, reports pending cleanup, and abandons the generation so the
// late-finishing start closes itself instead of publishing.
func TestStopWithTimeoutDuringWedgedStart(t *testing.T) {
	e := New(t.TempDir(), t.TempDir())
	release, ok := e.acquireLife(time.Second)
	if !ok {
		t.Fatal("acquireLife failed on idle engine")
	}
	e.mu.Lock()
	e.gen = 7
	e.mu.Unlock()
	e.running.Store(true)

	start := time.Now()
	err := e.StopWithTimeout(50 * time.Millisecond)
	if !errors.Is(err, ErrStopTimeout) {
		t.Fatalf("StopWithTimeout err=%v want ErrStopTimeout", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("stop blocked behind wedged start")
	}
	if e.IsRunning() {
		t.Fatal("IsRunning still true after stop during wedged start")
	}
	if !e.genAbandoned(7) {
		t.Fatal("start generation was not abandoned")
	}
	done := e.PendingCleanup()
	if done == nil {
		t.Fatal("stop lost track of an abandoned start")
	}
	// Start can leave a late Close running after it releases lifeSem.
	closing := make(chan struct{})
	e.registerPendingCleanup(closing)
	release()
	if err := e.StopWithTimeout(20 * time.Millisecond); !errors.Is(err, ErrStopTimeout) || e.PendingCleanup() != done {
		t.Fatalf("queued stop completed before late close: %v", err)
	}
	close(closing)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("queued stop never completed")
	}
	// After the wedged operation releases, stop works normally again.
	if err := e.Stop(); err != nil {
		t.Fatalf("stop after release: %v", err)
	}
}

func TestCallWithTimeout(t *testing.T) {
	if err, timedOut := callWithTimeout(func() error { return nil }, time.Second); err != nil || timedOut {
		t.Fatalf("fast fn: err=%v timedOut=%v", err, timedOut)
	}
	want := errors.New("boom")
	if err, timedOut := callWithTimeout(func() error { return want }, time.Second); !errors.Is(err, want) || timedOut {
		t.Fatalf("error fn: err=%v timedOut=%v", err, timedOut)
	}
	release := make(chan struct{})
	start := time.Now()
	if _, timedOut := callWithTimeout(func() error { <-release; return nil }, 50*time.Millisecond); !timedOut {
		t.Fatal("slow fn did not time out")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("callWithTimeout blocked past deadline")
	}
	close(release)
}

// The timeout can race with publication just before the start returns.
// IsRunning=false alone would leave this listener open and untracked.
func TestStopTimeoutClosesJustPublishedInstance(t *testing.T) {
	e := New(t.TempDir(), t.TempDir())
	release, ok := e.acquireLife(time.Second)
	if !ok {
		t.Fatal("could not simulate start")
	}
	cancelled := make(chan struct{})
	e.cancel = func() {
		select {
		case <-cancelled:
		default:
			close(cancelled)
		}
	}
	e.running.Store(true)
	if err := e.StopWithTimeout(20 * time.Millisecond); !errors.Is(err, ErrStopTimeout) {
		t.Fatalf("stop returned %v", err)
	}
	done := e.PendingCleanup()
	release()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("queued stop did not close the published instance")
	}
	select {
	case <-cancelled:
	default:
		t.Fatal("published instance was never cancelled")
	}
	if e.IsRunning() || e.PendingCleanup() != nil {
		t.Fatal("engine did not become idle")
	}
}
