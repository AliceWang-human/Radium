package engine

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
)

func TestReviewClosedCountersAlwaysHaveOneOwner(t *testing.T) {
	tr := NewTrafficTracker()
	if tr.generation == NewTrafficTracker().generation {
		t.Fatal("reused sample source")
	}
	const count = 512
	entries := make([]*trackedConnection, 0, count)
	for i := range count {
		e := &trackedConnection{id: strconv.Itoa(i), isDirect: i%2 == 0, upload: new(atomic.Int64), download: new(atomic.Int64)}
		e.upload.Store(3)
		e.download.Store(7)
		if !tr.addEntry(e) {
			t.Fatal("rejected", i)
		}
		entries = append(entries, e)
	}
	check := func() {
		up, down, du, dd := tr.TotalsSplit()
		if up != count/2*3 || down != count/2*7 || du != up || dd != down {
			t.Errorf("inconsistent sample %d/%d/%d/%d", up, down, du, dd)
		}
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for n := i; n < count; n += 4 {
				tr.removeEntry(entries[n])
				tr.removeEntry(entries[n])
				check()
			}
		}()
	}
	close(start)
	for range count {
		check()
	}
	wg.Wait()
	check()
	app, _ := tr.DrainTrafficDeltas()
	if len(app) != 1 || app[0].ProxyUp != count/2*3 || app[0].DirectDown != count/2*7 {
		t.Fatal(app)
	}
	if app, _ = tr.DrainTrafficDeltas(); len(app) != 0 {
		t.Fatal("counted closed bytes twice")
	}
}
