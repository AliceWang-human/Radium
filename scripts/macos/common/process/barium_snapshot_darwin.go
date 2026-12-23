package process

import "time"

// A port bucket retains kernel order. The original matcher still checks
// the full tuple, address family and UDP exact/local/wildcard precedence.
type bariumPortIndex map[uint16][]darwinConnectionEntry

func indexDarwinPorts(entries []darwinConnectionEntry) bariumPortIndex {
	index := make(bariumPortIndex, len(entries))
	for i, e := range entries {
		if bucket := index[e.localPort]; bucket == nil {
			// A unique port needs no second allocation. Cap the slice so
			// appending another binding can never overwrite its neighbour.
			index[e.localPort] = entries[i : i+1 : i+1]
		} else {
			index[e.localPort] = append(bucket, e)
		}
	}
	return index
}

type bariumSnapshotLoad struct {
	ready    chan struct{}
	snapshot darwinSnapshot
	err      error
}

// rejected is the precise snapshot that missed, not a global refresh flag.
// This prevents a queue of concurrent misses from each rebuilding the table.
func (f *darwinConnectionFinder) loadSnapshot(network string, rejected *bariumPortIndex) (darwinSnapshot, bool, error) {
	f.access.Lock()
	if s, ok := f.snapshots[network]; ok && s.ports != rejected && time.Since(s.createdAt) < f.ttl {
		f.access.Unlock()
		return s, rejected == nil, nil
	}
	if flight := f.loads[network]; flight != nil {
		f.access.Unlock()
		<-flight.ready
		// A new socket might have appeared after the kernel copy began.
		return flight.snapshot, rejected == nil, flight.err
	}
	if f.loads == nil {
		f.loads = make(map[string]*bariumSnapshotLoad)
	}
	flight := &bariumSnapshotLoad{ready: make(chan struct{})}
	f.loads[network] = flight
	f.access.Unlock()

	s, err := f.builder(network)
	if err == nil {
		index := indexDarwinPorts(s.entries)
		s.ports = &index
	}
	f.access.Lock()
	if f.loads[network] == flight {
		delete(f.loads, network)
		if err == nil {
			f.snapshots[network] = s
		}
	} else {
		// ResetCache detached this read while it was outside the lock.
		s, err = darwinSnapshot{}, ErrNotFound
	}
	flight.snapshot, flight.err = s, err
	close(flight.ready)
	f.access.Unlock()
	return s, false, err
}
