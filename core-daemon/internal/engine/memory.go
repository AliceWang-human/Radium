package engine

import (
	"runtime/debug"
	"sync/atomic"
	"time"
)

// FreeOSMemory already forces a GC. It must not consume the timeout for
// releasing a tunnel, switching nodes or handing back a batch of probe results.
// One pending trim covers concurrent engines and short reconnect bursts.
type memoryTrimmer struct{ pending atomic.Bool }

var heapTrim memoryTrimmer

func requestMemoryTrim() {
	heapTrim.schedule(debug.FreeOSMemory)
}

func (t *memoryTrimmer) schedule(trim func()) {
	if t.pending.CompareAndSwap(false, true) {
		time.AfterFunc(1500*time.Millisecond, func() {
			defer t.pending.Store(false)
			trim()
		})
	}
}
