package route

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

// One guard per stream, never per multiplexed transport. No deadline on an
// idle full-duplex connection. A stopped reader on the remote side can park
// the upload writer indefinitely, even before local EOF reaches the copier.
type bariumTCP struct {
	atomic.Bool            // sing-box's existing two-copy completion flag
	local, remote          net.Conn
	writeLimit, halfLimit  time.Duration
	mu                     sync.Mutex
	timer                  *time.Timer
	pending, half, stopped bool
	since                  time.Time
}

func newBariumTCP(local, remote net.Conn) bariumTCP {
	return bariumTCP{local: local, remote: remote, writeLimit: 90 * time.Second, halfLimit: 120 * time.Second}
}

// Keep one timer across a burst of writes. The callback rechecks progress
// under the lock, so a timeout racing a successful write cannot be reused.
func (g *bariumTCP) armLocked(limit time.Duration) {
	g.since = time.Now()
	if g.timer == nil && !g.stopped {
		g.timer = time.AfterFunc(limit, g.check)
	}
}

func (g *bariumTCP) halfClose() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.half {
		g.half = true
		g.armLocked(g.halfLimit)
	}
}

func (g *bariumTCP) begin() {
	g.mu.Lock()
	g.pending = true
	g.armLocked(g.writeLimit)
	g.mu.Unlock()
}

func (g *bariumTCP) end() {
	g.mu.Lock()
	g.pending = false
	if g.half {
		g.since = time.Now()
	}
	g.mu.Unlock()
}

func (g *bariumTCP) downloaded(n int64) {
	if n <= 0 {
		return
	}
	g.mu.Lock()
	if g.half || g.pending {
		g.since = time.Now()
	}
	g.mu.Unlock()
}

func (g *bariumTCP) stop() {
	g.mu.Lock()
	g.stopped = true
	if g.timer != nil {
		g.timer.Stop()
		g.timer = nil
	}
	g.mu.Unlock()
}

func (g *bariumTCP) check() {
	g.mu.Lock()
	if g.stopped || (!g.pending && !g.half) {
		g.timer = nil
		g.mu.Unlock()
		return
	}
	limit := g.writeLimit
	if g.half {
		limit = g.halfLimit
	}
	if remaining := limit - time.Since(g.since); remaining > 0 {
		g.timer.Reset(remaining)
		g.mu.Unlock()
		return
	}
	g.stopped = true
	g.timer = nil
	g.mu.Unlock()

	// Wake outstanding writes (including QUIC streams), then release only
	// this pair. The regular copy completion still owns the close callback.
	now := time.Now()
	_ = g.local.SetDeadline(now)
	_ = g.remote.SetDeadline(now)
	_ = g.local.Close()
	_ = g.remote.Close()
}

func (g *bariumTCP) writer(dst io.Writer, download bool) io.Writer {
	if download {
		return &bariumDownload{dst, g}
	}
	return &bariumUpload{bufio.NewExtendedWriter(dst), g}
}

// Expose the underlying writer for handshake and buffer headroom discovery,
// but do not allow the copy loop to bypass the in-flight write marker.
type bariumUpload struct {
	N.ExtendedWriter
	guard *bariumTCP
}

func (w *bariumUpload) Upstream() any { return w.ExtendedWriter }
func (w *bariumUpload) Write(p []byte) (int, error) {
	w.guard.begin()
	defer w.guard.end()
	return w.ExtendedWriter.Write(p)
}
func (w *bariumUpload) WriteBuffer(b *buf.Buffer) error {
	w.guard.begin()
	defer w.guard.end()
	return w.ExtendedWriter.WriteBuffer(b)
}

// Let sing's optimized download copy unwrap the writer and keep its counters.
type bariumDownload struct {
	io.Writer
	guard *bariumTCP
}

func (w *bariumDownload) UnwrapWriter() (io.Writer, []N.CountFunc) {
	return w.Writer, []N.CountFunc{w.guard.downloaded}
}
