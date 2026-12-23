package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	diagLogMaxBytes     = 512 * 1024 // 512 KB per file, 1 rotated backup (.1) => <= 1 MB on disk
	diagLogRecentCap    = 128
	diagLogDefaultDir   = "logs"
	diagLogDefaultFname = "diagnostic.log"
)

// DiagnosticLog persists critical low-volume lifecycle events ([power], [winbridge], route recovery)
// into a dedicated size-rotated log file and a bounded in-memory ring so high-frequency connection
// logs in LogHub never evict post-mortem wake/bridge diagnostics.
type DiagnosticLog struct {
	mu       sync.Mutex
	filePath string
	maxBytes int64
	recent   [diagLogRecentCap]string
	head     int
	count    int
}

func NewDiagnosticLog(dataDir string) *DiagnosticLog {
	return NewDiagnosticLogWithMaxBytes(dataDir, diagLogMaxBytes)
}

func NewDiagnosticLogWithMaxBytes(dataDir string, maxBytes int64) *DiagnosticLog {
	p := ""
	if strings.TrimSpace(dataDir) != "" {
		p = filepath.Join(dataDir, diagLogDefaultDir, diagLogDefaultFname)
	}
	if maxBytes <= 0 {
		maxBytes = diagLogMaxBytes
	}
	return &DiagnosticLog{
		filePath: p,
		maxBytes: maxBytes,
	}
}

func diagLevelLabel(level int) string {
	switch level {
	case 0, 1:
		return "FATAL"
	case 2:
		return "ERROR"
	case 3:
		return "WARN"
	case 4:
		return "INFO"
	default:
		return "DEBUG"
	}
}

func (d *DiagnosticLog) Append(level int, message string) {
	if d == nil {
		return
	}
	clean := sanitizeLogMessage(message)
	if clean == "" {
		return
	}
	line := fmt.Sprintf("%s [%s] %s", time.Now().Format(time.RFC3339Nano), diagLevelLabel(level), clean)

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.count < diagLogRecentCap {
		idx := (d.head + d.count) % diagLogRecentCap
		d.recent[idx] = line
		d.count++
	} else {
		d.recent[d.head] = line
		d.head = (d.head + 1) % diagLogRecentCap
	}

	if d.filePath == "" {
		return
	}
	d.appendFileLocked(line + "\n")
}

func (d *DiagnosticLog) appendFileLocked(line string) {
	dir := filepath.Dir(d.filePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	flags := os.O_CREATE | os.O_APPEND | os.O_WRONLY
	if info, err := os.Stat(d.filePath); err == nil && info.Size()+int64(len(line)) > d.maxBytes {
		backup := d.filePath + ".1"
		_ = os.Remove(backup)
		if renErr := os.Rename(d.filePath, backup); renErr != nil {
			// If rename fails (e.g. external lock on Windows), truncate in place so the log
			// file cannot grow past maxBytes unboundedly.
			flags = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		}
	}
	if os.Getuid() != os.Geteuid() {
		// Only transfer a log we created, including the first one after rotation.
		f, err := os.OpenFile(d.filePath, flags|os.O_EXCL, 0o600)
		if err == nil {
			defer f.Close()
			if f.Chown(os.Getuid(), -1) == nil {
				_, _ = f.WriteString(line)
			}
			return
		}
		flags &^= os.O_CREATE
	}
	f, err := os.OpenFile(d.filePath, flags, 0o644)
	if err != nil {
		return
	}
	_, _ = f.WriteString(line)
	_ = f.Close()
}

func (d *DiagnosticLog) Recent() []string {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, d.count)
	if d.count > 0 {
		first := diagLogRecentCap - d.head
		if first > d.count {
			first = d.count
		}
		copy(out, d.recent[d.head:d.head+first])
		if d.count > first {
			copy(out[first:], d.recent[:d.count-first])
		}
	}
	return out
}

func (d *DiagnosticLog) Path() string {
	if d == nil {
		return ""
	}
	return d.filePath
}
