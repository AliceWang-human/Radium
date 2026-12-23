package engine

import (
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/sagernet/sing-box/log"
)

const maxBufferedLogs = 1000

var (
	ansiEscapeRe    = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]`)
	orphanBracketRe = regexp.MustCompile(`\[\d+(?:;\d+)*m`)
)

type LogHub struct {
	mu              sync.RWMutex
	entries         [maxBufferedLogs]model.CoreLogEntry
	head            int
	count           int
	nextID          atomic.Int64
	listener        func(model.CoreLogEntry)
	streamEnabled   atomic.Bool
	maxLevelPlusOne atomic.Int32
}

func NewLogHub() *LogHub {
	h := &LogHub{}
	h.SetMaxLevel(log.LevelInfo)
	return h
}

func (h *LogHub) SetListener(fn func(model.CoreLogEntry)) {
	h.mu.Lock()
	h.listener = fn
	h.mu.Unlock()
}

func (h *LogHub) SetStreamEnabled(enabled bool) {
	h.streamEnabled.Store(enabled)
}

func (h *LogHub) SetMaxLevel(level log.Level) {
	h.maxLevelPlusOne.Store(int32(level) + 1)
}

func (h *LogHub) maxLevel() log.Level {
	if v := h.maxLevelPlusOne.Load(); v > 0 {
		return log.Level(v - 1)
	}
	return log.LevelInfo
}

func (h *LogHub) Count() int {
	h.mu.RLock()
	n := h.count
	h.mu.RUnlock()
	return n
}

func stripLeadingLevelPrefix(s string) string {
	idx := strings.IndexByte(s, '[')
	if idx < 4 || idx > 7 {
		return s
	}
	switch s[:idx] {
	case "INFO", "WARN", "DEBUG", "ERROR", "TRACE", "FATAL", "PANIC", "WARNING":
	default:
		return s
	}
	closeIdx := strings.IndexByte(s[idx+1:], ']')
	if closeIdx <= 0 {
		return s
	}
	digits := s[idx+1 : idx+1+closeIdx]
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return s
		}
	}
	return strings.TrimLeft(s[idx+1+closeIdx+1:], " \t")
}

func sanitizeLogMessage(raw string) string {
	clean := raw
	if strings.IndexByte(clean, '\x1b') >= 0 {
		clean = ansiEscapeRe.ReplaceAllString(clean, "")
	}
	if strings.IndexByte(clean, '[') >= 0 && strings.IndexByte(clean, 'm') >= 0 {
		clean = orphanBracketRe.ReplaceAllString(clean, "")
	}
	clean = strings.TrimSpace(clean)
	if clean == "" {
		return ""
	}
	clean = stripLeadingLevelPrefix(clean)
	return strings.TrimSpace(clean)
}

func (h *LogHub) WriteMessage(level log.Level, message string) {
	if level > h.maxLevel() {
		return
	}
	clean := sanitizeLogMessage(message)
	if clean == "" {
		return
	}
	entry := model.CoreLogEntry{
		ID:          h.nextID.Add(1),
		TimestampMs: time.Now().UnixMilli(),
		Level:       int(level),
		Message:     clean,
	}
	h.mu.Lock()
	if h.count < maxBufferedLogs {
		idx := (h.head + h.count) % maxBufferedLogs
		h.entries[idx] = entry
		h.count++
	} else {
		h.entries[h.head] = entry
		h.head = (h.head + 1) % maxBufferedLogs
	}
	cb := h.listener
	h.mu.Unlock()

	if cb != nil && h.streamEnabled.Load() {
		cb(entry)
	}
}

func (h *LogHub) AppendSystem(level int, message string) {
	h.WriteMessage(log.Level(level), message)
}

func (h *LogHub) Recent() []model.CoreLogEntry {
	h.mu.RLock()
	cp := make([]model.CoreLogEntry, h.count)
	if h.count > 0 {
		firstLen := maxBufferedLogs - h.head
		if firstLen > h.count {
			firstLen = h.count
		}
		copy(cp, h.entries[h.head:h.head+firstLen])
		if h.count > firstLen {
			copy(cp[firstLen:], h.entries[:h.count-firstLen])
		}
	}
	h.mu.RUnlock()
	return cp
}

func (h *LogHub) Clear() {
	h.mu.Lock()
	clear(h.entries[:])
	h.head = 0
	h.count = 0
	h.mu.Unlock()
}
