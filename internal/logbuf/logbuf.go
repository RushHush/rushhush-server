package logbuf

import (
	"bytes"
	"strings"
	"sync"
	"time"

	"github.com/rushhush/rushhush-server/internal/protocol"
)

const defaultCap = 1000

// Ring is a thread-safe fixed-capacity ring buffer of recent log lines.
type Ring struct {
	mu      sync.RWMutex
	entries []protocol.LogLine
	cap     int
	next    int
	full    bool
}

func New(capacity int) *Ring {
	if capacity <= 0 {
		capacity = defaultCap
	}
	return &Ring{
		entries: make([]protocol.LogLine, capacity),
		cap:     capacity,
	}
}

func (r *Ring) Add(source, level, message string) {
	if r == nil {
		return
	}
	msg := strings.TrimSpace(message)
	if msg == "" {
		return
	}
	if source == "" {
		source = "server"
	}
	if level == "" {
		level = inferLevel(msg)
	}
	line := protocol.LogLine{
		TS:      time.Now().UTC(),
		Source:  strings.ToLower(source),
		Level:   strings.ToLower(level),
		Message: msg,
	}
	r.mu.Lock()
	r.entries[r.next] = line
	r.next = (r.next + 1) % r.cap
	if r.next == 0 {
		r.full = true
	}
	r.mu.Unlock()
}

// Write implements io.Writer so it can be attached to the standard log package.
func (r *Ring) Write(p []byte) (int, error) {
	for _, rawLine := range bytes.Split(p, []byte{'\n'}) {
		s := strings.TrimSpace(string(rawLine))
		if s == "" {
			continue
		}
		source, msg := parseTaggedLine(s)
		r.Add(source, inferLevel(msg), msg)
	}
	return len(p), nil
}

// List returns recent lines oldest-first, optionally filtered by source (case-insensitive)
// and capped to limit (default 200, max ring capacity).
func (r *Ring) List(source string, limit int) []protocol.LogLine {
	if r == nil {
		return []protocol.LogLine{}
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > r.cap {
		limit = r.cap
	}
	source = strings.ToLower(strings.TrimSpace(source))

	r.mu.RLock()
	defer r.mu.RUnlock()

	total := r.next
	start := 0
	if r.full {
		total = r.cap
		start = r.next
	}
	matched := make([]protocol.LogLine, 0, min(total, limit))
	for i := 0; i < total; i++ {
		idx := (start + i) % r.cap
		entry := r.entries[idx]
		if source != "" && entry.Source != source {
			continue
		}
		matched = append(matched, entry)
	}
	if len(matched) > limit {
		matched = matched[len(matched)-limit:]
	}
	return matched
}

// parseTaggedLine extracts a leading "[source]" tag if present, skipping an optional standard log timestamp.
func parseTaggedLine(s string) (source, msg string) {
	trimmed := s
	// Strip standard Go log prefix like "2026/12/22 18:00:00 "
	if len(trimmed) > 20 && trimmed[4] == '/' && trimmed[7] == '/' && trimmed[10] == ' ' && trimmed[13] == ':' && trimmed[16] == ':' && trimmed[19] == ' ' {
		trimmed = strings.TrimSpace(trimmed[20:])
	}
	if strings.HasPrefix(trimmed, "[") {
		if end := strings.IndexByte(trimmed, ']'); end > 1 && end <= 24 {
			tag := strings.TrimSpace(trimmed[1:end])
			if tag != "" && !strings.ContainsAny(tag, " \t") {
				return strings.ToLower(tag), strings.TrimSpace(trimmed[end+1:])
			}
		}
	}
	return "server", trimmed
}

func inferLevel(msg string) string {
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "error") || strings.Contains(low, "failed") || strings.Contains(low, "fatal") || strings.Contains(low, "panic"):
		return "error"
	case strings.Contains(low, "warn") || strings.Contains(low, "unexpected") || strings.Contains(low, "not found") || strings.Contains(low, "dropped"):
		return "warn"
	default:
		return "info"
	}
}
