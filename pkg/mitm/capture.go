package mitm

import (
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxCapturePreview = 4096

// CaptureEntry represents one captured HTTP/HTTPS request-response transaction.
type CaptureEntry struct {
	ID              uint64            `json:"id"`
	Time            string            `json:"time"`
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	Host            string            `json:"host"`
	Status          int               `json:"status"`
	DurationMS      int64             `json:"duration_ms"`
	Rewritten       bool              `json:"rewritten"`
	RuleName        string            `json:"rule_name,omitempty"`
	ReqHeaders      map[string]string `json:"req_headers,omitempty"`
	RespHeaders     map[string]string `json:"resp_headers,omitempty"`
	ReqBodyPreview  string            `json:"req_body_preview,omitempty"`
	RespBodyPreview string            `json:"resp_body_preview,omitempty"`
}

// CaptureBuffer is a bounded thread-safe ring buffer of recent CaptureEntry items.
type CaptureBuffer struct {
	mu               sync.Mutex
	entries          []CaptureEntry
	cap              int
	captureSensitive bool
	nextID           atomic.Uint64
}

func NewCaptureBuffer(limit int, captureSensitive bool) *CaptureBuffer {
	if limit <= 0 {
		limit = 300
	}
	return &CaptureBuffer{
		entries:          make([]CaptureEntry, 0, min(limit, 64)),
		cap:              limit,
		captureSensitive: captureSensitive,
	}
}

func (b *CaptureBuffer) Add(e CaptureEntry) {
	e.ID = b.nextID.Add(1)
	if e.Time == "" {
		e.Time = time.Now().Format(time.RFC3339)
	}
	if len(e.ReqBodyPreview) > maxCapturePreview {
		e.ReqBodyPreview = e.ReqBodyPreview[:maxCapturePreview]
	}
	if len(e.RespBodyPreview) > maxCapturePreview {
		e.RespBodyPreview = e.RespBodyPreview[:maxCapturePreview]
	}
	b.mu.Lock()
	if len(b.entries) >= b.cap {
		copy(b.entries, b.entries[1:])
		b.entries[len(b.entries)-1] = e
	} else {
		b.entries = append(b.entries, e)
	}
	b.mu.Unlock()
}

// List returns up to limit entries in reverse chronological order (newest first).
func (b *CaptureBuffer) List(limit int) []CaptureEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.entries) == 0 {
		return []CaptureEntry{}
	}
	n := len(b.entries)
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]CaptureEntry, n)
	for i := 0; i < n; i++ {
		out[i] = b.entries[len(b.entries)-1-i]
	}
	return out
}

func (b *CaptureBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.entries)
}

func (b *CaptureBuffer) Clear() {
	b.mu.Lock()
	b.entries = b.entries[:0]
	b.mu.Unlock()
}

func flattenHeaders(h http.Header, includeSensitive bool) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, vals := range h {
		low := strings.ToLower(k)
		if !includeSensitive && (low == "authorization" || low == "cookie" || low == "set-cookie" || low == "proxy-authorization") {
			out[k] = "[redacted]"
			continue
		}
		out[k] = strings.Join(vals, ", ")
	}
	return out
}
