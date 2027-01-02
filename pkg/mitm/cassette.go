package mitm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// CassetteMode controls deterministic HTTP/LLM record & replay behavior.
type CassetteMode string

const (
	CassetteOff    CassetteMode = "off"
	CassetteRecord CassetteMode = "record"
	CassetteReplay CassetteMode = "replay"
)

// CassetteEntry stores a single recorded HTTP exchange keyed by request fingerprint.
type CassetteEntry struct {
	Key        string            `json:"key"`
	RecordedAt time.Time         `json:"recorded_at"`
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	Status     int               `json:"status"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body"`
}

// CassetteFile is the on-disk JSON envelope for a recorded cassette.
type CassetteFile struct {
	Version int             `json:"version"`
	Name    string          `json:"name"`
	Entries []CassetteEntry `json:"entries"`
}

// CassetteStatus reports the live state of the recorder/replayer.
type CassetteStatus struct {
	Mode       CassetteMode `json:"mode"`
	Path       string       `json:"path"`
	Entries    int          `json:"entries"`
	Recorded   uint64       `json:"recorded"`
	Replayed   uint64       `json:"replayed"`
	ReplayMiss uint64       `json:"replay_miss"`
}

// Cassette records and deterministically replays HTTP/HTTPS exchanges (especially LLM calls).
type Cassette struct {
	mu         sync.RWMutex
	mode       CassetteMode
	path       string
	entries    map[string][]CassetteEntry
	cursors    map[string]int
	recorded   uint64
	replayed   uint64
	replayMiss uint64
}

// NewCassette constructs an idle Cassette.
func NewCassette() *Cassette {
	return &Cassette{
		mode:    CassetteOff,
		entries: make(map[string][]CassetteEntry),
		cursors: make(map[string]int),
	}
}

// ComputeKey hashes method, normalized URL, and request body into a deterministic SHA-256 key.
func ComputeKey(method, fullURL string, body []byte) string {
	h := sha256.New()
	h.Write([]byte(strings.ToUpper(strings.TrimSpace(method))))
	h.Write([]byte{'\n'})
	h.Write([]byte(strings.TrimSpace(fullURL)))
	h.Write([]byte{'\n'})
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// Mode returns the current CassetteMode.
func (c *Cassette) Mode() CassetteMode {
	if c == nil {
		return CassetteOff
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.mode
}

// StartRecord switches the cassette to record mode writing to path on Stop/Save.
func (c *Cassette) StartRecord(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("cassette path is required")
	}
	c.mu.Lock()
	c.mode = CassetteRecord
	c.path = path
	c.entries = make(map[string][]CassetteEntry)
	c.cursors = make(map[string]int)
	c.recorded = 0
	c.replayed = 0
	c.replayMiss = 0
	c.mu.Unlock()
	return nil
}

// StartReplay loads a cassette JSON file from path and switches to deterministic replay mode.
func (c *Cassette) StartReplay(path string) (int, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return 0, fmt.Errorf("cassette path is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("read cassette: %w", err)
	}
	var cf CassetteFile
	if err := json.Unmarshal(raw, &cf); err != nil {
		return 0, fmt.Errorf("parse cassette: %w", err)
	}
	entries := make(map[string][]CassetteEntry, len(cf.Entries))
	for _, e := range cf.Entries {
		if e.Key == "" {
			e.Key = ComputeKey(e.Method, e.URL, nil)
		}
		entries[e.Key] = append(entries[e.Key], e)
	}
	c.mu.Lock()
	c.mode = CassetteReplay
	c.path = path
	c.entries = entries
	c.cursors = make(map[string]int)
	c.replayed = 0
	c.replayMiss = 0
	c.mu.Unlock()
	return len(cf.Entries), nil
}

// Stop flushes recorded entries to disk (when in record mode) and resets mode to off.
func (c *Cassette) Stop() (CassetteStatus, error) {
	c.mu.Lock()
	prevMode := c.mode
	path := c.path
	var err error
	if prevMode == CassetteRecord && path != "" {
		err = c.saveLocked()
	}
	c.mode = CassetteOff
	st := c.statusLocked()
	c.mu.Unlock()
	return st, err
}

// Save writes the current cassette entries to its configured path atomically.
func (c *Cassette) Save() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.saveLocked()
}

func (c *Cassette) saveLocked() error {
	if c.path == "" {
		return fmt.Errorf("cassette path not set")
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o755); err != nil {
		return err
	}
	keys := make([]string, 0, len(c.entries))
	for k := range c.entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	flat := make([]CassetteEntry, 0, c.recorded)
	for _, k := range keys {
		flat = append(flat, c.entries[k]...)
	}
	cf := CassetteFile{
		Version: 1,
		Name:    filepath.Base(c.path),
		Entries: flat,
	}
	b, err := json.MarshalIndent(cf, "", "  ")
	if err != nil {
		return err
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.path)
}

// Record stores an HTTP exchange when in record mode and persists eagerly.
func (c *Cassette) Record(method, fullURL string, reqBody []byte, status int, headers map[string]string, respBody []byte) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.mode != CassetteRecord {
		c.mu.Unlock()
		return
	}
	key := ComputeKey(method, fullURL, reqBody)
	hdrCopy := make(map[string]string, len(headers))
	for k, v := range headers {
		lk := strings.ToLower(k)
		if lk == "content-length" || lk == "transfer-encoding" || lk == "content-encoding" || lk == "connection" {
			continue
		}
		hdrCopy[k] = v
	}
	c.entries[key] = append(c.entries[key], CassetteEntry{
		Key:        key,
		RecordedAt: time.Now().UTC(),
		Method:     method,
		URL:        fullURL,
		Status:     status,
		Headers:    hdrCopy,
		Body:       string(respBody),
	})
	c.recorded++
	_ = c.saveLocked()
	c.mu.Unlock()
}

// Lookup retrieves the next matching recorded exchange when in replay mode.
func (c *Cassette) Lookup(method, fullURL string, reqBody []byte) (CassetteEntry, bool) {
	if c == nil {
		return CassetteEntry{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mode != CassetteReplay {
		return CassetteEntry{}, false
	}
	key := ComputeKey(method, fullURL, reqBody)
	list := c.entries[key]
	if len(list) == 0 {
		c.replayMiss++
		return CassetteEntry{}, false
	}
	idx := c.cursors[key]
	if idx >= len(list) {
		idx = len(list) - 1
	} else {
		c.cursors[key] = idx + 1
	}
	c.replayed++
	return list[idx], true
}

// Status returns a snapshot of the cassette state.
func (c *Cassette) Status() CassetteStatus {
	if c == nil {
		return CassetteStatus{Mode: CassetteOff}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.statusLocked()
}

func (c *Cassette) statusLocked() CassetteStatus {
	total := 0
	for _, list := range c.entries {
		total += len(list)
	}
	return CassetteStatus{
		Mode:       c.mode,
		Path:       c.path,
		Entries:    total,
		Recorded:   c.recorded,
		Replayed:   c.replayed,
		ReplayMiss: c.replayMiss,
	}
}
