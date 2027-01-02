package cachefile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// CachedDNS stores a raw DNS wire response along with its Unix expiration timestamp.
type CachedDNS struct {
	Wire    []byte `json:"wire"`
	Expires int64  `json:"expires"`
}

// Snapshot is the on-disk JSON state persisted by Store.
type Snapshot struct {
	SelectedGroups map[string]string    `json:"selected_groups,omitempty"`
	FakeIP4        map[string]string    `json:"fakeip4,omitempty"`
	FakeIP6        map[string]string    `json:"fakeip6,omitempty"`
	DNSCache       map[string]CachedDNS `json:"dns_cache,omitempty"`
	BenchHistory   []json.RawMessage    `json:"bench_history,omitempty"`
	UpdatedAt      int64                `json:"updated_at"`
}

// Store atomically persists FakeIP mappings, DNS cache, and selected group states.
// Writes are atomic (temp file + rename) and safe on tmpfs (/tmp) or persistent storage.
type Store struct {
	path  string
	mu    sync.Mutex
	snap  Snapshot
	dirty bool
}

// Open loads an existing cache snapshot from path (if present) or initializes an empty store.
func Open(path string) *Store {
	s := &Store{
		path: path,
		snap: Snapshot{
			SelectedGroups: make(map[string]string),
			FakeIP4:        make(map[string]string),
			FakeIP6:        make(map[string]string),
			DNSCache:       make(map[string]CachedDNS),
		},
	}
	if path != "" {
		if data, err := os.ReadFile(path); err == nil {
			var loaded Snapshot
			if json.Unmarshal(data, &loaded) == nil {
				if loaded.SelectedGroups != nil {
					s.snap.SelectedGroups = loaded.SelectedGroups
				}
				if loaded.FakeIP4 != nil {
					s.snap.FakeIP4 = loaded.FakeIP4
				}
				if loaded.FakeIP6 != nil {
					s.snap.FakeIP6 = loaded.FakeIP6
				}
				if len(loaded.BenchHistory) > 0 {
					s.snap.BenchHistory = loaded.BenchHistory
				}
				if loaded.DNSCache != nil {
					now := time.Now().Unix()
					for k, v := range loaded.DNSCache {
						if v.Expires > now {
							s.snap.DNSCache[k] = v
						}
					}
				}
			}
		}
	}
	return s
}

func (s *Store) Path() string { return s.path }

func (s *Store) GetSelected(group string) (string, bool) {
	if s == nil {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.snap.SelectedGroups[group]
	return v, ok
}

func (s *Store) SetSelected(group, member string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.snap.SelectedGroups[group] != member {
		s.snap.SelectedGroups[group] = member
		s.dirty = true
	}
	s.mu.Unlock()
}

func (s *Store) GetFakeIP4() map[string]string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]string, len(s.snap.FakeIP4))
	for k, v := range s.snap.FakeIP4 {
		out[k] = v
	}
	return out
}

func (s *Store) SetFakeIP4(m map[string]string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.snap.FakeIP4 = m
	s.dirty = true
	s.mu.Unlock()
}

func (s *Store) GetFakeIP6() map[string]string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]string, len(s.snap.FakeIP6))
	for k, v := range s.snap.FakeIP6 {
		out[k] = v
	}
	return out
}

func (s *Store) SetFakeIP6(m map[string]string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.snap.FakeIP6 = m
	s.dirty = true
	s.mu.Unlock()
}

// ClearFakeIP removes persisted FakeIP mappings.
func (s *Store) ClearFakeIP() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.snap.FakeIP4 = make(map[string]string)
	s.snap.FakeIP6 = make(map[string]string)
	s.dirty = true
	s.mu.Unlock()
}

// ClearDNSCache removes persisted DNS wire cache entries.
func (s *Store) ClearDNSCache() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.snap.DNSCache = make(map[string]CachedDNS)
	s.dirty = true
	s.mu.Unlock()
}

// GetBenchHistory returns persisted benchmark reports (raw JSON items).
func (s *Store) GetBenchHistory() []json.RawMessage {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.snap.BenchHistory) == 0 {
		return nil
	}
	out := make([]json.RawMessage, len(s.snap.BenchHistory))
	copy(out, s.snap.BenchHistory)
	return out
}

// SetBenchHistory stores the latest bounded benchmark reports for persistence.
func (s *Store) SetBenchHistory(items []json.RawMessage) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.snap.BenchHistory = make([]json.RawMessage, len(items))
	copy(s.snap.BenchHistory, items)
	s.dirty = true
	s.mu.Unlock()
}

// Stats returns a summary of persisted cache counts and metadata.
func (s *Store) Stats() map[string]any {
	if s == nil {
		return map[string]any{
			"enabled": false,
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var sizeBytes int64
	if s.path != "" {
		if fi, err := os.Stat(s.path); err == nil {
			sizeBytes = fi.Size()
		}
	}
	return map[string]any{
		"enabled":         true,
		"path":            s.path,
		"size_bytes":      sizeBytes,
		"selected_groups": len(s.snap.SelectedGroups),
		"fakeip4_entries": len(s.snap.FakeIP4),
		"fakeip6_entries": len(s.snap.FakeIP6),
		"dns_entries":     len(s.snap.DNSCache),
		"bench_runs":      len(s.snap.BenchHistory),
		"dirty":           s.dirty,
		"updated_at":      s.snap.UpdatedAt,
	}
}

// Flush writes the snapshot atomically if dirty (or if force is true).
func (s *Store) Flush(force bool) error {
	if s == nil || s.path == "" {
		return nil
	}
	s.mu.Lock()
	if !s.dirty && !force {
		s.mu.Unlock()
		return nil
	}
	s.snap.UpdatedAt = time.Now().Unix()
	data, err := json.Marshal(s.snap)
	s.dirty = false
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
