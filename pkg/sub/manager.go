package sub

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/psprt/kwik/pkg/config"
)

// FeedStatus captures the health & rollback state of a single subscription feed.
type FeedStatus struct {
	Tag          string `json:"tag"`
	URL          string `json:"url"`
	GroupTag     string `json:"group_tag,omitempty"`
	NodeCount    int    `json:"node_count"`
	LastOKAt     string `json:"last_ok_at,omitempty"`
	LastError    string `json:"last_error,omitempty"`
	RolledBack   bool   `json:"rolled_back"`
	CachePath    string `json:"cache_path,omitempty"`
}

type feedState struct {
	cfg      config.SubscriptionConfig
	nodes    []config.Outbound
	lastOK   time.Time
	lastErr  string
	rollback bool
}

// Manager safely refreshes remote subscriptions, validates parsed nodes, writes cache files
// atomically, and preserves the last-known-good snapshot whenever a fetch/parse fails.
type Manager struct {
	client *http.Client
	mu     sync.Mutex
	feeds  map[string]*feedState
}

// NewManager creates a subscription manager for the given configs.
func NewManager(feeds []config.SubscriptionConfig) *Manager {
	m := &Manager{
		client: &http.Client{Timeout: 15 * time.Second},
		feeds:  make(map[string]*feedState, len(feeds)),
	}
	for _, f := range feeds {
		st := &feedState{cfg: f}
		if f.CachePath != "" {
			if raw, err := os.ReadFile(f.CachePath); err == nil {
				if obs, perr := ParseNodesToOutbounds(raw, f.Tag); perr == nil && len(obs) > 0 {
					st.nodes = obs
				}
			}
		}
		m.feeds[f.Tag] = st
	}
	return m
}

// ParseNodesToOutbounds decodes a plain or base64-encoded URI list into validated config.Outbound items.
func ParseNodesToOutbounds(raw []byte, tagPrefix string) ([]config.Outbound, error) {
	body := strings.TrimSpace(string(raw))
	if body == "" {
		return nil, errors.New("empty subscription payload")
	}
	// Attempt base64 decoding if body does not look like URIs directly.
	if !strings.Contains(body, "://") {
		padded := body
		if rem := len(padded) % 4; rem != 0 {
			padded += strings.Repeat("=", 4-rem)
		}
		if dec, err := base64.StdEncoding.DecodeString(padded); err == nil {
			body = strings.TrimSpace(string(dec))
		} else if dec, err := base64.RawStdEncoding.DecodeString(body); err == nil {
			body = strings.TrimSpace(string(dec))
		}
	}
	var out []config.Outbound
	for i, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "://") {
			continue
		}
		node, err := ParseURI(line)
		if err != nil {
			continue
		}
		tag := node.Name
		if tag == "" {
			tag = fmt.Sprintf("%s-%d", tagPrefix, i+1)
		}
		ob, err := node.ToOutbound(tag)
		if err != nil {
			continue
		}
		out = append(out, ob)
	}
	if len(out) == 0 {
		return nil, errors.New("no valid nodes parsed from subscription")
	}
	return out, nil
}

// Refresh fetches and validates one subscription feed. On error or empty payload,
// the previous valid node list is kept intact and RolledBack is flagged true.
func (m *Manager) Refresh(ctx context.Context, tag string) ([]config.Outbound, error) {
	m.mu.Lock()
	st, ok := m.feeds[tag]
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("subscription %q not found", tag)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, st.cfg.URL, nil)
	if err != nil {
		return m.recordFailure(st, err)
	}
	req.Header.Set("User-Agent", "kwik/0.7.0-alpha.1")
	resp, err := m.client.Do(req)
	if err != nil {
		return m.recordFailure(st, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return m.recordFailure(st, fmt.Errorf("HTTP %d", resp.StatusCode))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return m.recordFailure(st, err)
	}
	obs, err := ParseNodesToOutbounds(raw, st.cfg.Tag)
	if err != nil {
		return m.recordFailure(st, err)
	}
	if st.cfg.CachePath != "" {
		if err := atomicWriteFile(st.cfg.CachePath, raw); err != nil {
			return m.recordFailure(st, err)
		}
	}
	m.mu.Lock()
	st.nodes = obs
	st.lastOK = time.Now()
	st.lastErr = ""
	st.rollback = false
	m.mu.Unlock()
	return obs, nil
}

func (m *Manager) recordFailure(st *feedState, err error) ([]config.Outbound, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st.lastErr = err.Error()
	st.rollback = len(st.nodes) > 0
	return st.nodes, err
}

// Status returns snapshots of all configured feeds.
func (m *Manager) Status() []FeedStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]FeedStatus, 0, len(m.feeds))
	for _, st := range m.feeds {
		fs := FeedStatus{
			Tag:        st.cfg.Tag,
			URL:        st.cfg.URL,
			GroupTag:   st.cfg.GroupTag,
			NodeCount:  len(st.nodes),
			LastError:  st.lastErr,
			RolledBack: st.rollback,
			CachePath:  st.cfg.CachePath,
		}
		if !st.lastOK.IsZero() {
			fs.LastOKAt = st.lastOK.UTC().Format(time.RFC3339)
		}
		out = append(out, fs)
	}
	return out
}

func atomicWriteFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
