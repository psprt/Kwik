package engine

import (
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const maxRequestLogs = 500

// TrackedConnSnapshot is the JSON-serializable view of an active connection.
type TrackedConnSnapshot struct {
	ID          string `json:"id"`
	Network     string `json:"network"`
	Host        string `json:"host"`
	Port        uint16 `json:"port"`
	Protocol    string `json:"protocol,omitempty"`
	Outbound    string `json:"outbound"`
	RuleSummary string `json:"rule_summary,omitempty"`
	Source      string `json:"source,omitempty"`
	UpBytes     int64  `json:"up_bytes"`
	DownBytes   int64  `json:"down_bytes"`
	StartedAt   string `json:"started_at"`
	DurationMS  int64  `json:"duration_ms"`
	DNSMS       int64  `json:"dns_ms,omitempty"`
	DialMS      int64  `json:"dial_ms,omitempty"`
}

// RequestLog records a completed or initiated connection event for the inspector.
type RequestLog struct {
	ID          string `json:"id"`
	Time        string `json:"time"`
	Network     string `json:"network"`
	Host        string `json:"host"`
	Port        uint16 `json:"port"`
	Protocol    string `json:"protocol,omitempty"`
	Outbound    string `json:"outbound"`
	RuleSummary string `json:"rule_summary,omitempty"`
	Source      string `json:"source,omitempty"`
	Status      string `json:"status"` // "open", "closed", "error", "killed"
	Error       string `json:"error,omitempty"`
	UpBytes     int64  `json:"up_bytes"`
	DownBytes   int64  `json:"down_bytes"`
	DurationMS  int64  `json:"duration_ms"`
	DNSMS       int64  `json:"dns_ms,omitempty"`
	DialMS      int64  `json:"dial_ms,omitempty"`
}

// TrackerEvent is pushed over SSE /events subscribers.
type TrackerEvent struct {
	Type string `json:"type"` // "request", "metrics", "reload", "gateway"
	Data any    `json:"data"`
}

// TraceEvent records one timestamped lifecycle event on a tracked connection.
type TraceEvent struct {
	OffsetMS int64  `json:"offset_ms"`
	Phase    string `json:"phase"` // "accept", "fakeip", "sniff", "route", "dns", "group", "dial", "tls", "mitm", "close", "error", "killed"
	Detail   string `json:"detail"`
}

// ConnTrace provides Surge-grade per-connection diagnostics.
type ConnTrace struct {
	ID          string       `json:"id"`
	Network     string       `json:"network"`
	Host        string       `json:"host"`
	Port        uint16       `json:"port"`
	Protocol    string       `json:"protocol,omitempty"`
	Outbound    string       `json:"outbound"`
	GroupChain  []string     `json:"group_chain,omitempty"`
	RuleSummary string       `json:"rule_summary,omitempty"`
	Source      string       `json:"source,omitempty"`
	Inbound     string       `json:"inbound,omitempty"`
	Status      string       `json:"status"`
	StartedAt   string       `json:"started_at"`
	DurationMS  int64        `json:"duration_ms"`
	DNSMS       int64        `json:"dns_ms,omitempty"`
	DialMS      int64        `json:"dial_ms,omitempty"`
	UpBytes     int64        `json:"up_bytes"`
	DownBytes   int64        `json:"down_bytes"`
	Events      []TraceEvent `json:"events"`
}

// ConnTracker tracks active streams, cumulative counters, request ring buffer, traces, and SSE subscribers.
type ConnTracker struct {
	nextID     atomic.Uint64
	totalConns atomic.Uint64
	totalUp    atomic.Int64
	totalDown  atomic.Int64

	mu       sync.Mutex
	active   map[string]*trackedEntry
	logs     []RequestLog
	traces   map[string]*ConnTrace
	traceIDs []string
	traceCap int
	subs     map[chan TrackerEvent]struct{}
}

type trackedEntry struct {
	id          string
	network     string
	host        string
	port        uint16
	protocol    string
	outbound    string
	ruleSummary string
	source      string
	startedAt   time.Time
	dnsMS       int64
	dialMS      int64
	upBytes     atomic.Int64
	downBytes   atomic.Int64
	killed      atomic.Bool
	closeFn     func() error
}

// NewConnTracker constructs a new ConnTracker.
func NewConnTracker() *ConnTracker {
	return &ConnTracker{
		active:   make(map[string]*trackedEntry),
		logs:     make([]RequestLog, 0, 64),
		traces:   make(map[string]*ConnTrace),
		traceCap: maxRequestLogs,
		subs:     make(map[chan TrackerEvent]struct{}),
	}
}

// SetTraceCap configures the maximum number of retained connection traces (lower for OpenWrt low-memory mode).
func (t *ConnTracker) SetTraceCap(cap int) {
	if cap <= 0 {
		return
	}
	t.mu.Lock()
	t.traceCap = cap
	t.mu.Unlock()
}

// KillByOutbound terminates active connections routed through outboundTag (used by interrupt_exist_connections).
func (t *ConnTracker) KillByOutbound(outboundTag string) int {
	var targets []*trackedEntry
	t.mu.Lock()
	for _, e := range t.active {
		if e.outbound == outboundTag {
			targets = append(targets, e)
		}
	}
	t.mu.Unlock()
	killed := 0
	for _, e := range targets {
		e.killed.Store(true)
		if e.closeFn != nil {
			_ = e.closeFn()
			killed++
		}
	}
	return killed
}

// Trace returns the full lifecycle ConnTrace for connID if present.
func (t *ConnTracker) Trace(connID string) (*ConnTrace, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tr, ok := t.traces[connID]
	if !ok {
		return nil, false
	}
	cp := *tr
	cp.Events = append([]TraceEvent(nil), tr.Events...)
	if e, alive := t.active[connID]; alive {
		cp.UpBytes = e.upBytes.Load()
		cp.DownBytes = e.downBytes.Load()
		cp.DurationMS = time.Since(e.startedAt).Milliseconds()
	}
	return &cp, true
}

func (t *ConnTracker) recordTraceLocked(tr *ConnTrace) {
	if t.traceCap <= 0 {
		t.traceCap = maxRequestLogs
	}
	if _, exists := t.traces[tr.ID]; !exists {
		if len(t.traceIDs) >= t.traceCap {
			old := t.traceIDs[0]
			t.traceIDs = t.traceIDs[1:]
			delete(t.traces, old)
		}
		t.traceIDs = append(t.traceIDs, tr.ID)
	}
	t.traces[tr.ID] = tr
}

// Subscribe registers an SSE subscriber channel. Call cancel() to unsubscribe.
func (t *ConnTracker) Subscribe() (<-chan TrackerEvent, func()) {
	ch := make(chan TrackerEvent, 32)
	t.mu.Lock()
	t.subs[ch] = struct{}{}
	t.mu.Unlock()
	cancel := func() {
		t.mu.Lock()
		if _, ok := t.subs[ch]; ok {
			delete(t.subs, ch)
			close(ch)
		}
		t.mu.Unlock()
	}
	return ch, cancel
}

// Publish broadcasts an event non-blockingly to all subscribers.
func (t *ConnTracker) Publish(evt TrackerEvent) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for ch := range t.subs {
		select {
		case ch <- evt:
		default:
		}
	}
}

func (t *ConnTracker) appendLog(entry RequestLog) {
	t.mu.Lock()
	if len(t.logs) >= maxRequestLogs {
		copy(t.logs, t.logs[1:])
		t.logs[len(t.logs)-1] = entry
	} else {
		t.logs = append(t.logs, entry)
	}
	t.mu.Unlock()
	t.Publish(TrackerEvent{Type: "request", Data: entry})
}

// RecordError appends a failed dial attempt to the request inspector ring buffer.
func (t *ConnTracker) RecordError(network, host string, port uint16, protocol, outbound, ruleSummary, source string, err error) {
	id := fmt.Sprintf("c-%d", t.nextID.Add(1))
	t.totalConns.Add(1)
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	}
	t.appendLog(RequestLog{
		ID:          id,
		Time:        time.Now().Format(time.RFC3339),
		Network:     network,
		Host:        host,
		Port:        port,
		Protocol:    protocol,
		Outbound:    outbound,
		RuleSummary: ruleSummary,
		Source:      source,
		Status:      "error",
		Error:       errMsg,
	})
}

// WrapConn registers an active stream and returns a counting io.ReadWriteCloser.
func (t *ConnTracker) WrapConn(raw io.ReadWriteCloser, network, host string, port uint16, protocol, outbound, ruleSummary, source string) io.ReadWriteCloser {
	return t.WrapConnWithTiming(raw, network, host, port, protocol, outbound, ruleSummary, source, 0, 0)
}

// WrapConnWithTiming registers an active stream along with DNS resolution & dial TTFB latencies (ms).
func (t *ConnTracker) WrapConnWithTiming(raw io.ReadWriteCloser, network, host string, port uint16, protocol, outbound, ruleSummary, source string, dnsMS, dialMS int64) io.ReadWriteCloser {
	id := fmt.Sprintf("c-%d", t.nextID.Add(1))
	now := time.Now()
	t.totalConns.Add(1)
	entry := &trackedEntry{
		id:          id,
		network:     network,
		host:        host,
		port:        port,
		protocol:    protocol,
		outbound:    outbound,
		ruleSummary: ruleSummary,
		source:      source,
		startedAt:   now,
		dnsMS:       dnsMS,
		dialMS:      dialMS,
		closeFn:     raw.Close,
	}
	events := []TraceEvent{{OffsetMS: 0, Phase: "accept", Detail: network + " " + host}}
	if ruleSummary != "" {
		events = append(events, TraceEvent{OffsetMS: 0, Phase: "route", Detail: ruleSummary + " -> " + outbound})
	}
	if dnsMS > 0 {
		events = append(events, TraceEvent{OffsetMS: dnsMS, Phase: "dns", Detail: fmt.Sprintf("resolved in %dms", dnsMS)})
	}
	if dialMS > 0 {
		events = append(events, TraceEvent{OffsetMS: dnsMS + dialMS, Phase: "dial", Detail: fmt.Sprintf("connected via %s in %dms", outbound, dialMS)})
	}
	t.mu.Lock()
	t.active[id] = entry
	t.recordTraceLocked(&ConnTrace{
		ID:          id,
		Network:     network,
		Host:        host,
		Port:        port,
		Protocol:    protocol,
		Outbound:    outbound,
		RuleSummary: ruleSummary,
		Source:      source,
		Status:      "open",
		StartedAt:   now.Format(time.RFC3339),
		DNSMS:       dnsMS,
		DialMS:      dialMS,
		Events:      events,
	})
	t.mu.Unlock()

	t.appendLog(RequestLog{
		ID:          id,
		Time:        now.Format(time.RFC3339),
		Network:     network,
		Host:        host,
		Port:        port,
		Protocol:    protocol,
		Outbound:    outbound,
		RuleSummary: ruleSummary,
		Source:      source,
		Status:      "open",
		DNSMS:       dnsMS,
		DialMS:      dialMS,
	})

	return &trackedConn{
		raw:     raw,
		tracker: t,
		entry:   entry,
	}
}

// Kill terminates a single active connection by ID, or all active connections when id == "all".
func (t *ConnTracker) Kill(id string) int {
	var targets []*trackedEntry
	t.mu.Lock()
	if id == "all" {
		for _, e := range t.active {
			targets = append(targets, e)
		}
	} else if e, ok := t.active[id]; ok {
		targets = append(targets, e)
	}
	t.mu.Unlock()

	killed := 0
	for _, e := range targets {
		e.killed.Store(true)
		if e.closeFn != nil {
			_ = e.closeFn()
			killed++
		}
	}
	return killed
}

// Snapshot returns active connections and cumulative traffic totals.
func (t *ConnTracker) Snapshot() map[string]any {
	now := time.Now()
	t.mu.Lock()
	list := make([]TrackedConnSnapshot, 0, len(t.active))
	for _, e := range t.active {
		list = append(list, TrackedConnSnapshot{
			ID:          e.id,
			Network:     e.network,
			Host:        e.host,
			Port:        e.port,
			Protocol:    e.protocol,
			Outbound:    e.outbound,
			RuleSummary: e.ruleSummary,
			Source:      e.source,
			UpBytes:     e.upBytes.Load(),
			DownBytes:   e.downBytes.Load(),
			StartedAt:   e.startedAt.Format(time.RFC3339),
			DurationMS:  now.Sub(e.startedAt).Milliseconds(),
			DNSMS:       e.dnsMS,
			DialMS:      e.dialMS,
		})
	}
	t.mu.Unlock()
	return map[string]any{
		"ok":                true,
		"active_count":      len(list),
		"total_connections": t.totalConns.Load(),
		"total_up_bytes":    t.totalUp.Load(),
		"total_down_bytes":  t.totalDown.Load(),
		"connections":       list,
	}
}

// Totals returns (active, totalConns, totalUpBytes, totalDownBytes).
func (t *ConnTracker) Totals() (active int, totalConns uint64, up, down int64) {
	t.mu.Lock()
	active = len(t.active)
	t.mu.Unlock()
	return active, t.totalConns.Load(), t.totalUp.Load(), t.totalDown.Load()
}

// RecentRequests returns up to limit most recent request inspector logs (newest first).
func (t *ConnTracker) RecentRequests(limit int) []RequestLog {
	if limit <= 0 {
		limit = 100
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	n := len(t.logs)
	if n == 0 {
		return []RequestLog{}
	}
	if limit > n {
		limit = n
	}
	out := make([]RequestLog, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, t.logs[i])
	}
	return out
}

type trackedConn struct {
	raw     io.ReadWriteCloser
	tracker *ConnTracker
	entry   *trackedEntry
	once    sync.Once
}

func (c *trackedConn) Read(p []byte) (int, error) {
	n, err := c.raw.Read(p)
	if n > 0 {
		c.entry.downBytes.Add(int64(n))
		c.tracker.totalDown.Add(int64(n))
	}
	return n, err
}

func (c *trackedConn) Write(p []byte) (int, error) {
	n, err := c.raw.Write(p)
	if n > 0 {
		c.entry.upBytes.Add(int64(n))
		c.tracker.totalUp.Add(int64(n))
	}
	return n, err
}

// CloseWrite preserves TCP half-close semantics when supported by the underlying stream.
func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.raw.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	if tc, ok := c.raw.(*net.TCPConn); ok {
		return tc.CloseWrite()
	}
	return nil
}

func (c *trackedConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.raw.Close()
		c.tracker.mu.Lock()
		delete(c.tracker.active, c.entry.id)
		c.tracker.mu.Unlock()
		status := "closed"
		if c.entry.killed.Load() {
			status = "killed"
		}
		durMS := time.Since(c.entry.startedAt).Milliseconds()
		c.tracker.mu.Lock()
		if tr, ok := c.tracker.traces[c.entry.id]; ok {
			tr.Status = status
			tr.UpBytes = c.entry.upBytes.Load()
			tr.DownBytes = c.entry.downBytes.Load()
			tr.DurationMS = durMS
			tr.Events = append(tr.Events, TraceEvent{OffsetMS: durMS, Phase: status, Detail: fmt.Sprintf("up=%d down=%d", tr.UpBytes, tr.DownBytes)})
		}
		c.tracker.mu.Unlock()
		c.tracker.appendLog(RequestLog{
			ID:          c.entry.id,
			Time:        time.Now().Format(time.RFC3339),
			Network:     c.entry.network,
			Host:        c.entry.host,
			Port:        c.entry.port,
			Protocol:    c.entry.protocol,
			Outbound:    c.entry.outbound,
			RuleSummary: c.entry.ruleSummary,
			Source:      c.entry.source,
			Status:      status,
			UpBytes:     c.entry.upBytes.Load(),
			DownBytes:   c.entry.downBytes.Load(),
			DurationMS:  time.Since(c.entry.startedAt).Milliseconds(),
		})
	})
	return err
}
