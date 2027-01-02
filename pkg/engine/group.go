package engine

import (
	"fmt"
	"hash/fnv"
	"math"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psprt/kwik/pkg/config"
)

// MemberStatus reports live health, latency, and smart EWMA scoring for one outbound group member.
type MemberStatus struct {
	Tag         string  `json:"tag"`
	Healthy     bool    `json:"healthy"`
	LatencyMS   int64   `json:"latency_ms"`
	EWMAMS      float64 `json:"ewma_ms,omitempty"`
	SuccessRate float64 `json:"success_rate,omitempty"`
	Score       float64 `json:"score,omitempty"`
}

// GroupStatus summarizes an outbound group's state for /health, Controller API, and MCP tools.
type GroupStatus struct {
	Tag                       string         `json:"tag"`
	Type                      string         `json:"type"` // "selector" | "fallback" | "urltest" | "smart" | "load-balance"
	Active                    string         `json:"active"`
	StickyTTLSec              int            `json:"sticky_ttl_sec"`
	InterruptExistConnections bool           `json:"interrupt_exist_connections,omitempty"`
	Strategy                  string         `json:"strategy,omitempty"`
	Members                   []MemberStatus `json:"members"`
}

type stickyEntry struct {
	member    string
	expiresAt time.Time
}

type memberHealth struct {
	healthy       bool
	latencyMS     int64
	ewmaMS        float64
	successCount  uint64
	failCount     uint64
	consecFails   int
	lastFailed    time.Time
	profileHealth map[string]*profileMetric
}

type profileMetric struct {
	ewmaMS       float64
	successCount uint64
	failCount    uint64
	consecFails  int
	lastFailed   time.Time
}

func (pm *profileMetric) score() float64 {
	lat := pm.ewmaMS
	if lat <= 0 {
		lat = 180.0
	}
	total := pm.successCount + pm.failCount
	sr := 1.0
	if total > 0 {
		sr = float64(pm.successCount) / float64(total)
	}
	if sr < 0.1 {
		sr = 0.1
	}
	return math.Round((lat/sr+float64(pm.consecFails)*400.0)*10) / 10
}

// ClassifyProfile maps a target host/port to a traffic class for app-aware smart routing.
func ClassifyProfile(host string, port uint16) string {
	h := strings.ToLower(strings.TrimSpace(host))
	switch {
	case strings.Contains(h, "openai.com") ||
		strings.Contains(h, "anthropic.com") ||
		strings.Contains(h, "generativelanguage.googleapis.com") ||
		strings.Contains(h, "claude.ai") ||
		strings.Contains(h, "openrouter.ai") ||
		strings.Contains(h, "deepseek.com") ||
		strings.Contains(h, "groq.com") ||
		strings.Contains(h, "x.ai"):
		return "llm"
	case strings.Contains(h, "youtube.com") ||
		strings.Contains(h, "googlevideo.com") ||
		strings.Contains(h, "netflix.com") ||
		strings.Contains(h, "nflxvideo.net") ||
		strings.Contains(h, "disneyplus.com") ||
		strings.Contains(h, "twitch.tv") ||
		strings.Contains(h, "bilibili.com"):
		return "video"
	case strings.Contains(h, "steam") ||
		strings.Contains(h, "epicgames.com") ||
		strings.Contains(h, "riotgames.com") ||
		strings.Contains(h, "playstation.net") ||
		strings.Contains(h, "xboxlive.com"):
		return "gaming"
	case port == 22 ||
		strings.Contains(h, "github.com") ||
		strings.Contains(h, "gitlab.com") ||
		strings.Contains(h, "githubusercontent.com") ||
		strings.Contains(h, "npmjs.org") ||
		strings.Contains(h, "pypi.org"):
		return "interactive"
	default:
		return "general"
	}
}

func (mh *memberHealth) successRate() float64 {
	total := mh.successCount + mh.failCount
	if total == 0 {
		return 1.0
	}
	return float64(mh.successCount) / float64(total)
}

func (mh *memberHealth) smartScore() float64 {
	lat := mh.ewmaMS
	if lat <= 0 {
		if mh.latencyMS > 0 {
			lat = float64(mh.latencyMS)
		} else {
			lat = 180.0
		}
	}
	sr := mh.successRate()
	if sr < 0.1 {
		sr = 0.1
	}
	penalty := float64(mh.consecFails) * 400.0
	return math.Round((lat/sr+penalty)*10) / 10
}

// OutboundGroup manages selector, fallback, urltest, smart (EWMA TTFB + success rate),
// and load-balance (round-robin / consistent-hashing) groups with optional regex filters & sticky affinity.
type OutboundGroup struct {
	Tag                       string
	Type                      string
	Members                   []string
	StickyTTL                 time.Duration
	ProbeURL                  string
	InterruptExistConnections bool
	Strategy                  string
	ToleranceMS               int

	mu        sync.Mutex
	selected  string
	rrCursor  atomic.Uint64
	health    map[string]*memberHealth
	sticky    map[string]stickyEntry
	filterRe  *regexp.Regexp
	excludeRe *regexp.Regexp
}

func newOutboundGroup(o config.Outbound) *OutboundGroup {
	return newOutboundGroupWithAll(o, nil)
}

func newOutboundGroupWithAll(o config.Outbound, allTags []string) *OutboundGroup {
	gType := strings.ToLower(strings.TrimSpace(o.Type))
	if gType == "loadbalance" {
		gType = "load-balance"
	}
	members := append([]string(nil), o.Outbounds...)
	if len(members) == 0 && len(allTags) > 0 {
		for _, t := range allTags {
			if t != o.Tag && t != "block" {
				members = append(members, t)
			}
		}
	}
	var filterRe, excludeRe *regexp.Regexp
	if o.Filter != "" {
		if re, err := regexp.Compile(o.Filter); err == nil {
			filterRe = re
			filtered := make([]string, 0, len(members))
			for _, m := range members {
				if re.MatchString(m) {
					filtered = append(filtered, m)
				}
			}
			if len(filtered) > 0 {
				members = filtered
			}
		}
	}
	if o.ExcludeFilter != "" {
		if re, err := regexp.Compile(o.ExcludeFilter); err == nil {
			excludeRe = re
			filtered := make([]string, 0, len(members))
			for _, m := range members {
				if !re.MatchString(m) {
					filtered = append(filtered, m)
				}
			}
			if len(filtered) > 0 {
				members = filtered
			}
		}
	}

	ttl := time.Duration(o.StickyTTLSec) * time.Second
	if ttl <= 0 && (gType == "urltest" || gType == "fallback" || gType == "smart") {
		ttl = 600 * time.Second
	}
	sel := o.Default
	if sel == "" && len(members) > 0 {
		sel = members[0]
	}
	health := make(map[string]*memberHealth, len(members))
	for _, m := range members {
		health[m] = &memberHealth{healthy: true}
	}
	probeURL := o.URL
	if probeURL == "" {
		probeURL = "http://cp.cloudflare.com/generate_204"
	}
	strategy := strings.ToLower(strings.TrimSpace(o.Strategy))
	if gType == "load-balance" && strategy == "" {
		strategy = "round-robin"
	}
	return &OutboundGroup{
		Tag:                       o.Tag,
		Type:                      gType,
		Members:                   members,
		StickyTTL:                 ttl,
		ProbeURL:                  probeURL,
		InterruptExistConnections: o.InterruptExistConnections,
		Strategy:                  strategy,
		ToleranceMS:               o.ToleranceMS,
		selected:                  sel,
		health:                    health,
		sticky:                    make(map[string]stickyEntry),
		filterRe:                  filterRe,
		excludeRe:                 excludeRe,
	}
}

// UpdateMembers hot-updates a group's member list (e.g. after subscription refresh),
// applying the group's filter/exclude regexes, preserving health history for continuing
// members, and keeping the active selection if it still exists.
func (g *OutboundGroup) UpdateMembers(newMembers []string) {
	if len(newMembers) == 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	seen := make(map[string]bool, len(newMembers))
	dedup := make([]string, 0, len(newMembers))
	for _, m := range newMembers {
		if m == "" || seen[m] {
			continue
		}
		seen[m] = true
		dedup = append(dedup, m)
	}
	if g.filterRe != nil {
		filtered := make([]string, 0, len(dedup))
		for _, m := range dedup {
			if g.filterRe.MatchString(m) {
				filtered = append(filtered, m)
			}
		}
		if len(filtered) > 0 {
			dedup = filtered
		}
	}
	if g.excludeRe != nil {
		filtered := make([]string, 0, len(dedup))
		for _, m := range dedup {
			if !g.excludeRe.MatchString(m) {
				filtered = append(filtered, m)
			}
		}
		if len(filtered) > 0 {
			dedup = filtered
		}
	}
	if len(dedup) == 0 {
		return
	}
	nextHealth := make(map[string]*memberHealth, len(dedup))
	keepSelected := false
	for _, m := range dedup {
		if m == g.selected {
			keepSelected = true
		}
		if mh, ok := g.health[m]; ok {
			nextHealth[m] = mh
		} else {
			nextHealth[m] = &memberHealth{healthy: true}
		}
	}
	g.Members = dedup
	g.health = nextHealth
	if !keepSelected {
		g.selected = dedup[0]
	}
}

// Select manually sets the active member of the group and clears sticky overrides.
func (g *OutboundGroup) Select(member string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	found := false
	for _, m := range g.Members {
		if m == member {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("member %q not found in group %q", member, g.Tag)
	}
	g.selected = member
	g.sticky = make(map[string]stickyEntry)
	if mh := g.health[member]; mh != nil {
		mh.healthy = true
		mh.consecFails = 0
	}
	return nil
}

// RecordProbe records the outcome and RTT of probing member.
func (g *OutboundGroup) RecordProbe(member string, ok bool, latencyMS int64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	mh, exists := g.health[member]
	if !exists {
		return
	}
	mh.healthy = ok
	if ok {
		mh.latencyMS = latencyMS
		mh.successCount++
		mh.consecFails = 0
		if mh.ewmaMS == 0 {
			mh.ewmaMS = float64(latencyMS)
		} else {
			mh.ewmaMS = mh.ewmaMS*0.7 + float64(latencyMS)*0.3
		}
	} else {
		mh.failCount++
		mh.consecFails++
		mh.lastFailed = time.Now()
	}
}

// RecordDialResult feeds real-world dial outcomes and TTFB into the Smart Group scorer.
func (g *OutboundGroup) RecordDialResult(member string, ok bool, ttfbMS int64) {
	g.RecordProbe(member, ok, ttfbMS)
}

// RecordResultForProfile updates per-profile EWMA health (e.g. llm, video, gaming, interactive)
// in addition to the member's overall health counters.
func (g *OutboundGroup) RecordResultForProfile(member, profile string, ok bool, latencyMS int64) {
	g.RecordProbe(member, ok, latencyMS)
	if profile == "" || profile == "general" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	mh, exists := g.health[member]
	if !exists {
		return
	}
	if mh.profileHealth == nil {
		mh.profileHealth = make(map[string]*profileMetric)
	}
	pm := mh.profileHealth[profile]
	if pm == nil {
		pm = &profileMetric{}
		mh.profileHealth[profile] = pm
	}
	if ok {
		pm.successCount++
		pm.consecFails = 0
		if pm.ewmaMS == 0 {
			pm.ewmaMS = float64(latencyMS)
		} else {
			pm.ewmaMS = pm.ewmaMS*0.7 + float64(latencyMS)*0.3
		}
	} else {
		pm.failCount++
		pm.consecFails++
		pm.lastFailed = time.Now()
	}
}

// SelectForProfile returns an ordered candidate list ranked by profile-specific EWMA score
// when the group is "smart" and profile telemetry exists; otherwise falls back to Candidates(host).
func (g *OutboundGroup) SelectForProfile(host, profile string) []string {
	if g.Type != "smart" || profile == "" || profile == "general" {
		return g.Candidates(host)
	}
	host = strings.ToLower(strings.TrimSpace(host))
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	for _, m := range g.Members {
		mh := g.health[m]
		if !mh.healthy && !mh.lastFailed.IsZero() && now.Sub(mh.lastFailed) > 30*time.Second {
			mh.healthy = true
		}
	}
	primary := ""
	bestScore := math.MaxFloat64
	for _, m := range g.Members {
		mh := g.health[m]
		if !mh.healthy {
			continue
		}
		sc := mh.smartScore()
		if mh.profileHealth != nil {
			if pm := mh.profileHealth[profile]; pm != nil && (pm.successCount+pm.failCount) > 0 {
				sc = pm.score()
			}
		}
		if primary == "" || sc < bestScore {
			primary = m
			bestScore = sc
		}
	}
	out := make([]string, 0, len(g.Members))
	if primary != "" {
		out = append(out, primary)
	}
	for _, m := range g.Members {
		if m != primary && g.health[m].healthy {
			out = append(out, m)
		}
	}
	return out
}

// MarkFailed marks member unhealthy for failover cooling.
func (g *OutboundGroup) MarkFailed(member string) {
	g.RecordProbe(member, false, 0)
}

func (g *OutboundGroup) pickHealthyOrder(host string) string {
	now := time.Now()
	for _, m := range g.Members {
		mh := g.health[m]
		if !mh.healthy && !mh.lastFailed.IsZero() && now.Sub(mh.lastFailed) > 30*time.Second {
			mh.healthy = true
		}
	}

	if host != "" && g.StickyTTL > 0 && g.Type != "load-balance" {
		if ent, ok := g.sticky[host]; ok && now.Before(ent.expiresAt) {
			if mh := g.health[ent.member]; mh != nil && mh.healthy {
				return ent.member
			}
		}
	}

	primary := ""
	switch g.Type {
	case "smart":
		bestScore := math.MaxFloat64
		for _, m := range g.Members {
			mh := g.health[m]
			if !mh.healthy {
				continue
			}
			sc := mh.smartScore()
			if primary == "" || sc < bestScore {
				primary = m
				bestScore = sc
			}
		}
	case "urltest":
		var bestLat int64 = -1
		for _, m := range g.Members {
			mh := g.health[m]
			if !mh.healthy {
				continue
			}
			lat := mh.latencyMS
			if lat == 0 {
				lat = 999999
			}
			if primary == "" || lat < bestLat {
				primary = m
				bestLat = lat
			}
		}
	case "load-balance":
		healthy := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			if g.health[m].healthy {
				healthy = append(healthy, m)
			}
		}
		if len(healthy) == 0 {
			healthy = g.Members
		}
		if len(healthy) > 0 {
			if g.Strategy == "consistent-hashing" && host != "" {
				h := fnv.New32a()
				_, _ = h.Write([]byte(host))
				primary = healthy[int(h.Sum32())%len(healthy)]
			} else {
				idx := g.rrCursor.Add(1) - 1
				primary = healthy[int(idx)%len(healthy)]
			}
		}
	default: // "fallback"
		for _, m := range g.Members {
			if g.health[m].healthy {
				primary = m
				break
			}
		}
	}
	if primary == "" && len(g.Members) > 0 {
		primary = g.Members[0]
	}
	return primary
}

// Candidates returns an ordered list of member tags to attempt for host, placing the sticky/preferred
// healthy member first and remaining healthy members behind it for seamless failover.
func (g *OutboundGroup) Candidates(host string) []string {
	host = strings.ToLower(strings.TrimSpace(host))
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.Type == "selector" {
		if g.selected != "" {
			return []string{g.selected}
		}
		return append([]string(nil), g.Members...)
	}

	primary := g.pickHealthyOrder(host)
	out := make([]string, 0, len(g.Members))
	if primary != "" {
		out = append(out, primary)
	}
	for _, m := range g.Members {
		if m != primary && g.health[m].healthy {
			out = append(out, m)
		}
	}
	return out
}

// PinHost records member as the healthy sticky choice for host.
func (g *OutboundGroup) PinHost(host, member string) {
	if host == "" || g.StickyTTL <= 0 || g.Type == "selector" || g.Type == "load-balance" {
		return
	}
	g.mu.Lock()
	g.sticky[strings.ToLower(strings.TrimSpace(host))] = stickyEntry{
		member:    member,
		expiresAt: time.Now().Add(g.StickyTTL),
	}
	g.mu.Unlock()
}

// Snapshot returns a thread-safe GroupStatus view.
func (g *OutboundGroup) Snapshot() GroupStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	active := g.selected
	if g.Type != "selector" {
		active = g.pickHealthyOrder("")
	}
	members := make([]MemberStatus, 0, len(g.Members))
	for _, m := range g.Members {
		mh := g.health[m]
		members = append(members, MemberStatus{
			Tag:         m,
			Healthy:     mh.healthy,
			LatencyMS:   mh.latencyMS,
			EWMAMS:      math.Round(mh.ewmaMS*10) / 10,
			SuccessRate: math.Round(mh.successRate()*1000) / 1000,
			Score:       mh.smartScore(),
		})
	}
	return GroupStatus{
		Tag:                       g.Tag,
		Type:                      g.Type,
		Active:                    active,
		StickyTTLSec:              int(g.StickyTTL.Seconds()),
		InterruptExistConnections: g.InterruptExistConnections,
		Strategy:                  g.Strategy,
		Members:                   members,
	}
}
