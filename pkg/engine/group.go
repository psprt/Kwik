package engine

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/psprt/kwik/pkg/config"
)

// MemberStatus reports live health and latency for one outbound group member.
type MemberStatus struct {
	Tag       string `json:"tag"`
	Healthy   bool   `json:"healthy"`
	LatencyMS int64  `json:"latency_ms"`
}

// GroupStatus summarizes an outbound group's state for /health and MCP tools.
type GroupStatus struct {
	Tag          string         `json:"tag"`
	Type         string         `json:"type"` // "selector" | "fallback" | "urltest"
	Active       string         `json:"active"`
	StickyTTLSec int            `json:"sticky_ttl_sec"`
	Members      []MemberStatus `json:"members"`
}

type stickyEntry struct {
	member    string
	expiresAt time.Time
}

type memberHealth struct {
	healthy    bool
	latencyMS  int64
	lastFailed time.Time
}

// OutboundGroup manages selector, fallback, and urltest outbound groups with per-host sticky affinity
// so long-lived AI API / SSE / WebSocket sessions stay pinned to a stable healthy exit IP.
type OutboundGroup struct {
	Tag       string
	Type      string
	Members   []string
	StickyTTL time.Duration
	ProbeURL  string

	mu       sync.Mutex
	selected string
	health   map[string]*memberHealth
	sticky   map[string]stickyEntry
}

func newOutboundGroup(o config.Outbound) *OutboundGroup {
	gType := strings.ToLower(o.Type)
	ttl := time.Duration(o.StickyTTLSec) * time.Second
	if ttl <= 0 && (gType == "urltest" || gType == "fallback") {
		ttl = 600 * time.Second
	}
	sel := o.Default
	if sel == "" && len(o.Outbounds) > 0 {
		sel = o.Outbounds[0]
	}
	health := make(map[string]*memberHealth, len(o.Outbounds))
	for _, m := range o.Outbounds {
		health[m] = &memberHealth{healthy: true}
	}
	probeURL := o.URL
	if probeURL == "" {
		probeURL = "http://cp.cloudflare.com/generate_204"
	}
	return &OutboundGroup{
		Tag:       o.Tag,
		Type:      gType,
		Members:   append([]string(nil), o.Outbounds...),
		StickyTTL: ttl,
		ProbeURL:  probeURL,
		selected:  sel,
		health:    health,
		sticky:    make(map[string]stickyEntry),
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
	} else {
		mh.lastFailed = time.Now()
	}
}

// MarkFailed marks member unhealthy for failover cooling.
func (g *OutboundGroup) MarkFailed(member string) {
	g.RecordProbe(member, false, 0)
}

// Candidates returns an ordered list of member tags to attempt for host, placing the sticky/preferred
// healthy member first and remaining healthy members behind it for seamless failover.
func (g *OutboundGroup) Candidates(host string) []string {
	host = strings.ToLower(strings.TrimSpace(host))
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.Type == "selector" {
		if g.selected != "" {
			return []string{g.selected}
		}
		return append([]string(nil), g.Members...)
	}

	// Allow previously failed members to recover after 30s cooldown.
	for _, m := range g.Members {
		mh := g.health[m]
		if !mh.healthy && !mh.lastFailed.IsZero() && now.Sub(mh.lastFailed) > 30*time.Second {
			mh.healthy = true
		}
	}

	primary := ""
	if host != "" && g.StickyTTL > 0 {
		if ent, ok := g.sticky[host]; ok && now.Before(ent.expiresAt) {
			if mh := g.health[ent.member]; mh != nil && mh.healthy {
				primary = ent.member
			}
		}
	}

	if primary == "" {
		switch g.Type {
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
		default: // "fallback"
			for _, m := range g.Members {
				if g.health[m].healthy {
					primary = m
					break
				}
			}
		}
	}

	if primary == "" && len(g.Members) > 0 {
		primary = g.Members[0]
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

// PinHost records member as the healthy sticky choice for host.
func (g *OutboundGroup) PinHost(host, member string) {
	if host == "" || g.StickyTTL <= 0 || g.Type == "selector" {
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
		for _, m := range g.Members {
			if g.health[m].healthy {
				active = m
				break
			}
		}
		if active == "" && len(g.Members) > 0 {
			active = g.Members[0]
		}
	}
	members := make([]MemberStatus, 0, len(g.Members))
	for _, m := range g.Members {
		mh := g.health[m]
		members = append(members, MemberStatus{
			Tag:       m,
			Healthy:   mh.healthy,
			LatencyMS: mh.latencyMS,
		})
	}
	return GroupStatus{
		Tag:          g.Tag,
		Type:         g.Type,
		Active:       active,
		StickyTTLSec: int(g.StickyTTL.Seconds()),
		Members:      members,
	}
}
