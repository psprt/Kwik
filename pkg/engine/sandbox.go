package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/nlrule"
)

const sandboxAuditCap = 200

// SandboxAuditEvent records one egress decision made by the AI Agent Sandbox proxy.
type SandboxAuditEvent struct {
	Timestamp string `json:"timestamp"`
	Target    string `json:"target"`
	Allowed   bool   `json:"allowed"`
	Reason    string `json:"reason"`
}

// SandboxGrant represents a temporary expiring domain allowlist entry.
type SandboxGrant struct {
	Domain    string `json:"domain"`
	ExpiresAt string `json:"expires_at"`
}

// ApprovalTicket represents a pending human-in-the-loop egress approval request.
type ApprovalTicket struct {
	ID        string `json:"id"`
	Target    string `json:"target"`
	Host      string `json:"host"`
	Reason    string `json:"reason"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
	Decision  string `json:"decision,omitempty"`
}

type pendingApproval struct {
	ticket ApprovalTicket
	ch     chan string
}

// AgentSandbox isolates local AI agents behind a dedicated mixed proxy enforcing
// private/metadata IP blocking, optional static & temporary domain allowlists,
// HITL real-time approval queue, and rate limits.
type AgentSandbox struct {
	cfg     *config.AgentSandboxConfig
	eng     *Engine
	srv     *inbound.MixedServer
	allowed []string

	mu       sync.Mutex
	audit    []SandboxAuditEvent
	grants   map[string]time.Time
	denied   map[string]time.Time
	pending  map[string]*pendingApproval
	nextTick uint64
	reqHist  []time.Time
}

var (
	sandboxCGNAT    = netip.MustParsePrefix("100.64.0.0/10")
	sandboxMetaAli  = netip.MustParseAddr("100.100.100.200")
)

func newAgentSandbox(cfg *config.AgentSandboxConfig, eng *Engine) *AgentSandbox {
	var allowed []string
	seen := make(map[string]bool)
	add := func(d string) {
		d = strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), ".")), ".")
		if d != "" && !seen[d] {
			seen[d] = true
			allowed = append(allowed, d)
		}
	}
	for _, d := range cfg.AllowedDomains {
		add(d)
	}
	for _, p := range cfg.AllowedPresets {
		if doms, ok := nlrule.PresetDomains(p); ok {
			for _, d := range doms {
				add(d)
			}
		}
	}
	return &AgentSandbox{
		cfg:     cfg,
		eng:     eng,
		allowed: allowed,
		grants:  make(map[string]time.Time),
		denied:  make(map[string]time.Time),
		pending: make(map[string]*pendingApproval),
	}
}

func (s *AgentSandbox) hitlTimeout() time.Duration {
	if s.cfg.HITLTimeoutSec > 0 {
		return time.Duration(s.cfg.HITLTimeoutSec) * time.Second
	}
	return 30 * time.Second
}

// PendingApprovals returns all currently waiting HITL approval tickets.
func (s *AgentSandbox) PendingApprovals() []ApprovalTicket {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ApprovalTicket, 0, len(s.pending))
	for _, p := range s.pending {
		out = append(out, p.ticket)
	}
	return out
}

// DecideApproval resolves a pending HITL ticket.
// Valid decisions: "allow_once", "allow_10m", "allow_1h", "deny".
func (s *AgentSandbox) DecideApproval(id, decision string) (ApprovalTicket, error) {
	dec := strings.ToLower(strings.TrimSpace(decision))
	switch dec {
	case "allow_once", "allow_10m", "allow_1h", "deny":
	default:
		return ApprovalTicket{}, fmt.Errorf("invalid decision %q (expected allow_once, allow_10m, allow_1h, or deny)", decision)
	}
	s.mu.Lock()
	pa, ok := s.pending[id]
	if !ok {
		s.mu.Unlock()
		return ApprovalTicket{}, fmt.Errorf("approval ticket %q not found or expired", id)
	}
	delete(s.pending, id)
	t := pa.ticket
	t.Decision = dec
	switch dec {
	case "allow_10m":
		if s.grants == nil {
			s.grants = make(map[string]time.Time)
		}
		s.grants[t.Host] = time.Now().Add(10 * time.Minute)
		delete(s.denied, t.Host)
	case "allow_1h":
		if s.grants == nil {
			s.grants = make(map[string]time.Time)
		}
		s.grants[t.Host] = time.Now().Add(1 * time.Hour)
		delete(s.denied, t.Host)
	case "deny":
		if s.denied == nil {
			s.denied = make(map[string]time.Time)
		}
		s.denied[t.Host] = time.Now().Add(5 * time.Minute)
	}
	s.mu.Unlock()
	select {
	case pa.ch <- dec:
	default:
	}
	if s.eng != nil && s.eng.tracker != nil {
		s.eng.tracker.Publish(TrackerEvent{Type: "sandbox_approval_resolved", Data: t})
	}
	return t, nil
}

func (s *AgentSandbox) awaitApproval(ctx context.Context, target, host, reason string) (bool, string) {
	timeout := s.hitlTimeout()
	now := time.Now()
	s.mu.Lock()
	if exp, ok := s.denied[host]; ok {
		if now.Before(exp) {
			s.mu.Unlock()
			return false, "denied_by_hitl_cache: " + host
		}
		delete(s.denied, host)
	}
	s.nextTick++
	id := fmt.Sprintf("hitl-%d", s.nextTick)
	pa := &pendingApproval{
		ticket: ApprovalTicket{
			ID:        id,
			Target:    target,
			Host:      host,
			Reason:    reason,
			CreatedAt: now.UTC().Format(time.RFC3339),
			ExpiresAt: now.Add(timeout).UTC().Format(time.RFC3339),
		},
		ch: make(chan string, 1),
	}
	if s.pending == nil {
		s.pending = make(map[string]*pendingApproval)
	}
	s.pending[id] = pa
	s.mu.Unlock()

	if s.eng != nil && s.eng.tracker != nil {
		s.eng.tracker.Publish(TrackerEvent{Type: "sandbox_approval_pending", Data: pa.ticket})
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case dec := <-pa.ch:
		if dec == "deny" {
			return false, "denied_by_human: " + host
		}
		return true, "approved_by_human:" + dec
	case <-timer.C:
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return false, "hitl_timeout: " + host
	case <-ctx.Done():
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return false, "hitl_cancelled: " + host
	}
}

// GrantDomain temporarily allows a domain suffix for ttl (defaults to 10m if <= 0).
func (s *AgentSandbox) GrantDomain(domain string, ttl time.Duration) SandboxGrant {
	d := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), ".")), ".")
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	exp := time.Now().Add(ttl)
	s.mu.Lock()
	if s.grants == nil {
		s.grants = make(map[string]time.Time)
	}
	s.grants[d] = exp
	s.mu.Unlock()
	return SandboxGrant{Domain: d, ExpiresAt: exp.UTC().Format(time.RFC3339)}
}

// ActiveGrants returns all non-expired temporary domain grants.
func (s *AgentSandbox) ActiveGrants() []SandboxGrant {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SandboxGrant, 0, len(s.grants))
	for d, exp := range s.grants {
		if now.After(exp) {
			delete(s.grants, d)
			continue
		}
		out = append(out, SandboxGrant{Domain: d, ExpiresAt: exp.UTC().Format(time.RFC3339)})
	}
	return out
}

func (s *AgentSandbox) allowByRateLimitLocked(now time.Time) bool {
	limit := s.cfg.MaxReqPerMin
	if limit <= 0 {
		return true
	}
	cutoff := now.Add(-time.Minute)
	kept := s.reqHist[:0]
	for _, ts := range s.reqHist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	s.reqHist = kept
	if len(s.reqHist) >= limit {
		return false
	}
	s.reqHist = append(s.reqHist, now)
	return true
}

func (s *AgentSandbox) Start() (string, error) {
	listen := s.cfg.Listen
	if listen == "" {
		listen = "127.0.0.1:10815"
	}
	srv := inbound.NewMixedServer(listen, s.dialTCP, nil)
	addr, err := srv.Listen()
	if err != nil {
		return "", err
	}
	s.srv = srv
	return addr, nil
}

func (s *AgentSandbox) Close() error {
	if s.srv != nil {
		return s.srv.Close()
	}
	return nil
}

func (s *AgentSandbox) record(target string, allowed bool, reason string) {
	ev := SandboxAuditEvent{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Target:    target,
		Allowed:   allowed,
		Reason:    reason,
	}
	s.mu.Lock()
	if len(s.audit) >= sandboxAuditCap {
		copy(s.audit, s.audit[1:])
		s.audit[len(s.audit)-1] = ev
	} else {
		s.audit = append(s.audit, ev)
	}
	s.mu.Unlock()
}

// Audit returns up to the most recent limit audit events (newest last).
func (s *AgentSandbox) Audit(limit int) []SandboxAuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.audit) == 0 {
		return nil
	}
	if limit <= 0 || limit > len(s.audit) {
		limit = len(s.audit)
	}
	start := len(s.audit) - limit
	out := make([]SandboxAuditEvent, limit)
	copy(out, s.audit[start:])
	return out
}

func (s *AgentSandbox) CheckTarget(ctx context.Context, target string) (bool, string) {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		host = target
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false, "empty host"
	}

	if s.cfg.ShouldBlockPrivate() {
		if addr, err := netip.ParseAddr(host); err == nil {
			if isPrivateOrMetadataIP(addr) {
				return false, fmt.Sprintf("private/metadata IP blocked: %s", addr)
			}
		} else if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
			return false, "local hostname blocked"
		}
	}

	s.mu.Lock()
	if !s.allowByRateLimitLocked(time.Now()) {
		s.mu.Unlock()
		return false, "rate_limited"
	}
	now := time.Now()
	grantOK := false
	for suf, exp := range s.grants {
		if now.After(exp) {
			delete(s.grants, suf)
			continue
		}
		if host == suf || strings.HasSuffix(host, "."+suf) {
			grantOK = true
			break
		}
	}
	s.mu.Unlock()

	if len(s.allowed) > 0 && !grantOK {
		ok := false
		for _, suf := range s.allowed {
			if host == suf || strings.HasSuffix(host, "."+suf) {
				ok = true
				break
			}
		}
		if !ok {
			return false, fmt.Sprintf("domain not in sandbox allowlist: %s", host)
		}
	}

	// Perform DNS rebinding / private IP check only for domains we might dial locally.
	if s.cfg.ShouldBlockPrivate() {
		if _, err := netip.ParseAddr(host); err != nil {
			dCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			ips, lerr := net.DefaultResolver.LookupNetIP(dCtx, "ip", host)
			cancel()
			if lerr == nil {
				for _, ip := range ips {
					if isPrivateOrMetadataIP(ip) {
						return false, fmt.Sprintf("resolved private/metadata IP blocked: %s -> %s", host, ip)
					}
				}
			}
		}
	}

	return true, "allowed"
}

func (s *AgentSandbox) dialTCP(target string) (io.ReadWriteCloser, error) {
	allowed, reason := s.CheckTarget(context.Background(), target)
	if !allowed && s.cfg.HITLEnabled && strings.HasPrefix(reason, "domain not in sandbox allowlist:") {
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			host = target
		}
		host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		// Never allow private/metadata IPs even via HITL approval.
		if s.cfg.ShouldBlockPrivate() {
			if addr, perr := netip.ParseAddr(host); perr == nil && isPrivateOrMetadataIP(addr) {
				s.record(target, false, reason)
				return nil, fmt.Errorf("%w: agent_sandbox denied %s: %s", inbound.ErrForbidden, target, reason)
			}
		}
		allowed, reason = s.awaitApproval(context.Background(), target, host, reason)
		if allowed && s.cfg.ShouldBlockPrivate() {
			if _, perr := netip.ParseAddr(host); perr != nil {
				dCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				ips, lerr := net.DefaultResolver.LookupNetIP(dCtx, "ip", host)
				cancel()
				if lerr == nil {
					for _, ip := range ips {
						if isPrivateOrMetadataIP(ip) {
							allowed = false
							reason = fmt.Sprintf("resolved private/metadata IP blocked: %s -> %s", host, ip)
							break
						}
					}
				}
			}
		}
	}
	s.record(target, allowed, reason)
	if !allowed {
		return nil, fmt.Errorf("%w: agent_sandbox denied %s: %s", inbound.ErrForbidden, target, reason)
	}
	tag := s.cfg.Outbound
	if tag == "" {
		tag = s.eng.cfg.Route.Final
	}
	if tag == "" {
		tag = "direct"
	}
	return s.eng.dialOutboundTag(context.Background(), tag, target)
}

func isPrivateOrMetadataIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() ||
		addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	if addr.Is4() && (sandboxCGNAT.Contains(addr) || addr == sandboxMetaAli) {
		return true
	}
	return false
}
