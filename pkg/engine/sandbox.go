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

// AgentSandbox isolates local AI agents (Claude Code, Codex, MCP servers) behind
// a dedicated mixed proxy enforcing private/metadata IP blocking and optional domain allowlists.
type AgentSandbox struct {
	cfg     *config.AgentSandboxConfig
	eng     *Engine
	srv     *inbound.MixedServer
	allowed []string

	mu    sync.Mutex
	audit []SandboxAuditEvent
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
	}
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

	if len(s.allowed) > 0 {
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
	s.record(target, allowed, reason)
	if !allowed {
		return nil, fmt.Errorf("agent_sandbox denied %s: %s", target, reason)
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
