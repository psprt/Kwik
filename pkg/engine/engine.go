package engine

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/dns"
	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/kpp"
	"github.com/psprt/kwik/pkg/ktp"
	"github.com/psprt/kwik/pkg/mcp"
	"github.com/psprt/kwik/pkg/nlrule"
	"github.com/psprt/kwik/pkg/outbound"
	"github.com/psprt/kwik/pkg/router"
	"github.com/psprt/kwik/pkg/ruleset"
	"github.com/psprt/kwik/pkg/transport"
	"github.com/psprt/kwik/pkg/tun"
	"github.com/quic-go/quic-go"
)

type tunnelSession interface {
	OpenTCP(targetAddr string) (io.ReadWriteCloser, error)
	OpenUDP() (inbound.UDPHandler, error)
	Done() <-chan struct{}
	Close() error
}

type tcpMuxAdapter struct {
	ms *kpp.MuxSession
}

func (a *tcpMuxAdapter) OpenTCP(target string) (io.ReadWriteCloser, error) {
	return a.ms.OpenTCP(target)
}

func (a *tcpMuxAdapter) OpenUDP() (inbound.UDPHandler, error) {
	u, err := a.ms.OpenUDP()
	if err != nil {
		return nil, err
	}
	return &udpBridge{u: u}, nil
}

func (a *tcpMuxAdapter) Done() <-chan struct{} { return a.ms.Done() }
func (a *tcpMuxAdapter) Close() error          { return a.ms.Close() }

type quicAdapter struct {
	qs *transport.QUICSession
}

func (a *quicAdapter) OpenTCP(target string) (io.ReadWriteCloser, error) {
	return a.qs.OpenTCP(target)
}

func (a *quicAdapter) OpenUDP() (inbound.UDPHandler, error) {
	u, err := a.qs.OpenUDP()
	if err != nil {
		return nil, err
	}
	return &quicUDPBridge{u: u}, nil
}

func (a *quicAdapter) Done() <-chan struct{} { return a.qs.Done() }
func (a *quicAdapter) Close() error          { return a.qs.Close() }

// Engine runs a Kwik client or server instance with dual-transport support
// (TLS 1.3 / uTLS / REALITY over TCP + QUIC/H3 over UDP with auto fallback),
// pure-Go TUN + Fake-IP DNS, binary .srs rule-sets, embedded Kwikr (KTP/1),
// sticky outbound groups, AI Agent Sandbox, and native MCP control plane.
type Engine struct {
	cfg       *config.Config
	rt        *router.Router
	fakeIP    *dns.FakeIPPool
	dnsSrv    *dns.Server
	mu        sync.Mutex
	closers   []io.Closer
	sessions  map[string]tunnelSession
	outbounds map[string]outbound.Outbound
	groups    map[string]*OutboundGroup
	tunStacks []*tun.Stack
	sandbox   *AgentSandbox
	closed    bool
}

func loadRuleSets(rcs []config.RuleSetConfig) (map[string]*ruleset.RuleSet, error) {
	if len(rcs) == 0 {
		return nil, nil
	}
	sets := make(map[string]*ruleset.RuleSet, len(rcs))
	for _, rc := range rcs {
		var rs *ruleset.RuleSet
		var err error
		switch strings.ToLower(rc.Type) {
		case "remote":
			rs, err = ruleset.LoadRemote(rc.URL, rc.Format, rc.CachePath, 15*time.Second)
		default:
			rs, err = ruleset.LoadFile(rc.Path, rc.Format)
		}
		if err != nil {
			return nil, fmt.Errorf("load rule_set %q: %w", rc.Tag, err)
		}
		sets[rc.Tag] = rs
	}
	return sets, nil
}

func New(cfg *config.Config) (*Engine, error) {
	sets, err := loadRuleSets(cfg.Route.RuleSets)
	if err != nil {
		return nil, err
	}
	rt, err := router.NewWithRuleSets(cfg.Route, sets)
	if err != nil {
		return nil, err
	}

	hasTUN := false
	for _, in := range cfg.Inbounds {
		if in.Type == "tun" {
			hasTUN = true
			break
		}
	}
	var fakePool *dns.FakeIPPool
	var dnsSrv *dns.Server
	if (cfg.DNS != nil && cfg.DNS.FakeIPEnabled) || hasTUN {
		cidr := "198.18.0.0/15"
		upstream := "223.5.5.5:53"
		var directDomains []string
		if cfg.DNS != nil {
			if cfg.DNS.FakeIPCIDR != "" {
				cidr = cfg.DNS.FakeIPCIDR
			}
			if cfg.DNS.Upstream != "" {
				upstream = cfg.DNS.Upstream
			}
			directDomains = cfg.DNS.DirectDomains
		}
		fakePool, err = dns.NewFakeIPPool(cidr)
		if err != nil {
			return nil, err
		}
		dnsSrv, err = dns.NewServer(dns.Options{
			FakeIP:   fakePool,
			Upstream: upstream,
			ShouldFake: func(domain string) bool {
				d := strings.ToLower(strings.TrimSuffix(domain, "."))
				for _, suf := range directDomains {
					bare := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(suf, ".")), ".")
					if d == bare || strings.HasSuffix(d, "."+bare) {
						return false
					}
				}
				tag := rt.MatchMeta(ruleset.MatchMeta{Host: d})
				return tag != "direct" && tag != "block"
			},
		})
		if err != nil {
			return nil, err
		}
	}

	outs := make(map[string]outbound.Outbound)
	groups := make(map[string]*OutboundGroup)
	for _, o := range cfg.Outbounds {
		switch strings.ToLower(o.Type) {
		case "selector", "fallback", "urltest":
			groups[o.Tag] = newOutboundGroup(o)
			continue
		}
		outer := transport.OuterOptions{
			Transport:   o.Transport,
			ServerName:  o.ServerName,
			Fingerprint: o.Fingerprint,
			ALPN:        o.ALPN,
			Insecure:    o.Insecure,
			RealityPub:  o.Reality.PublicKey,
			ShortID:     o.Reality.ShortID,
			WSPath:      o.WSPath,
			WSHost:      o.WSHost,
		}
		if o.Reality.ServerName != "" {
			outer.ServerName = o.Reality.ServerName
		}
		switch o.Type {
		case "ss", "shadowsocks":
			ob, err := outbound.NewShadowsocksOutbound(outbound.ShadowsocksOptions{
				Tag:      o.Tag,
				Server:   o.Server,
				Method:   o.Method,
				Password: o.Password,
				Outer:    outer,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "anytls":
			ob, err := outbound.NewAnyTLSOutbound(outbound.AnyTLSOptions{
				Tag:           o.Tag,
				Server:        o.Server,
				Password:      o.Password,
				PaddingScheme: o.PaddingScheme,
				Outer:         outer,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "tuic":
			ob, err := outbound.NewTUICOutbound(outbound.TUICOptions{
				Tag:          o.Tag,
				Server:       o.Server,
				UUID:         o.UUID,
				Password:     o.Password,
				ServerName:   o.ServerName,
				ALPN:         o.ALPN,
				Insecure:     o.Insecure,
				UDPRelayMode: o.UDPRelayMode,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "hysteria2", "hy2":
			ob, err := outbound.NewHysteria2Outbound(outbound.Hysteria2Options{
				Tag:        o.Tag,
				Server:     o.Server,
				Password:   o.Password,
				ServerName: o.ServerName,
				ALPN:       o.ALPN,
				Insecure:   o.Insecure,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		case "ktp", "ktp-exit":
			ob, err := outbound.NewKTPExitOutbound(outbound.KTPExitOptions{
				Tag:    o.Tag,
				Server: o.Server,
				Token:  o.Password,
				Outer:  outer,
			})
			if err != nil {
				return nil, fmt.Errorf("outbound %q: %w", o.Tag, err)
			}
			outs[o.Tag] = ob
		}
	}
	return &Engine{
		cfg:       cfg,
		rt:        rt,
		fakeIP:    fakePool,
		dnsSrv:    dnsSrv,
		sessions:  make(map[string]tunnelSession),
		outbounds: outs,
		groups:    groups,
	}, nil
}

// Start launches all configured inbounds and optional embedded Kwikr (KTP/1) server.
func (e *Engine) Start() (map[string]string, error) {
	bound := make(map[string]string)
	for _, in := range e.cfg.Inbounds {
		switch in.Type {
		case "kpp":
			addr, err := e.startKPPServer(in)
			if err != nil {
				_ = e.Close()
				return nil, err
			}
			bound[in.Tag] = addr
		case "mixed":
			addr, err := e.startMixedInbound(in)
			if err != nil {
				_ = e.Close()
				return nil, err
			}
			bound[in.Tag] = addr
		case "tun":
			dev, err := tun.OpenTUN(in.InterfaceName, in.MTU)
			if err != nil {
				_ = e.Close()
				return nil, err
			}
			if in.Inet4Address != "" {
				if err := tun.ConfigureInterface(dev.Name(), in.Inet4Address, in.MTU, in.AutoRoute); err != nil {
					_ = dev.Close()
					_ = e.Close()
					return nil, err
				}
			}
			addr, err := e.StartTUNWithDevice(in, dev)
			if err != nil {
				_ = dev.Close()
				_ = e.Close()
				return nil, err
			}
			bound[in.Tag] = addr
		default:
			_ = e.Close()
			return nil, fmt.Errorf("unsupported inbound type %q", in.Type)
		}
	}
	if e.cfg.AgentSandbox != nil && e.cfg.AgentSandbox.Enabled {
		sb := newAgentSandbox(e.cfg.AgentSandbox, e)
		addr, err := sb.Start()
		if err != nil {
			_ = e.Close()
			return nil, fmt.Errorf("agent_sandbox: %w", err)
		}
		e.mu.Lock()
		e.sandbox = sb
		e.closers = append(e.closers, sb)
		e.mu.Unlock()
		log.Printf("[kwik] AI agent sandbox listening on %s (block_private=%v)", addr, e.cfg.AgentSandbox.ShouldBlockPrivate())
		bound["sandbox"] = addr
	}
	if e.cfg.Kwikr != nil && e.cfg.Kwikr.Enabled {
		addr, err := e.startKwikr(e.cfg.Kwikr)
		if err != nil {
			_ = e.Close()
			return nil, err
		}
		bound["kwikr"] = addr
	}
	if e.cfg.APIListen != "" {
		addr, err := e.startControlAPI(e.cfg.APIListen)
		if err != nil {
			_ = e.Close()
			return nil, err
		}
		bound["api"] = addr
	}
	return bound, nil
}

// ProbeResult reports latency, HTTP status, and an optional body snippet from an outbound probe.
type ProbeResult struct {
	OK        bool   `json:"ok"`
	Outbound  string `json:"outbound"`
	URL       string `json:"url"`
	Status    int    `json:"status,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
	Body      string `json:"body,omitempty"`
	Error     string `json:"error,omitempty"`
}

// MatchRoute exposes route evaluation for CLI testing and the control API.
func (e *Engine) MatchRoute(host string, port uint16, network, protocol string) string {
	return e.rt.MatchMeta(ruleset.MatchMeta{
		Host:     host,
		Port:     port,
		Network:  network,
		Protocol: protocol,
	})
}

// ExplainRoute implements mcp.Backend and returns structured routing match details.
func (e *Engine) ExplainRoute(host string, port uint16, network, protocol string) any {
	exp := e.rt.ExplainMeta(ruleset.MatchMeta{
		Host:     host,
		Port:     port,
		Network:  network,
		Protocol: protocol,
	})
	return map[string]any{
		"host":         host,
		"port":         port,
		"network":      network,
		"protocol":     protocol,
		"outbound":     exp.Outbound,
		"matched":      exp.Matched,
		"rule_index":   exp.RuleIndex,
		"rule_summary": exp.RuleSummary,
		"rule_set":     exp.RuleSet,
	}
}

// HealthJSON implements mcp.Backend and returns runtime status, groups, sandbox, and TUN stats.
func (e *Engine) HealthJSON() any {
	ins := make([]string, 0, len(e.cfg.Inbounds))
	for _, in := range e.cfg.Inbounds {
		ins = append(ins, in.Tag)
	}
	outs := make([]string, 0, len(e.cfg.Outbounds))
	for _, o := range e.cfg.Outbounds {
		outs = append(outs, o.Tag)
	}
	groupStats := make([]GroupStatus, 0, len(e.groups))
	for _, g := range e.groups {
		groupStats = append(groupStats, g.Snapshot())
	}
	e.mu.Lock()
	var tunStats []tun.TUNStats
	for _, st := range e.tunStacks {
		tunStats = append(tunStats, st.Stats())
	}
	sbActive := e.sandbox != nil
	e.mu.Unlock()
	return map[string]any{
		"ok":             true,
		"version":        "0.6.0-alpha.1",
		"mode":           e.cfg.Mode,
		"inbounds":       ins,
		"outbounds":      outs,
		"groups":         groupStats,
		"tun_stats":      tunStats,
		"sandbox_active": sbActive,
	}
}

// ProbeJSON implements mcp.Backend.
func (e *Engine) ProbeJSON(ctx context.Context, outbound, probeURL string) any {
	return e.ProbeOutbound(ctx, outbound, probeURL)
}

// SelectOutbound switches the active member of an outbound group.
func (e *Engine) SelectOutbound(groupTag, member string) error {
	g, ok := e.groups[groupTag]
	if !ok {
		return fmt.Errorf("outbound group %q not found", groupTag)
	}
	return g.Select(member)
}

// CompileNLRule implements mcp.Backend.
func (e *Engine) CompileNLRule(intent string) (any, error) {
	return nlrule.Compile(intent)
}

// SandboxAuditJSON implements mcp.Backend.
func (e *Engine) SandboxAuditJSON(limit int) any {
	e.mu.Lock()
	sb := e.sandbox
	e.mu.Unlock()
	if sb == nil {
		return []SandboxAuditEvent{}
	}
	res := sb.Audit(limit)
	if res == nil {
		return []SandboxAuditEvent{}
	}
	return res
}

func (e *Engine) dialOutboundTag(ctx context.Context, tag, target string) (io.ReadWriteCloser, error) {
	return e.dialOutboundTagDepth(ctx, tag, target, 0)
}

func (e *Engine) dialOutboundTagDepth(ctx context.Context, tag, target string, depth int) (io.ReadWriteCloser, error) {
	if depth > 4 {
		return nil, fmt.Errorf("outbound group recursion limit exceeded at %q", tag)
	}
	if g, ok := e.groups[tag]; ok {
		host := target
		if h, _, err := net.SplitHostPort(target); err == nil {
			host = h
		}
		cands := g.Candidates(host)
		var lastErr error
		for _, member := range cands {
			start := time.Now()
			conn, err := e.dialOutboundTagDepth(ctx, member, target, depth+1)
			if err == nil {
				g.RecordProbe(member, true, time.Since(start).Milliseconds())
				g.PinHost(host, member)
				return conn, nil
			}
			g.MarkFailed(member)
			lastErr = err
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("group %q has no healthy members", tag)
		}
		return nil, lastErr
	}
	out, ok := e.findOutbound(tag)
	if !ok {
		if tag == "block" {
			return nil, fmt.Errorf("blocked by rule: %s", target)
		}
		return (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp", target)
	}
	switch out.Type {
	case "block":
		return nil, fmt.Errorf("blocked by outbound %q: %s", out.Tag, target)
	case "direct":
		return (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp", target)
	case "kpp":
		sess, err := e.getOrDialKPP(out)
		if err != nil {
			return nil, err
		}
		return sess.OpenTCP(target)
	case "ss", "shadowsocks", "anytls", "tuic", "hysteria2", "hy2":
		ob, ok := e.outbounds[out.Tag]
		if !ok {
			return nil, fmt.Errorf("outbound %q not initialized", out.Tag)
		}
		return ob.DialTCP(ctx, target)
	default:
		return nil, fmt.Errorf("unsupported outbound type %q", out.Type)
	}
}

// ProbeOutbound performs an end-to-end HTTP(S) GET through the named outbound and measures latency.
func (e *Engine) ProbeOutbound(ctx context.Context, tag, probeURL string) ProbeResult {
	if probeURL == "" {
		probeURL = "http://cp.cloudflare.com/generate_204"
	}
	if tag == "" {
		tag = e.cfg.Route.Final
		if tag == "" {
			for _, o := range e.cfg.Outbounds {
				if o.Type != "direct" && o.Type != "block" {
					tag = o.Tag
					break
				}
			}
		}
	}
	res := ProbeResult{Outbound: tag, URL: probeURL}
	u, err := url.Parse(probeURL)
	if err != nil || u.Host == "" {
		res.Error = fmt.Sprintf("invalid probe url %q", probeURL)
		return res
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		res.Error = "probe url must be http or https"
		return res
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	target := net.JoinHostPort(host, port)
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	start := time.Now()
	raw, err := e.dialOutboundTag(ctx, tag, target)
	if err != nil {
		res.LatencyMS = time.Since(start).Milliseconds()
		res.Error = err.Error()
		return res
	}
	defer raw.Close()

	var rw io.ReadWriter = raw
	if scheme == "https" {
		if nc, ok := raw.(net.Conn); ok {
			tc := tls.Client(nc, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
			_ = tc.SetDeadline(time.Now().Add(8 * time.Second))
			if err := tc.HandshakeContext(ctx); err != nil {
				res.LatencyMS = time.Since(start).Milliseconds()
				res.Error = "tls handshake: " + err.Error()
				return res
			}
			rw = tc
		}
	}
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: kwik-probe/0.4\r\nConnection: close\r\n\r\n", path, u.Host)
	if _, err := io.WriteString(rw, req); err != nil {
		res.LatencyMS = time.Since(start).Milliseconds()
		res.Error = err.Error()
		return res
	}
	data, err := io.ReadAll(io.LimitReader(rw, 16384))
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil && len(data) == 0 {
		res.Error = err.Error()
		return res
	}
	rawStr := string(data)
	head, body, hasBody := strings.Cut(rawStr, "\r\n\r\n")
	if !hasBody {
		head = rawStr
	}
	if nl := strings.IndexByte(head, '\n'); nl >= 0 {
		head = head[:nl]
	}
	parts := strings.Fields(head)
	if len(parts) >= 2 {
		if code, cerr := strconv.Atoi(parts[1]); cerr == nil {
			res.Status = code
		}
	}
	res.Body = strings.TrimSpace(body)
	if len(res.Body) > 256 {
		res.Body = res.Body[:256]
	}
	res.OK = res.Status >= 200 && res.Status < 400
	if !res.OK && res.Error == "" {
		res.Error = fmt.Sprintf("unexpected HTTP status line: %q", strings.TrimSpace(head))
	}
	return res
}

type apiServerCloser struct {
	srv *http.Server
}

func (a apiServerCloser) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return a.srv.Shutdown(ctx)
}

func (e *Engine) startControlAPI(listen string) (string, error) {
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return "", fmt.Errorf("api listen %s: %w", listen, err)
	}
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, e.HealthJSON())
	})
	mux.HandleFunc("/match", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		host := strings.TrimSpace(q.Get("host"))
		var port uint16
		if p, perr := strconv.Atoi(q.Get("port")); perr == nil && p > 0 && p <= 65535 {
			port = uint16(p)
		}
		netw := q.Get("net")
		if netw == "" {
			netw = "tcp"
		}
		proto := q.Get("proto")
		writeJSON(w, http.StatusOK, e.ExplainRoute(host, port, netw, proto))
	})
	mux.HandleFunc("/explain", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		host := strings.TrimSpace(q.Get("host"))
		var port uint16
		if p, perr := strconv.Atoi(q.Get("port")); perr == nil && p > 0 && p <= 65535 {
			port = uint16(p)
		}
		netw := q.Get("net")
		if netw == "" {
			netw = "tcp"
		}
		proto := q.Get("proto")
		writeJSON(w, http.StatusOK, e.ExplainRoute(host, port, netw, proto))
	})
	mux.HandleFunc("/select", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		var req struct {
			Group    string `json:"group"`
			Outbound string `json:"outbound"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		if err := e.SelectOutbound(req.Group, req.Outbound); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "group": req.Group, "outbound": req.Outbound})
	})
	mux.HandleFunc("/nl-rule", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST required"})
			return
		}
		var req struct {
			Intent string `json:"intent"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
			return
		}
		res, err := nlrule.Compile(req.Intent)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("/sandbox/audit", func(w http.ResponseWriter, r *http.Request) {
		limit := 50
		if lStr := r.URL.Query().Get("limit"); lStr != "" {
			if v, err := strconv.Atoi(lStr); err == nil && v > 0 {
				limit = v
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "events": e.SandboxAuditJSON(limit)})
	})
	mux.HandleFunc("/mcp", mcp.NewServer(e).ServeHTTP)
	mux.HandleFunc("/probe", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		res := e.ProbeOutbound(ctx, q.Get("outbound"), q.Get("url"))
		code := http.StatusOK
		if !res.OK {
			code = http.StatusBadGateway
		}
		writeJSON(w, code, res)
	})
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	e.mu.Lock()
	e.closers = append(e.closers, apiServerCloser{srv: srv})
	e.mu.Unlock()
	log.Printf("[kwik] control API listening on http://%s", ln.Addr().String())
	return "http://" + ln.Addr().String(), nil
}

// FakeIP returns the Engine's Fake-IP pool (if enabled or TUN is configured).
func (e *Engine) FakeIP() *dns.FakeIPPool { return e.fakeIP }

// StartTUNWithDevice attaches a pure-Go userspace TUN stack to dev (real or PipeDevice).
func (e *Engine) StartTUNWithDevice(in config.Inbound, dev tun.PacketDevice) (string, error) {
	if e.fakeIP == nil {
		pool, err := dns.NewFakeIPPool("198.18.0.0/15")
		if err != nil {
			return "", err
		}
		srv, err := dns.NewServer(dns.Options{
			FakeIP: pool,
			ShouldFake: func(d string) bool {
				tag := e.rt.MatchMeta(ruleset.MatchMeta{Host: d})
				return tag != "direct" && tag != "block"
			},
		})
		if err != nil {
			return "", err
		}
		e.fakeIP = pool
		e.dnsSrv = srv
	}
	st := tun.NewStack(tun.StackOptions{
		Device:  dev,
		DNS:     e.dnsSrv,
		FakeIP:  e.fakeIP,
		Sniff:   in.Sniff,
		DialTCP: e.dialTCPMeta,
		OpenUDP: e.openUDP,
	})
	st.Start()
	e.mu.Lock()
	e.tunStacks = append(e.tunStacks, st)
	e.closers = append(e.closers, st)
	e.mu.Unlock()
	log.Printf("[kwik] tun inbound %q attached to %s (mtu=%d sniff=%v)", in.Tag, dev.Name(), dev.MTU(), in.Sniff)
	return "tun://" + dev.Name(), nil
}

func (e *Engine) startKwikr(kc *config.KwikrConfig) (string, error) {
	kcfg := ktp.DefaultConfig()
	if kc.Listen != "" {
		kcfg.Listen = kc.Listen
	}
	kcfg.AuthToken = kc.AuthToken
	kcfg.AllowLoopbackTCP = kc.AllowLoopbackTCP
	kcfg.RouteViaKwik = kc.RouteViaKwik
	if len(kc.AllowedTCPCIDRs) > 0 {
		kcfg.AllowedTCPCIDRs = kc.AllowedTCPCIDRs
	}
	kcfg.EdgePeer.Enabled = true
	if kc.Name != "" {
		kcfg.EdgePeer.Name = kc.Name
	}
	if kc.DeviceID != "" {
		kcfg.EdgePeer.DeviceID = kc.DeviceID
	}
	kcfg.EdgePeer.JoinLAN = kc.JoinLAN
	kcfg.EdgePeer.Spaces = kc.Spaces
	kcfg.EdgePeer.DriveDir = kc.DriveDir
	if kc.DriveName != "" {
		kcfg.EdgePeer.DriveName = kc.DriveName
	}
	kcfg.EdgePeer.DriveWritable = kc.DriveWritable
	kcfg.EdgePeer.InboxDir = kc.InboxDir
	kcfg.EdgePeer.AutoAcceptInbox = kc.AutoAcceptInbox
	if kc.ExitNode != nil {
		kcfg.ExitNode = ktp.ExitNodeConfig{
			Enabled:        kc.ExitNode.Enabled,
			AllowLAN:       kc.ExitNode.AllowLAN,
			AllowLoopback:  kc.ExitNode.AllowLoopback,
			AllowedCIDRs:   kc.ExitNode.AllowedCIDRs,
			MaxStreams:     kc.ExitNode.MaxStreams,
			IdleTimeoutSec: kc.ExitNode.IdleTimeoutSec,
		}
	}
	for _, g := range kc.Grants {
		kcfg.Grants = append(kcfg.Grants, ktp.Grant{
			ID:           g.ID,
			Secret:       g.Secret,
			Scopes:       g.Scopes,
			AllowedCIDRs: g.AllowedCIDRs,
			AllowedPorts: g.AllowedPorts,
			ExpiresAt:    g.ExpiresAt,
		})
	}
	for _, f := range kc.Funnels {
		kcfg.Funnels = append(kcfg.Funnels, ktp.FunnelRule{
			Name:        f.Name,
			Target:      f.Target,
			RequireAuth: f.RequireAuth,
			StripPrefix: f.StripPrefix,
		})
	}
	for _, st := range kc.SSHTargets {
		kcfg.SSHTargets = append(kcfg.SSHTargets, ktp.SSHTarget{
			Name: st.Name,
			Addr: st.Addr,
		})
	}
	for _, wh := range kc.WOLHosts {
		kcfg.WOLHosts = append(kcfg.WOLHosts, ktp.WOLHost{
			Name:      wh.Name,
			MAC:       wh.MAC,
			Broadcast: wh.Broadcast,
			Port:      wh.Port,
			IP:        wh.IP,
		})
	}
	var opts []ktp.Option
	if kc.RouteViaKwik {
		opts = append(opts, ktp.WithDialTCP(func(_ context.Context, addr string) (io.ReadWriteCloser, error) {
			return e.dialTCPTarget(addr)
		}))
	}
	srv, err := ktp.NewServer(kcfg, opts...)
	if err != nil {
		return "", fmt.Errorf("kwikr init: %w", err)
	}
	addr, err := srv.Start()
	if err != nil {
		_ = srv.Close()
		return "", fmt.Errorf("kwikr listen: %w", err)
	}
	e.mu.Lock()
	e.closers = append(e.closers, srv)
	e.mu.Unlock()
	log.Printf("[kwik] embedded kwikr (KTP/1) listening on http://%s (node=%q)", addr, kcfg.EdgePeer.Name)
	return "http://" + addr, nil
}

func (e *Engine) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	closers := e.closers
	sessions := make([]tunnelSession, 0, len(e.sessions))
	for _, s := range e.sessions {
		sessions = append(sessions, s)
	}
	e.sessions = make(map[string]tunnelSession)
	outs := make([]outbound.Outbound, 0, len(e.outbounds))
	for _, ob := range e.outbounds {
		outs = append(outs, ob)
	}
	e.outbounds = make(map[string]outbound.Outbound)
	e.mu.Unlock()

	for _, ob := range outs {
		_ = ob.Close()
	}
	for _, s := range sessions {
		_ = s.Close()
	}
	for _, c := range closers {
		_ = c.Close()
	}
	return nil
}

func loadServerCert(in config.Inbound) (tls.Certificate, error) {
	if in.TLSCert != "" && in.TLSKey != "" {
		return tls.LoadX509KeyPair(in.TLSCert, in.TLSKey)
	}
	cn := "kwik.local"
	if len(in.Reality.ServerNames) > 0 {
		cn = in.Reality.ServerNames[0]
	}
	return transport.GenerateEphemeralCert(cn)
}

func (e *Engine) startKPPServer(in config.Inbound) (string, error) {
	psk, err := kpp.ParsePSK(in.PSK)
	if err != nil {
		return "", fmt.Errorf("inbound %q: %w", in.Tag, err)
	}
	cert, err := loadServerCert(in)
	if err != nil {
		return "", fmt.Errorf("inbound %q: load cert: %w", in.Tag, err)
	}
	replay := kpp.NewReplayCache(2 * kpp.ReplayWindow)
	mode := in.Transport
	if mode == "" {
		mode = "tls"
	}

	var boundAddr string

	// Start TCP listener (TLS / REALITY / DUAL)
	if mode == "tls" || mode == "reality" || mode == "dual" {
		if in.Reality.Enabled || mode == "reality" {
			privBytes, err := hex.DecodeString(in.Reality.PrivateKey)
			if err != nil || len(privBytes) != 32 {
				return "", fmt.Errorf("inbound %q: invalid reality.private_key", in.Tag)
			}
			dest := in.Reality.Dest
			if dest == "" {
				dest = in.Fallback
			}
			allowedSIDs := transport.ParseShortIDs(in.Reality.ShortIDs)
			ln, err := net.Listen("tcp", in.Listen)
			if err != nil {
				return "", err
			}
			boundAddr = ln.Addr().String()
			e.mu.Lock()
			e.closers = append(e.closers, ln)
			e.mu.Unlock()
			go func() {
				for {
					raw, err := ln.Accept()
					if err != nil {
						if e.isClosed() {
							return
						}
						continue
					}
					go func(c net.Conn) {
						tlsConn, ok, err := transport.RealityAccept(c, privBytes, allowedSIDs, replay, cert, dest)
						if !ok || err != nil {
							return
						}
						e.handleKPPClient(tlsConn, psk, replay, dest)
					}(raw)
				}
			}()
		} else {
			tlsCfg := &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS13,
				NextProtos:   []string{"h2", "http/1.1"},
			}
			ln, err := tls.Listen("tcp", in.Listen, tlsCfg)
			if err != nil {
				return "", err
			}
			boundAddr = ln.Addr().String()
			e.mu.Lock()
			e.closers = append(e.closers, ln)
			e.mu.Unlock()
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						if e.isClosed() {
							return
						}
						continue
					}
					go e.handleKPPClient(conn, psk, replay, in.Fallback)
				}
			}()
		}
	}

	// Start UDP QUIC/H3 listener (QUIC / DUAL)
	if mode == "quic" || mode == "dual" {
		qAddr := in.Listen
		if boundAddr != "" {
			qAddr = boundAddr
		}
		qLn, err := transport.ListenQUIC(qAddr, cert, []string{"h3"})
		if err != nil {
			return "", fmt.Errorf("inbound %q: quic listen %s: %w", in.Tag, qAddr, err)
		}
		if boundAddr == "" {
			boundAddr = qLn.Addr().String()
		}
		e.mu.Lock()
		e.closers = append(e.closers, qLn)
		e.mu.Unlock()
		go func() {
			for {
				qConn, err := qLn.Accept(context.Background())
				if err != nil {
					if e.isClosed() {
						return
					}
					continue
				}
				go e.handleQUICClient(qConn, psk, replay)
			}
		}()
	}

	return boundAddr, nil
}

func (e *Engine) isClosed() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closed
}

func (e *Engine) handleQUICClient(qConn quic.Connection, psk []byte, replay *kpp.ReplayCache) {
	qs, err := transport.AcceptQUICSession(context.Background(), qConn, psk, replay)
	if err != nil {
		return
	}
	qs.OnOpenTCP = func(target string, st io.ReadWriteCloser) {
		e.dialTargetTCP(target, st)
	}
	qs.OnOpenUDP = func(u *transport.QUICUDPSession) {
		defer u.Close()
		pc, err := net.ListenPacket("udp", ":0")
		if err != nil {
			return
		}
		defer pc.Close()
		go func() {
			buf := make([]byte, 65535)
			for {
				n, rAddr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				if err := u.SendTo(rAddr.String(), buf[:n]); err != nil {
					return
				}
			}
		}()
		for {
			pkt, err := u.RecvFrom()
			if err != nil {
				return
			}
			ua, err := net.ResolveUDPAddr("udp", pkt.Addr)
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(pkt.Data, ua)
		}
	}
	qs.Serve()
}

func (e *Engine) dialTargetTCP(target string, st io.ReadWriteCloser) {
	defer st.Close()
	if e.cfg.Route.Final != "" || len(e.cfg.Route.Rules) > 0 {
		if e.rt.Match(target) == "block" {
			return
		}
	}
	up, err := net.DialTimeout("tcp", target, 8*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	pipeBidirectional(st, up)
}

func (e *Engine) handleKPPClient(conn net.Conn, psk []byte, replay *kpp.ReplayCache, fallback string) {
	if tc, ok := conn.(*tls.Conn); ok {
		_ = tc.SetDeadline(time.Now().Add(8 * time.Second))
		if err := tc.Handshake(); err != nil {
			_ = conn.Close()
			return
		}
		_ = tc.SetDeadline(time.Time{})
	}
	peek, keys, err := kpp.ServerHandshake(conn, psk, replay)
	if err != nil {
		if errors.Is(err, kpp.ErrFallback) {
			kpp.SpliceFallback(peek, fallback)
			return
		}
		_ = conn.Close()
		return
	}

	ms := kpp.NewMuxSession(peek, keys, false)
	ms.OnOpenTCP = func(_ uint32, target string, st *kpp.MuxStream) {
		e.dialTargetTCP(target, st)
	}
	ms.OnOpenUDP = func(_ uint32, u *kpp.MuxUDPSession) {
		defer u.Close()
		pc, err := net.ListenPacket("udp", ":0")
		if err != nil {
			return
		}
		defer pc.Close()
		go func() {
			buf := make([]byte, 65535)
			for {
				n, rAddr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				if err := u.SendTo(rAddr.String(), buf[:n]); err != nil {
					return
				}
			}
		}()
		for {
			pkt, err := u.RecvFrom()
			if err != nil {
				return
			}
			ua, err := net.ResolveUDPAddr("udp", pkt.Addr)
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(pkt.Data, ua)
		}
	}
	ms.Start()
	<-ms.Done()
}

func (e *Engine) findOutbound(tag string) (config.Outbound, bool) {
	for _, o := range e.cfg.Outbounds {
		if o.Tag == tag {
			return o, true
		}
	}
	return config.Outbound{}, false
}

func (e *Engine) getOrDialKPP(out config.Outbound) (tunnelSession, error) {
	e.mu.Lock()
	if existing, ok := e.sessions[out.Tag]; ok {
		select {
		case <-existing.Done():
			delete(e.sessions, out.Tag)
		default:
			e.mu.Unlock()
			return existing, nil
		}
	}
	e.mu.Unlock()

	psk, err := kpp.ParsePSK(out.PSK)
	if err != nil {
		return nil, err
	}
	mode := out.Transport
	if mode == "" {
		if out.Reality.Enabled {
			mode = "reality"
		} else {
			mode = "tls"
		}
	}

	var sess tunnelSession
	if mode == "quic" || mode == "auto" {
		qs, qErr := transport.DialQUICSession(context.Background(), out.Server, psk, transport.QUICOptions{
			ServerName: out.ServerName,
			ALPN:       out.ALPN,
			Insecure:   out.Insecure,
			Timeout:    2 * time.Second,
		})
		if qErr == nil {
			sess = &quicAdapter{qs: qs}
		} else if mode == "quic" {
			return nil, qErr
		}
		// mode == "auto" falls through cleanly to uTLS/REALITY TCP!
	}

	if sess == nil {
		sni := out.ServerName
		if out.Reality.ServerName != "" {
			sni = out.Reality.ServerName
		}
		var conn net.Conn
		if out.Fingerprint != "" && out.Fingerprint != "go" || out.Reality.Enabled || mode == "reality" {
			conn, err = transport.DialUTLS(context.Background(), out.Server, transport.UTLSOptions{
				ServerName:  sni,
				Fingerprint: out.Fingerprint,
				ALPN:        out.ALPN,
				Insecure:    out.Insecure,
				RealityPub:  out.Reality.PublicKey,
				ShortID:     out.Reality.ShortID,
			})
		} else {
			if sni == "" {
				if h, _, serr := net.SplitHostPort(out.Server); serr == nil {
					sni = h
				}
			}
			conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 8 * time.Second}, "tcp", out.Server, &tls.Config{
				ServerName:         sni,
				InsecureSkipVerify: out.Insecure,
				MinVersion:         tls.VersionTLS13,
				NextProtos:         []string{"h2", "http/1.1"},
			})
		}
		if err != nil {
			return nil, err
		}
		keys, err := kpp.ClientHandshake(conn, psk)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		ms := kpp.NewMuxSession(conn, keys, true)
		ms.Start()
		sess = &tcpMuxAdapter{ms: ms}
	}

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		_ = sess.Close()
		return nil, errors.New("engine closed")
	}
	e.sessions[out.Tag] = sess
	e.mu.Unlock()
	return sess, nil
}

func (e *Engine) dialTCPTarget(target string) (io.ReadWriteCloser, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		host = target
	}
	var port uint16
	if portStr != "" {
		_, _ = fmt.Sscanf(portStr, "%d", &port)
	}
	return e.dialTCPMeta(ruleset.MatchMeta{Host: host, Port: port, Network: "tcp"})
}

func (e *Engine) dialTCPMeta(meta ruleset.MatchMeta) (io.ReadWriteCloser, error) {
	if meta.Network == "" {
		meta.Network = "tcp"
	}
	target := meta.Host
	if meta.Port > 0 {
		target = net.JoinHostPort(meta.Host, fmt.Sprintf("%d", meta.Port))
	}
	tag := e.rt.MatchMeta(meta)
	return e.dialOutboundTag(context.Background(), tag, target)
}

func (e *Engine) openUDP() (inbound.UDPHandler, error) {
	tag := e.cfg.Route.Final
	out, ok := e.findOutbound(tag)
	if !ok || out.Type == "direct" || out.Type == "block" {
		if g, gok := e.groups[tag]; gok {
			for _, m := range g.Candidates("") {
				if cand, cok := e.findOutbound(m); cok && cand.Type != "direct" && cand.Type != "block" && cand.Type != "selector" && cand.Type != "fallback" && cand.Type != "urltest" {
					out = cand
					ok = true
					break
				}
			}
		}
	}
	if !ok || out.Type == "direct" || out.Type == "block" {
		for _, cand := range e.cfg.Outbounds {
			if cand.Type != "direct" && cand.Type != "block" && cand.Type != "selector" && cand.Type != "fallback" && cand.Type != "urltest" {
				out = cand
				ok = true
				break
			}
		}
	}
	if !ok {
		return nil, errors.New("no proxy outbound configured for UDP relay")
	}
	if out.Type == "kpp" {
		sess, err := e.getOrDialKPP(out)
		if err != nil {
			return nil, err
		}
		return sess.OpenUDP()
	}
	ob, ok := e.outbounds[out.Tag]
	if !ok {
		return nil, fmt.Errorf("outbound %q not initialized for UDP", out.Tag)
	}
	return ob.OpenUDP(context.Background())
}

func (e *Engine) startMixedInbound(in config.Inbound) (string, error) {
	srv := inbound.NewMixedServer(in.Listen, e.dialTCPTarget, e.openUDP)
	addr, err := srv.Listen()
	if err != nil {
		return "", err
	}
	e.mu.Lock()
	e.closers = append(e.closers, srv)
	e.mu.Unlock()
	log.Printf("[kwik] mixed inbound %q listening on %s", in.Tag, addr)
	return addr, nil
}

type udpBridge struct{ u *kpp.MuxUDPSession }

func (b *udpBridge) SendTo(addr string, data []byte) error { return b.u.SendTo(addr, data) }
func (b *udpBridge) RecvFrom() (string, []byte, error) {
	pkt, err := b.u.RecvFrom()
	if err != nil {
		return "", nil, err
	}
	return pkt.Addr, pkt.Data, nil
}
func (b *udpBridge) Close() error { return b.u.Close() }

type quicUDPBridge struct{ u *transport.QUICUDPSession }

func (b *quicUDPBridge) SendTo(addr string, data []byte) error { return b.u.SendTo(addr, data) }
func (b *quicUDPBridge) RecvFrom() (string, []byte, error) {
	pkt, err := b.u.RecvFrom()
	if err != nil {
		return "", nil, err
	}
	return pkt.Addr, pkt.Data, nil
}
func (b *quicUDPBridge) Close() error { return b.u.Close() }

func pipeBidirectional(a, b io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if tc, ok := b.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		_ = a.Close()
	}()
	wg.Wait()
}
