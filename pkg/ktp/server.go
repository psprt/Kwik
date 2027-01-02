package ktp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	embeddedVersion = "1.0.0-beta.2-kwik"
	ktpAppVer       = "1.0.0-beta.2"
)

// Server embeds Kwikr's KTP/1 signaling/relay Hub, headless E2EE EdgePeer,
// Wake-on-LAN API, and SSRF-hardened /tcp WebSocket bridge inside Kwik.
type Server struct {
	cfg        *Config
	hub        *Hub
	edgePeer   *EdgePeer
	dialTCP    func(ctx context.Context, addr string) (io.ReadWriteCloser, error)
	httpServer        *http.Server
	ln                net.Listener
	startedAt         time.Time
	activeExitStreams atomic.Int64
	directUpgraded    atomic.Int64
	funnels           map[string]*FunnelRule
	sshTargets        map[string]string
	mcpHandler        http.Handler
}

// Option customizes an embedded KTP/1 Server.
type Option func(*Server)

// WithMCPHandler mounts an authenticated MCP JSON-RPC 2.0 handler at /ktp-mcp.
func WithMCPHandler(h http.Handler) Option {
	return func(s *Server) { s.mcpHandler = h }
}

// SetMCPHandler installs or replaces the /ktp-mcp handler at runtime.
func (s *Server) SetMCPHandler(h http.Handler) {
	if s != nil {
		s.mcpHandler = h
	}
}

// WithDialTCP routes /tcp WebSocket gateway connections through a custom dialer
// (for example, Kwik's router/proxy pipeline) when RouteViaKwik is enabled.
func WithDialTCP(fn func(ctx context.Context, addr string) (io.ReadWriteCloser, error)) Option {
	return func(s *Server) { s.dialTCP = fn }
}

// NewServer constructs an embedded KTP/1 server without binding its listener.
func NewServer(cfg *Config, opts ...Option) (*Server, error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	hub := NewHub(cfg)
	var ep *EdgePeer
	if cfg.EdgePeer.Enabled {
		var err error
		ep, err = NewEdgePeer(cfg, hub)
		if err != nil {
			return nil, err
		}
		hub.AttachEdgePeer(ep)
	}
	s := &Server{
		cfg:        cfg,
		hub:        hub,
		edgePeer:   ep,
		startedAt:  time.Now(),
		funnels:    make(map[string]*FunnelRule, len(cfg.Funnels)),
		sshTargets: make(map[string]string, len(cfg.SSHTargets)),
	}
	for i := range cfg.Funnels {
		s.funnels[cfg.Funnels[i].Name] = &cfg.Funnels[i]
	}
	for _, st := range cfg.SSHTargets {
		s.sshTargets[st.Name] = st.Addr
	}
	for _, opt := range opts {
		opt(s)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/grants", s.handleGrants)
	mux.HandleFunc("/api/wol", s.handleWOL)
	mux.HandleFunc("/ws", hub.HandleWS)
	mux.HandleFunc("/tcp", s.handleTCP)
	mux.HandleFunc(ExitPath, s.handleExitNode)
	mux.HandleFunc(ExitInfoPath, s.handleExitInfo)
	mux.HandleFunc(FunnelPrefix, s.handleFunnel)
	mux.HandleFunc(SSHPath, s.handleSSH)
	mux.HandleFunc("/ktp-mcp", s.handleMCP)

	s.httpServer = &http.Server{
		Addr:              cfg.Listen,
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
	}
	return s, nil
}

// Handler returns the HTTP handler (useful for httptest).
func (s *Server) Handler() http.Handler { return s.httpServer.Handler }

// Hub returns the underlying KTP/1 Hub.
func (s *Server) Hub() *Hub { return s.hub }

// Start binds cfg.Listen and serves HTTP/WS requests in the background.
func (s *Server) Start() (string, error) {
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return "", err
	}
	s.ln = ln
	go func() {
		if err := s.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			// Stopped cleanly or fatal listener error.
		}
	}()
	return ln.Addr().String(), nil
}

// Close shuts down the HTTP server, disconnects WebSocket peers, and cleans temp files.
func (s *Server) Close() error {
	s.hub.CloseAll()
	if s.edgePeer != nil {
		s.edgePeer.Cleanup()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return s.httpServer.Shutdown(ctx)
}

func (s *Server) checkAuth(r *http.Request) bool {
	_, ok := s.authorize(r, "")
	return ok
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	rooms, peers := s.hub.Stats()
	wolNames := make([]string, 0, len(s.cfg.WOLHosts))
	for _, h := range s.cfg.WOLHosts {
		wolNames = append(wolNames, h.Name)
	}
	funnelNames := make([]string, 0, len(s.funnels))
	for name := range s.funnels {
		funnelNames = append(funnelNames, name)
	}
	sshNames := make([]string, 0, len(s.sshTargets))
	for name := range s.sshTargets {
		sshNames = append(sshNames, name)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"protocol":     "KTP/1",
		"embedded":     true,
		"edge":         true,
		"version":      ktpAppVer,
		"edgeVersion":  embeddedVersion,
		"nodeName":     s.cfg.EdgePeer.Name,
		"uptimeSec":    int64(time.Since(s.startedAt).Seconds()),
		"authRequired": s.cfg.AuthToken != "" || len(s.cfg.Grants) > 0,
		"rooms":        rooms,
		"peers":        peers,
		"wolHosts":     wolNames,
		"funnels":      funnelNames,
		"sshTargets":     sshNames,
		"directUpgraded": s.directUpgraded.Load(),
		"capabilities": map[string]bool{
			"tcp":          true,
			"lanTcp":       true,
			"routeViaKwik": s.cfg.RouteViaKwik && s.dialTCP != nil,
			"wol":          true,
			"exitNode":     s.cfg.ExitNode.Enabled,
			"exitUdp":      s.cfg.ExitNode.Enabled,
			"directUdp":    s.cfg.ExitNode.DirectEnabled,
			"grants":       len(s.cfg.Grants) > 0,
			"funnel":       len(s.funnels) > 0,
			"ssh":          len(s.sshTargets) > 0,
			"drive":        s.cfg.EdgePeer.Enabled && s.cfg.EdgePeer.DriveDir != "",
			"inbox":        s.cfg.EdgePeer.Enabled && s.cfg.EdgePeer.InboxDir != "",
			"mcp":          s.mcpHandler != nil,
		},
	})
}

// MaskedGrants returns safe, secret-free grant metadata for health/control APIs.
func (s *Server) MaskedGrants() []map[string]any {
	now := time.Now()
	out := make([]map[string]any, 0, len(s.cfg.Grants))
	for i := range s.cfg.Grants {
		g := &s.cfg.Grants[i]
		out = append(out, map[string]any{
			"id":           g.ID,
			"scopes":       g.Scopes,
			"allowedCidrs": g.AllowedCIDRs,
			"allowedPorts": g.AllowedPorts,
			"expiresAt":    g.ExpiresAt,
			"expired":      g.Expired(now),
		})
	}
	return out
}

// StatusSnapshot returns a combined secret-free status map suitable for control boards.
func (s *Server) StatusSnapshot() map[string]any {
	rooms, peers := s.hub.Stats()
	wolNames := make([]string, 0, len(s.cfg.WOLHosts))
	for _, h := range s.cfg.WOLHosts {
		wolNames = append(wolNames, h.Name)
	}
	funnels := make([]map[string]any, 0, len(s.funnels))
	for _, f := range s.funnels {
		funnels = append(funnels, map[string]any{
			"name":        f.Name,
			"requireAuth": f.RequireAuth == nil || *f.RequireAuth,
			"path":        FunnelPrefix + f.Name + "/",
		})
	}
	sshNames := make([]string, 0, len(s.sshTargets))
	for name := range s.sshTargets {
		sshNames = append(sshNames, name)
	}
	return map[string]any{
		"ok":             true,
		"protocol":       "KTP/1",
		"listen":         s.cfg.Listen,
		"nodeName":       s.cfg.EdgePeer.Name,
		"uptimeSec":      int64(time.Since(s.startedAt).Seconds()),
		"rooms":          rooms,
		"peers":          peers,
		"wolHosts":       wolNames,
		"funnels":        funnels,
		"sshTargets":     sshNames,
		"grants":         s.MaskedGrants(),
		"activeStreams":  s.activeExitStreams.Load(),
		"directUpgraded": s.directUpgraded.Load(),
		"capabilities": map[string]bool{
			"tcp":          true,
			"lanTcp":       true,
			"routeViaKwik": s.cfg.RouteViaKwik && s.dialTCP != nil,
			"wol":          true,
			"exitNode":     s.cfg.ExitNode.Enabled,
			"exitUdp":      s.cfg.ExitNode.Enabled,
			"directUdp":    s.cfg.ExitNode.DirectEnabled,
			"grants":       len(s.cfg.Grants) > 0,
			"funnel":       len(s.funnels) > 0,
			"ssh":          len(s.sshTargets) > 0,
			"drive":        s.cfg.EdgePeer.Enabled && s.cfg.EdgePeer.DriveDir != "",
			"inbox":        s.cfg.EdgePeer.Enabled && s.cfg.EdgePeer.InboxDir != "",
			"mcp":          s.mcpHandler != nil,
		},
	}
}

func (s *Server) handleGrants(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Kwikr-Token")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if _, ok := s.authorize(r, "*"); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"grants": s.MaskedGrants(),
	})
}

func (s *Server) handleWOL(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Kwikr-Token")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if _, ok := s.authorize(r, "wol"); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
		return
	}
	if r.Method == http.MethodGet {
		names := make([]string, 0, len(s.cfg.WOLHosts))
		for _, h := range s.cfg.WOLHosts {
			names = append(names, h.Name)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hosts": names})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	var req struct {
		Name      string `json:"name"`
		MAC       string `json:"mac"`
		Broadcast string `json:"broadcast"`
		Port      int    `json:"port"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	mac := strings.TrimSpace(req.MAC)
	broadcast := strings.TrimSpace(req.Broadcast)
	port := req.Port
	targetName := strings.TrimSpace(req.Name)
	if targetName != "" {
		h, ok := ResolveWOLHost(s.cfg.WOLHosts, targetName)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "unknown wol host"})
			return
		}
		mac = h.MAC
		if broadcast == "" {
			broadcast = h.Broadcast
		}
		if port == 0 {
			port = h.Port
		}
	}
	if err := SendWOL(mac, broadcast, port); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": targetName, "mac": mac})
}

func (s *Server) handleTCP(w http.ResponseWriter, r *http.Request) {
	grant, ok := s.authorize(r, "tcp")
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	host := strings.TrimSpace(q.Get("host"))
	port, err := strconv.Atoi(strings.TrimSpace(q.Get("port")))
	if host == "" || err != nil || port < 1 || port > 65535 {
		http.Error(w, "Invalid host or port", http.StatusBadRequest)
		return
	}

	var tcpConn io.ReadWriteCloser
	if s.cfg.RouteViaKwik && s.dialTCP != nil {
		// Still block loopback/metadata IPs unless AllowLoopbackTCP is set.
		if addr, err := netip.ParseAddr(host); err == nil {
			if (!s.cfg.AllowLoopbackTCP && IsBlockedMetadataOrLoopback(addr)) || !grant.AllowsTarget(addr, port) {
				http.Error(w, "target IP blocked by policy", http.StatusForbidden)
				return
			}
		}
		target := net.JoinHostPort(host, strconv.Itoa(port))
		tcpConn, err = s.dialTCP(r.Context(), target)
		if err != nil {
			http.Error(w, fmt.Sprintf("routed TCP dial failed: %v", err), http.StatusBadGateway)
			return
		}
	} else {
		dialAddr, err := s.resolveAllowedTCPAddr(r.Context(), host, port, grant)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		c, err := net.DialTimeout("tcp", dialAddr, 8*time.Second)
		if err != nil {
			http.Error(w, fmt.Sprintf("TCP dial failed: %v", err), http.StatusBadGateway)
			return
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		tcpConn = c
	}

	ws, err := UpgradeWebSocket(w, r)
	if err != nil {
		_ = tcpConn.Close()
		return
	}

	var closeOnce sync.Once
	teardown := func() {
		closeOnce.Do(func() {
			_ = tcpConn.Close()
			_ = ws.Close(1000, "")
		})
	}
	defer teardown()

	go func() {
		defer teardown()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := tcpConn.Read(buf)
			if n > 0 {
				if err := ws.SendBinary(buf[:n]); err != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	for {
		_, data, rerr := ws.ReadMessage()
		if rerr != nil {
			return
		}
		if len(data) > 0 {
			if err := writeAll(tcpConn, data); err != nil {
				return
			}
		}
	}
}

func (s *Server) resolveAllowedTCPAddr(ctx context.Context, host string, port int, grant *Grant) (string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if !s.cfg.IsAllowedTCP(addr) || !grant.AllowsTarget(addr, port) {
			return "", fmt.Errorf("target IP %s not allowed by TCP allowlist", addr)
		}
		return net.JoinHostPort(addr.Unmap().String(), strconv.Itoa(port)), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("failed to resolve host %q", host)
	}
	for _, ip := range ips {
		if !s.cfg.IsAllowedTCP(ip) || !grant.AllowsTarget(ip, port) {
			return "", fmt.Errorf("resolved IP %s not allowed by TCP allowlist", ip)
		}
	}
	return net.JoinHostPort(ips[0].Unmap().String(), strconv.Itoa(port)), nil
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Kwikr-Token")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if s.mcpHandler == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "mcp federation not enabled"})
		return
	}
	if s.cfg.AuthToken == "" && len(s.cfg.Grants) == 0 {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "mcp requires auth_token or mcp grant"})
		return
	}
	if _, ok := s.authorize(r, "mcp"); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
		return
	}
	s.mcpHandler.ServeHTTP(w, r)
}
