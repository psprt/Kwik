package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Backend exposes the Kwik Engine operations needed by the MCP server.
type Backend interface {
	HealthJSON() any
	ExplainRoute(host string, port uint16, network, protocol string) any
	ProbeJSON(ctx context.Context, outbound, probeURL string) any
	SelectOutbound(group, outbound string) error
	CompileNLRule(intent string) (any, error)
	SandboxAuditJSON(limit int) any
	ConnectionsJSON() any
	ReloadRulesJSON(ctx context.Context) (any, error)
	DoctorJSON(ctx context.Context, host string, port uint16) any
	SystemDoctorJSON(ctx context.Context) any
	LLMStatsJSON() any
}

// Server implements a zero-dependency MCP JSON-RPC 2.0 server over stdio and Streamable HTTP.
type Server struct {
	backend Backend
}

// NewServer constructs an MCP server wired to backend.
func NewServer(backend Backend) *Server {
	return &Server{backend: backend}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func toolDefinitions() []toolDef {
	return []toolDef{
		{
			Name:        "kwik_health",
			Description: "Return Kwik runtime status, version, inbounds, outbounds, outbound groups, and TUN stats.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "kwik_route_explain",
			Description: "Explain which routing rule (index, rule_set tag, summary) matches a target host/port/network/protocol.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host":     map[string]any{"type": "string", "description": "Domain name or IP address"},
					"port":     map[string]any{"type": "integer", "description": "Destination port (optional)"},
					"network":  map[string]any{"type": "string", "description": "tcp or udp (default tcp)"},
					"protocol": map[string]any{"type": "string", "description": "Sniffed protocol such as tls, http, quic"},
				},
				"required": []string{"host"},
			},
		},
		{
			Name:        "kwik_llm_stats",
			Description: "Return semantic LLM gateway telemetry (requests, token usage, estimated USD cost, TTFT, throughput, rate limits, DLP hits, and cassette status).",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "kwik_probe",
			Description: "Probe an outbound's HTTP(S) reachability, status code, and latency in milliseconds.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"outbound": map[string]any{"type": "string", "description": "Outbound tag (optional, defaults to route.final)"},
					"url":      map[string]any{"type": "string", "description": "Probe URL (default http://cp.cloudflare.com/generate_204)"},
				},
			},
		},
		{
			Name:        "kwik_select_outbound",
			Description: "Switch the active outbound member inside a selector, fallback, or urltest group.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"group":    map[string]any{"type": "string", "description": "Group outbound tag"},
					"outbound": map[string]any{"type": "string", "description": "Member outbound tag to activate"},
				},
				"required": []string{"group", "outbound"},
			},
		},
		{
			Name:        "kwik_compile_nl_rule",
			Description: "Compile a Chinese or English natural-language routing intent into a Kwik JSONC route rule.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"intent": map[string]any{"type": "string", "description": "e.g. '把 OpenAI 和 Claude 都走 us-node' or 'block UDP 443'"},
				},
				"required": []string{"intent"},
			},
		},
		{
			Name:        "kwik_sandbox_audit",
			Description: "Retrieve recent egress allow/deny decisions from the AI Agent Sandbox proxy.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{"type": "integer", "description": "Maximum number of recent events (default 50)"},
				},
			},
		},
		{
			Name:        "kwik_connections",
			Description: "List active connections and cumulative TX/RX byte counters.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "kwik_reload_rules",
			Description: "Atomically reload route rules and external rule-sets with zero connection drop.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "kwik_doctor",
			Description: "Run end-to-end diagnostics for a domain (outbound mode, rule match, DNS timing, sandbox verdict, and TCP dial latency), or pass system=true for a full health audit with fix recommendations.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host":   map[string]any{"type": "string", "description": "Target domain or IP (omit when system=true)"},
					"port":   map[string]any{"type": "integer", "description": "Target port (default 443)"},
					"system": map[string]any{"type": "boolean", "description": "Run full system health diagnostics (reload, subscriptions, cache, ebpf, security, fakeip)"},
				},
			},
		},
	}
}

// ServeStdio processes line-delimited JSON-RPC 2.0 MCP requests from r and writes responses to w.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(w)
	for sc.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		resp := s.handleRaw(ctx, []byte(line))
		if resp == nil {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

// ServeHTTP handles MCP JSON-RPC 2.0 requests over HTTP POST.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp := s.handleRaw(r.Context(), body)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleRaw(ctx context.Context, body []byte) *rpcResponse {
	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return &rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}}
	}
	if strings.HasPrefix(req.Method, "notifications/") {
		return nil
	}
	switch req.Method {
	case "initialize":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"serverInfo": map[string]any{
					"name":    "kwik-mcp",
					"version": "0.7.0-alpha.1",
				},
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
			},
		}
	case "ping":
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": toolDefinitions()},
		}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
		val, isErr := s.callTool(ctx, params.Name, params.Arguments)
		rawText, _ := json.MarshalIndent(val, "", "  ")
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": string(rawText)},
				},
				"isError": isErr,
			},
		}
	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (any, bool) {
	switch name {
	case "kwik_health":
		return s.backend.HealthJSON(), false
	case "kwik_route_explain":
		var args struct {
			Host     string `json:"host"`
			Port     uint16 `json:"port"`
			Network  string `json:"network"`
			Protocol string `json:"protocol"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.Host == "" {
			return map[string]any{"error": "host is required"}, true
		}
		if args.Network == "" {
			args.Network = "tcp"
		}
		return s.backend.ExplainRoute(args.Host, args.Port, args.Network, args.Protocol), false
	case "kwik_probe":
		var args struct {
			Outbound string `json:"outbound"`
			URL      string `json:"url"`
		}
		if len(rawArgs) > 0 {
			_ = json.Unmarshal(rawArgs, &args)
		}
		return s.backend.ProbeJSON(ctx, args.Outbound, args.URL), false
	case "kwik_select_outbound":
		var args struct {
			Group    string `json:"group"`
			Outbound string `json:"outbound"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.Group == "" || args.Outbound == "" {
			return map[string]any{"error": "group and outbound are required"}, true
		}
		if err := s.backend.SelectOutbound(args.Group, args.Outbound); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}, true
		}
		return map[string]any{"ok": true, "group": args.Group, "outbound": args.Outbound}, false
	case "kwik_compile_nl_rule":
		var args struct {
			Intent string `json:"intent"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.Intent == "" {
			return map[string]any{"error": "intent is required"}, true
		}
		res, err := s.backend.CompileNLRule(args.Intent)
		if err != nil {
			return map[string]any{"ok": false, "error": err.Error()}, true
		}
		return res, false
	case "kwik_sandbox_audit":
		var args struct {
			Limit int `json:"limit"`
		}
		if len(rawArgs) > 0 {
			_ = json.Unmarshal(rawArgs, &args)
		}
		if args.Limit <= 0 {
			args.Limit = 50
		}
		return s.backend.SandboxAuditJSON(args.Limit), false
	case "kwik_connections":
		return s.backend.ConnectionsJSON(), false
	case "kwik_reload_rules":
		res, err := s.backend.ReloadRulesJSON(ctx)
		if err != nil {
			return map[string]any{"ok": false, "error": err.Error()}, true
		}
		return res, false
	case "kwik_doctor":
		var args struct {
			Host   string `json:"host"`
			Port   uint16 `json:"port"`
			System bool   `json:"system"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return map[string]any{"error": "invalid arguments"}, true
		}
		if args.System {
			return s.backend.SystemDoctorJSON(ctx), false
		}
		if args.Host == "" {
			return map[string]any{"error": "host is required unless system=true"}, true
		}
		if args.Port == 0 {
			args.Port = 443
		}
		return s.backend.DoctorJSON(ctx, args.Host, args.Port), false
	case "kwik_llm_stats":
		return s.backend.LLMStatsJSON(), false
	default:
		return map[string]any{"error": fmt.Sprintf("unknown tool %q", name)}, true
	}
}
