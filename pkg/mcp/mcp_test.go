package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeBackend struct {
	selectedGroup string
	selectedOut   string
}

func (f *fakeBackend) HealthJSON() any {
	return map[string]any{"ok": true, "version": "0.7.0-alpha.1"}
}
func (f *fakeBackend) ExplainRoute(host string, port uint16, netw, proto string) any {
	return map[string]any{"host": host, "port": port, "network": netw, "protocol": proto, "outbound": "proxy", "rule_index": 0}
}
func (f *fakeBackend) ProbeJSON(_ context.Context, out, url string) any {
	return map[string]any{"ok": true, "outbound": out, "url": url, "latency_ms": 12}
}
func (f *fakeBackend) SelectOutbound(group, out string) error {
	if out == "missing" {
		return errors.New("not found")
	}
	f.selectedGroup, f.selectedOut = group, out
	return nil
}
func (f *fakeBackend) CompileNLRule(intent string) (any, error) {
	return map[string]any{"intent": intent, "outbound": "us-node"}, nil
}
func (f *fakeBackend) SandboxAuditJSON(limit int) any {
	return []map[string]any{{"target": "api.openai.com:443", "allowed": true, "limit": limit}}
}
func (f *fakeBackend) ConnectionsJSON() any {
	return map[string]any{"ok": true, "active_count": 0, "connections": []any{}}
}
func (f *fakeBackend) ReloadRulesJSON(_ context.Context) (any, error) {
	return map[string]any{"ok": true, "reload_count": 1}, nil
}
func (f *fakeBackend) DoctorJSON(_ context.Context, host string, port uint16) any {
	return map[string]any{"ok": true, "host": host, "port": port, "outbound": "proxy", "dial_ms": 18}
}
func (f *fakeBackend) SystemDoctorJSON(_ context.Context) any {
	return map[string]any{"ok": true, "overall_status": "ok", "checks": []any{}}
}
func (f *fakeBackend) LLMStatsJSON() any {
	return map[string]any{"ok": true, "llm": map[string]any{"requests": 3, "total_tokens": 1200}}
}

func TestMCPStdioAndHTTP(t *testing.T) {
	fb := &fakeBackend{}
	srv := NewServer(fb)

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kwik_health","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"kwik_route_explain","arguments":{"host":"api.openai.com","port":443}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"kwik_select_outbound","arguments":{"group":"auto","outbound":"us-1"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"kwik_compile_nl_rule","arguments":{"intent":"OpenAI 走 us-node"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"kwik_sandbox_audit","arguments":{"limit":10}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"kwik_connections","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"kwik_reload_rules","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"kwik_llm_stats","arguments":{}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 10 { // notification produces no response
		t.Fatalf("expected 10 responses, got %d: %s", len(lines), out.String())
	}
	if fb.selectedGroup != "auto" || fb.selectedOut != "us-1" {
		t.Fatalf("select outbound not applied: %s/%s", fb.selectedGroup, fb.selectedOut)
	}

	// Verify HTTP POST /mcp
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"kwik_probe","arguments":{"outbound":"us-1"}}}`))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP /mcp status = %d", rec.Code)
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp["error"] != nil {
		t.Fatalf("unexpected HTTP /mcp response: %s", rec.Body.String())
	}
}
