package engine

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/psprt/kwik/pkg/config"
)

func TestEngineM5GroupsExplainNLRuleSandboxAndMCP(t *testing.T) {
	cfg := &config.Config{
		Mode:      "client",
		APIListen: "127.0.0.1:0",
		AgentSandbox: &config.AgentSandboxConfig{
			Enabled:        true,
			Listen:         "127.0.0.1:0",
			AllowedPresets: []string{"openai"},
			Outbound:       "direct",
		},
		Inbounds: []config.Inbound{
			{Tag: "mixed-in", Type: "mixed", Listen: "127.0.0.1:0"},
		},
		Outbounds: []config.Outbound{
			{Tag: "dead-node", Type: "kpp", Transport: "tls", Server: "127.0.0.1:1", PSK: "0000000000000000000000000000000000000000000000000000000000000000"},
			{Tag: "direct", Type: "direct"},
			{Tag: "block", Type: "block"},
			{
				Tag:          "auto",
				Type:         "fallback",
				Outbounds:    []string{"dead-node", "direct"},
				StickyTTLSec: 600,
			},
			{
				Tag:       "sel",
				Type:      "selector",
				Outbounds: []string{"direct", "block"},
				Default:   "direct",
			},
		},
		Route: config.Route{
			Rules: []config.Rule{
				{DomainSuffix: []string{"openai.com"}, Outbound: "auto"},
			},
			Final: "sel",
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	eng, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := eng.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	api := bound["api"]

	// 1. /health reports 0.5.0-alpha.1, groups, and sandbox_active
	hResp, err := http.Get(api + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer hResp.Body.Close()
	var health map[string]any
	if err := json.NewDecoder(hResp.Body).Decode(&health); err != nil || health["version"] != "0.5.0-alpha.1" || health["sandbox_active"] != true {
		t.Fatalf("unexpected /health: %+v err=%v", health, err)
	}

	// 2. /explain returns exact rule_index=0
	eResp, err := http.Get(api + "/explain?host=api.openai.com&port=443")
	if err != nil {
		t.Fatal(err)
	}
	defer eResp.Body.Close()
	var exp map[string]any
	if err := json.NewDecoder(eResp.Body).Decode(&exp); err != nil || exp["rule_index"] != float64(0) || exp["outbound"] != "auto" {
		t.Fatalf("unexpected /explain: %+v err=%v", exp, err)
	}

	// 3. POST /select switches selector group
	sResp, err := http.Post(api+"/select", "application/json", strings.NewReader(`{"group":"sel","outbound":"block"}`))
	if err != nil || sResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /select failed: %v %+v", err, sResp)
	}
	sResp.Body.Close()

	// 4. POST /nl-rule compiles intent
	nResp, err := http.Post(api+"/nl-rule", "application/json", strings.NewReader(`{"intent":"把 OpenAI 走 sel"}`))
	if err != nil || nResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /nl-rule failed: %v %+v", err, nResp)
	}
	nResp.Body.Close()

	// 5. Fallback group automatically fails over from dead-node to direct
	g := eng.groups["auto"]
	g.MarkFailed("dead-node")
	cands := g.Candidates("api.openai.com")
	if len(cands) == 0 || cands[0] != "direct" {
		t.Fatalf("expected failover to direct, got %+v", cands)
	}

	// 6. AgentSandbox blocks private/metadata IPs and non-allowlisted domains, allows openai.com
	eng.mu.Lock()
	sb := eng.sandbox
	eng.mu.Unlock()
	if ok, _ := sb.CheckTarget(t.Context(), "127.0.0.1:22"); ok {
		t.Fatal("sandbox must block 127.0.0.1")
	}
	if ok, _ := sb.CheckTarget(t.Context(), "169.254.169.254:80"); ok {
		t.Fatal("sandbox must block AWS metadata IP")
	}
	if ok, _ := sb.CheckTarget(t.Context(), "evil.example.org:443"); ok {
		t.Fatal("sandbox must reject domain outside allowlist")
	}
	if ok, reason := sb.CheckTarget(t.Context(), "api.openai.com:443"); !ok {
		t.Fatalf("sandbox should allow api.openai.com, got: %s", reason)
	}

	// 7. POST /mcp JSON-RPC 2.0 call
	mBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kwik_route_explain","arguments":{"host":"api.openai.com","port":443}}}`)
	mResp, err := http.Post(api+"/mcp", "application/json", bytes.NewReader(mBody))
	if err != nil || mResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /mcp failed: %v %+v", err, mResp)
	}
	defer mResp.Body.Close()
	var mcpOut map[string]any
	if err := json.NewDecoder(mResp.Body).Decode(&mcpOut); err != nil || mcpOut["error"] != nil {
		t.Fatalf("unexpected MCP response: %+v err=%v", mcpOut, err)
	}
}
