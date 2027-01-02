package engine

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/psprt/kwik/pkg/config"
)

func TestOutboundModeSwitchingAndAPIs(t *testing.T) {
	cfg := &config.Config{
		Mode:      "client",
		LogLevel:  "info",
		APIListen: "127.0.0.1:0",
		Inbounds: []config.Inbound{
			{Tag: "mixed-in", Type: "mixed", Listen: "127.0.0.1:0"},
		},
		Outbounds: []config.Outbound{
			{Tag: "direct", Type: "direct"},
			{Tag: "block", Type: "block"},
			{Tag: "custom-a", Type: "direct"},
		},
		Route: config.Route{
			OutboundMode:  "rule",
			OutboundModes: []string{"custom-a"},
			Rules: []config.Rule{
				{
					OutboundMode: []string{"research"},
					DomainSuffix: []string{"arxiv.org"},
					Outbound:     "custom-a",
				},
				{
					DomainSuffix: []string{"example.com"},
					Outbound:     "block",
				},
			},
			Final: "direct",
		},
		EBPF: &config.EBPFConfig{
			Enabled:      true,
			Interface:    "lo",
			BypassDirect: true,
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	eng, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer eng.Close()
	apiURL, err := eng.startControlAPI("127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartControlAPI failed: %v", err)
	}

	// Default rule mode: example.com -> block
	res := eng.ExplainRoute("example.com", 443, "tcp", "tls").(map[string]any)
	if res["outbound"] != "block" {
		t.Fatalf("rule mode expected block, got %v", res["outbound"])
	}

	// Switch to direct mode via POST /mode
	body, _ := json.Marshal(map[string]string{"mode": "direct"})
	resp, err := http.Post(apiURL+"/mode", "application/json", bytes.NewReader(body))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /mode direct failed: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()
	res = eng.ExplainRoute("example.com", 443, "tcp", "tls").(map[string]any)
	if res["outbound"] != "direct" {
		t.Fatalf("direct mode expected direct, got %v", res["outbound"])
	}

	// Switch to custom mode "research" via PATCH /configs (204 No Content)
	pBody, _ := json.Marshal(map[string]string{"mode": "research"})
	req, _ := http.NewRequest(http.MethodPatch, apiURL+"/configs", bytes.NewReader(pBody))
	req.Header.Set("Content-Type", "application/json")
	pResp, err := http.DefaultClient.Do(req)
	if err != nil || pResp.StatusCode != http.StatusNoContent {
		t.Fatalf("PATCH /configs failed: err=%v status=%v", err, pResp)
	}
	_ = pResp.Body.Close()
	res = eng.ExplainRoute("arxiv.org", 443, "tcp", "tls").(map[string]any)
	if res["outbound"] != "custom-a" {
		t.Fatalf("research mode arxiv.org expected custom-a, got %v", res["outbound"])
	}

	// GET /configs returns mode-list containing rule, global, direct, custom-a, research
	cResp, err := http.Get(apiURL + "/configs")
	if err != nil || cResp.StatusCode != 200 {
		t.Fatalf("GET /configs failed: %v", err)
	}
	defer cResp.Body.Close()
	var cfgSnap struct {
		Mode     string   `json:"mode"`
		ModeList []string `json:"mode-list"`
	}
	if err := json.NewDecoder(cResp.Body).Decode(&cfgSnap); err != nil {
		t.Fatal(err)
	}
	if cfgSnap.Mode != "research" || len(cfgSnap.ModeList) < 5 {
		t.Fatalf("unexpected /configs snapshot: %+v", cfgSnap)
	}

	// GET /ebpf/status & /firewall/status respond cleanly
	for _, ep := range []string{"/ebpf/status", "/firewall/status", "/subscriptions"} {
		r, err := http.Get(apiURL + ep)
		if err != nil || r.StatusCode != 200 {
			t.Fatalf("GET %s failed: err=%v", ep, err)
		}
		_ = r.Body.Close()
	}

	// POST /config/format preserves comments
	fmtReq, _ := json.Marshal(map[string]string{"content": "{ // hi\n\"mode\":\"client\",\"inbounds\":[{\"tag\":\"m\",\"type\":\"mixed\",\"listen\":\"127.0.0.1:0\"}],\"outbounds\":[{\"tag\":\"direct\",\"type\":\"direct\"}],\"route\":{\"final\":\"direct\"}}"})
	fResp, err := http.Post(apiURL+"/config/format", "application/json", bytes.NewReader(fmtReq))
	if err != nil || fResp.StatusCode != 200 {
		t.Fatalf("POST /config/format failed: err=%v status=%v", err, fResp)
	}
	var fOut struct {
		OK      bool   `json:"ok"`
		Content string `json:"content"`
	}
	if err := json.NewDecoder(fResp.Body).Decode(&fOut); err != nil {
		t.Fatal(err)
	}
	_ = fResp.Body.Close()
	if !fOut.OK || !bytes.Contains([]byte(fOut.Content), []byte("// hi")) {
		t.Fatalf("expected formatted JSONC preserving comment, got: %+v", fOut)
	}

	// POST /config/validate reports line/col on invalid syntax
	badReq, _ := json.Marshal(map[string]string{"content": "{\n  \"mode\": \n}"})
	vResp, err := http.Post(apiURL+"/config/validate", "application/json", bytes.NewReader(badReq))
	if err != nil || vResp.StatusCode != 200 {
		t.Fatalf("POST /config/validate failed: err=%v status=%v", err, vResp)
	}
	var vOut struct {
		Valid bool `json:"valid"`
		Line  int  `json:"line"`
	}
	if err := json.NewDecoder(vResp.Body).Decode(&vOut); err != nil {
		t.Fatal(err)
	}
	_ = vResp.Body.Close()
	if vOut.Valid || vOut.Line <= 0 {
		t.Fatalf("expected invalid diag with line>0, got: %+v", vOut)
	}

	// GET /doctor diagnoses blocked rule without dialing network
	dResp, err := http.Get(apiURL + "/doctor?host=example.com&port=443")
	if err != nil || dResp.StatusCode != 200 {
		t.Fatalf("GET /doctor failed: err=%v status=%v", err, dResp)
	}
	var dOut map[string]any
	if err := json.NewDecoder(dResp.Body).Decode(&dOut); err != nil {
		t.Fatal(err)
	}
	_ = dResp.Body.Close()
	if dOut["diagnosis"] != "blocked_by_route" {
		t.Fatalf("expected blocked_by_route diagnosis, got: %+v", dOut)
	}
}

func TestSandboxGrantsAndRateLimit(t *testing.T) {
	cfg := &config.Config{
		Mode:      "client",
		LogLevel:  "info",
		APIListen: "127.0.0.1:0",
		Inbounds:  []config.Inbound{{Tag: "m", Type: "mixed", Listen: "127.0.0.1:0"}},
		Outbounds: []config.Outbound{{Tag: "direct", Type: "direct"}},
		Route:     config.Route{Final: "direct"},
		AgentSandbox: &config.AgentSandboxConfig{
			Enabled:        true,
			Listen:         "127.0.0.1:0",
			AllowedDomains: []string{"api.openai.com"},
			MaxReqPerMin:   3,
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	eng, err := New(cfg)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer eng.Close()
	sb := newAgentSandbox(cfg.AgentSandbox, eng)
	eng.mu.Lock()
	eng.sandbox = sb
	eng.mu.Unlock()
	apiURL, err := eng.startControlAPI("127.0.0.1:0")
	if err != nil {
		t.Fatalf("startControlAPI failed: %v", err)
	}

	// Grant temporary domain via POST /sandbox/grant
	gBody, _ := json.Marshal(map[string]any{"domain": "example.org", "ttl_sec": 60})
	gResp, err := http.Post(apiURL+"/sandbox/grant", "application/json", bytes.NewReader(gBody))
	if err != nil || gResp.StatusCode != 200 {
		t.Fatalf("POST /sandbox/grant failed: err=%v status=%v", err, gResp)
	}
	_ = gResp.Body.Close()

	// GET /sandbox/grants lists active grant
	lResp, err := http.Get(apiURL + "/sandbox/grants")
	if err != nil || lResp.StatusCode != 200 {
		t.Fatalf("GET /sandbox/grants failed: err=%v status=%v", err, lResp)
	}
	var lOut struct {
		Enabled bool           `json:"enabled"`
		Grants  []SandboxGrant `json:"grants"`
	}
	if err := json.NewDecoder(lResp.Body).Decode(&lOut); err != nil {
		t.Fatal(err)
	}
	_ = lResp.Body.Close()
	if !lOut.Enabled || len(lOut.Grants) != 1 || lOut.Grants[0].Domain != "example.org" {
		t.Fatalf("unexpected grants list: %+v", lOut)
	}

	// 1st..3rd allowed by rate limit (using public IP literal to avoid DNS flake in tests)
	for i := 0; i < 3; i++ {
		if ok, reason := sb.CheckTarget(t.Context(), "1.1.1.1:443"); ok || reason == "rate_limited" {
			t.Fatalf("attempt %d expected allowlist deny (not rate_limited), got ok=%v reason=%q", i+1, ok, reason)
		}
	}
	// 4th hits sliding-window rate limit
	if ok, reason := sb.CheckTarget(t.Context(), "1.1.1.1:443"); ok || reason != "rate_limited" {
		t.Fatalf("attempt 4 expected rate_limited, got ok=%v reason=%q", ok, reason)
	}

	// Verify HTTP proxy denials return 403 Forbidden (not 502 Bad Gateway)
	sbAddr, err := sb.Start()
	if err != nil {
		t.Fatalf("sb.Start failed: %v", err)
	}
	defer sb.Close()
	pxURL, _ := url.Parse("http://" + sbAddr)
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pxURL)}}
	for _, target := range []string{"http://127.0.0.1:1/", "http://169.254.169.254/"} {
		resp, err := cli.Get(target)
		if err != nil {
			t.Fatalf("sandbox GET %s failed: %v", target, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("sandbox GET %s expected 403, got %d", target, resp.StatusCode)
		}
	}
}
