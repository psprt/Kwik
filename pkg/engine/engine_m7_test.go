package engine

import (
	"bytes"
	"encoding/json"
	"net/http"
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
	for _, ep := range []string{"/ebpf/status", "/firewall/status"} {
		r, err := http.Get(apiURL + ep)
		if err != nil || r.StatusCode != 200 {
			t.Fatalf("GET %s failed: err=%v", ep, err)
		}
		_ = r.Body.Close()
	}
}
