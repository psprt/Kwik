package libkwik

import (
	"encoding/json"
	"strings"
	"testing"
)

type dummyProtector struct{}

func (dummyProtector) Protect(_ int32) bool { return true }

func TestStartStopHealthAndSelect(t *testing.T) {
	cfg := `{
		"mode": "client",
		"inbounds": [
			{ "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:0" }
		],
		"outbounds": [
			{ "tag": "direct", "type": "direct" },
			{ "tag": "block", "type": "block" },
			{ "tag": "grp", "type": "selector", "outbounds": ["direct", "block"], "default": "direct" }
		],
		"route": { "rules": [], "final": "grp" }
	}`
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("ValidateConfig failed: %v", err)
	}
	if fmted, err := FormatConfig(cfg); err != nil || !strings.Contains(fmted, `"mode"`) {
		t.Fatalf("FormatConfig failed: %v", err)
	}
	if err := StartEngine(cfg, -1, dummyProtector{}); err != nil {
		t.Fatalf("StartEngine failed: %v", err)
	}
	defer func() { _ = StopEngine() }()

	h := HealthJSON()
	var parsed map[string]any
	if err := json.Unmarshal([]byte(h), &parsed); err != nil || parsed["ok"] != true {
		t.Fatalf("unexpected HealthJSON: %s", h)
	}
	if err := SelectOutbound("grp", "block"); err != nil {
		t.Fatalf("SelectOutbound failed: %v", err)
	}
	if err := SetOutboundMode("direct"); err != nil {
		t.Fatalf("SetOutboundMode failed: %v", err)
	}
	if err := ReloadRules(); err != nil {
		t.Fatalf("ReloadRules failed: %v", err)
	}
	if err := StopEngine(); err != nil {
		t.Fatalf("StopEngine failed: %v", err)
	}
	if !strings.Contains(HealthJSON(), `"running":false`) {
		t.Fatalf("expected stopped state, got %s", HealthJSON())
	}

	obJSON, err := ImportURI("trojan://secret@example.com:443?sni=example.com#HK-Test")
	if err != nil {
		t.Fatalf("ImportURI failed: %v", err)
	}
	var ob map[string]any
	if err := json.Unmarshal([]byte(obJSON), &ob); err != nil || ob["type"] != "trojan" || ob["tag"] != "HK-Test" || ob["server"] != "example.com:443" {
		t.Fatalf("ImportURI returned invalid outbound JSON: %s", obJSON)
	}
}
