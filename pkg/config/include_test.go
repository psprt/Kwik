package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadFileIncludesMergeAndCycleGuard(t *testing.T) {
	dir := t.TempDir()
	confD := filepath.Join(dir, "conf.d")
	if err := os.MkdirAll(confD, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confD, "10-nodes.jsonc"), []byte(`{
		"outbounds": [
			{ "tag": "node-a", "type": "direct" },
			{ "tag": "direct", "type": "block" } // main file's "direct" wins!
		]
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confD, "20-rules.jsonc"), []byte(`{
		"route": {
			"outbound_modes": ["lan-only"],
			"rules": [
				{ "src_ip_cidr": ["192.168.10.0/24"], "outbound": "node-a" }
			]
		}
	}`), 0o644); err != nil {
		t.Fatal(err)
	}
	mainPath := filepath.Join(dir, "main.jsonc")
	if err := os.WriteFile(mainPath, []byte(`{
		"$schema": "https://kwik.psprt.workers.dev/kwik.schema.json",
		"includes": ["conf.d/*.jsonc"],
		"mode": "client",
		"inbounds": [{ "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:10810" }],
		"outbounds": [{ "tag": "direct", "type": "direct" }, { "tag": "block", "type": "block" }],
		"route": { "rules": [], "final": "direct" }
	}`), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFile(mainPath)
	if err != nil {
		t.Fatalf("LoadFile with includes failed: %v", err)
	}
	if len(cfg.Outbounds) != 3 {
		t.Fatalf("expected 3 merged outbounds, got %d", len(cfg.Outbounds))
	}
	for _, ob := range cfg.Outbounds {
		if ob.Tag == "direct" && ob.Type != "direct" {
			t.Fatalf("expected main file 'direct' to win over include, got type %q", ob.Type)
		}
	}
	if len(cfg.Route.Rules) != 1 || len(cfg.Route.Rules[0].SrcIPCIDR) != 1 {
		t.Fatalf("expected merged src_ip_cidr rule, got %+v", cfg.Route.Rules)
	}
	if len(cfg.Route.OutboundModes) != 1 || cfg.Route.OutboundModes[0] != "lan-only" {
		t.Fatalf("expected merged outbound_modes, got %+v", cfg.Route.OutboundModes)
	}

	// Self-include cycle must fail cleanly
	cycPath := filepath.Join(dir, "cycle.jsonc")
	if err := os.WriteFile(cycPath, []byte(`{"includes":["cycle.jsonc"],"mode":"client"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(cycPath); err == nil {
		t.Fatal("expected cycle detection error")
	}
}
