package config

import (
	"strings"
	"testing"
)

func TestProfileAndOverridesAndBatchRuleSets(t *testing.T) {
	raw := []byte(`{
		"mode": "client",
		"inbounds": [
			{ "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:10810" }
		],
		"outbounds": [
			{ "tag": "direct", "type": "direct" },
			{ "tag": "sg", "type": "tuic", "server": "1.2.3.4:443", "uuid": "00000000-0000-0000-0000-000000000001", "zero_rtt_handshake": true },
			{ "tag": "proxy", "type": "smart", "outbounds": ["sg", "direct"], "interrupt_exist_connections": true }
		],
		"profiles": {
			"openwrt": {
				"low_memory": true,
				"api_listen": "192.168.8.1:10811"
			}
		},
		"route": {
			"rule_set": [
				{
					"tag": ["geosite-cn", "geoip-cn"],
					"type": "remote",
					"url": "https://example.com/{tag}.srs",
					"download_detour": "proxy"
				}
			],
			"rules": [
				{ "action": "sniff" },
				{ "protocol": "dns", "action": "hijack-dns" },
				{ "outbound_mode": ["Rule", "Home"], "rule_set": "geosite-cn", "outbound": "direct" },
				{ "network": "icmp", "outbound": "direct" },
				{ "protocol": "quic", "action": "reject" }
			],
			"final": "proxy"
		}
	}`)

	merged, err := ApplyProfile(raw, "openwrt")
	if err != nil {
		t.Fatalf("ApplyProfile: %v", err)
	}
	merged, err = ApplyOverrides(merged, []string{"log_level=debug"})
	if err != nil {
		t.Fatalf("ApplyOverrides: %v", err)
	}
	cfg, err := Parse(merged)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !cfg.LowMemory || cfg.APIListen != "192.168.8.1:10811" || cfg.LogLevel != "debug" {
		t.Fatalf("profile/override mismatch: low=%v api=%s log=%s", cfg.LowMemory, cfg.APIListen, cfg.LogLevel)
	}
	if len(cfg.Route.RuleSets) != 2 {
		t.Fatalf("expected 2 expanded rule_sets, got %d", len(cfg.Route.RuleSets))
	}
	if !strings.Contains(cfg.Route.RuleSets[1].URL, "geoip-cn.srs") {
		t.Fatalf("unexpected expanded url: %s", cfg.Route.RuleSets[1].URL)
	}
	if len(cfg.Route.Rules[2].OutboundMode) != 2 {
		t.Fatalf("expected outbound_mode array length 2, got %v", cfg.Route.Rules[2].OutboundMode)
	}
}
