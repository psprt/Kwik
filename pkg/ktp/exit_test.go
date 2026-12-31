package ktp

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"testing"
)

func TestExitNodePolicyAndInfoEndpoint(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Listen = "127.0.0.1:0"
	cfg.AuthToken = "secret-exit-tok"
	cfg.ExitNode = ExitNodeConfig{
		Enabled:       true,
		AllowLAN:      false,
		AllowLoopback: false,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}

	// Policy checks: public allowed, loopback/metadata/private blocked
	if !cfg.IsAllowedExitIP(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("expected public IP allowed")
	}
	for _, blocked := range []string{"127.0.0.1", "169.254.169.254", "100.100.100.200", "192.168.1.10", "10.0.0.5", "100.64.0.1"} {
		if cfg.IsAllowedExitIP(netip.MustParseAddr(blocked)) {
			t.Fatalf("expected %s blocked by default exit policy", blocked)
		}
	}

	// AllowLAN unlocks RFC1918 & CGNAT while keeping metadata & loopback blocked
	cfg.ExitNode.AllowLAN = true
	if !cfg.IsAllowedExitIP(netip.MustParseAddr("192.168.1.10")) || !cfg.IsAllowedExitIP(netip.MustParseAddr("100.64.0.1")) {
		t.Fatal("expected private/CGNAT allowed when AllowLAN=true")
	}
	if cfg.IsAllowedExitIP(netip.MustParseAddr("169.254.169.254")) || cfg.IsAllowedExitIP(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("metadata and loopback must stay blocked when AllowLoopback=false")
	}

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Unauthenticated /ktp-exit/info -> 401
	resp, err := http.Get("http://" + addr + ExitInfoPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// Authenticated /ktp-exit/info -> 200
	resp2, err := http.Get("http://" + addr + ExitInfoPath + "?token=secret-exit-tok")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp2.StatusCode)
	}
	var info map[string]any
	if err := json.NewDecoder(resp2.Body).Decode(&info); err != nil {
		t.Fatal(err)
	}
	if info["protocol"] != "KTP/1-Egress" || info["enabled"] != true {
		t.Fatalf("unexpected exit info: %+v", info)
	}
}
