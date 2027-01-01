package ktp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestGrantsFunnelAndCapabilities(t *testing.T) {
	// Local upstream service for KTP Funnel
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != "" || r.Header.Get("X-Kwikr-Token") != "" {
			http.Error(w, "token leaked upstream", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, "funnel-ok:"+r.URL.Path)
	}))
	defer upstream.Close()

	cfg := DefaultConfig()
	cfg.Listen = "127.0.0.1:0"
	cfg.ExitNode = ExitNodeConfig{Enabled: true, AllowLoopback: true}
	cfg.Grants = []Grant{
		{
			ID:           "funnel-only",
			Secret:       "tok-funnel",
			Scopes:       []string{"funnel"},
			AllowedPorts: []uint16{443},
			AllowedCIDRs: []string{"1.1.1.0/24"},
		},
		{
			ID:        "expired-master",
			Secret:    "tok-expired",
			Scopes:    []string{"*"},
			ExpiresAt: time.Now().Add(-time.Hour).Format(time.RFC3339),
		},
		{
			ID:     "ssh-only",
			Secret: "tok-ssh",
			Scopes: []string{"ssh"},
		},
	}
	cfg.Funnels = []FunnelRule{
		{Name: "app", Target: upstream.URL},
	}
	cfg.SSHTargets = []SSHTarget{
		{Name: "nas", Addr: "127.0.0.1:22"},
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

	// 1. Grant CIDR/port policy unit assertions
	fg := &cfg.Grants[0]
	if !fg.AllowsTarget(netip.MustParseAddr("1.1.1.1"), 443) {
		t.Fatal("expected 1.1.1.1:443 allowed by grant")
	}
	if fg.AllowsTarget(netip.MustParseAddr("1.1.1.1"), 80) || fg.AllowsTarget(netip.MustParseAddr("8.8.8.8"), 443) {
		t.Fatal("expected disallowed port/CIDR rejected")
	}

	// 2. Funnel: unauth -> 401, expired -> 401, wrong scope -> 401, valid -> 200 with prefix stripped & token stripped
	for _, tok := range []string{"", "tok-expired", "tok-ssh"} {
		u := "http://" + addr + "/ktp-funnel/app/hello"
		if tok != "" {
			u += "?token=" + tok
		}
		resp, err := http.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("funnel tok=%q expected 401, got %d", tok, resp.StatusCode)
		}
	}
	resp, err := http.Get("http://" + addr + "/ktp-funnel/app/hello?token=tok-funnel")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "funnel-ok:/hello" {
		t.Fatalf("funnel valid response mismatch: status=%d body=%q", resp.StatusCode, string(body))
	}

	// 3. Unknown funnel -> 404
	r404, err := http.Get("http://" + addr + "/ktp-funnel/nope/x?token=tok-funnel")
	if err != nil {
		t.Fatal(err)
	}
	_ = r404.Body.Close()
	if r404.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", r404.StatusCode)
	}

	// 4. Health advertises new capabilities & hides internal SSH addr
	hr, err := http.Get("http://" + addr + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	rawHealth, _ := io.ReadAll(hr.Body)
	_ = hr.Body.Close()
	if strings.Contains(string(rawHealth), "127.0.0.1:22") {
		t.Fatalf("health must not leak internal SSH target address: %s", string(rawHealth))
	}
	var h struct {
		Capabilities map[string]bool `json:"capabilities"`
		Funnels      []string        `json:"funnels"`
		SSHTargets   []string        `json:"sshTargets"`
	}
	if err := json.Unmarshal(rawHealth, &h); err != nil {
		t.Fatal(err)
	}
	if !h.Capabilities["grants"] || !h.Capabilities["funnel"] || !h.Capabilities["ssh"] || !h.Capabilities["exitUdp"] {
		t.Fatalf("unexpected capabilities: %+v", h.Capabilities)
	}
	if len(h.Funnels) != 1 || len(h.SSHTargets) != 1 {
		t.Fatalf("unexpected funnels/sshTargets: %+v", h)
	}
}

func TestDirectionalSessionKeySeparationAndGrantBinding(t *testing.T) {
	cPriv, cJWK, err := GenerateECDHKey()
	if err != nil {
		t.Fatal(err)
	}
	sPriv, sJWK, err := GenerateECDHKey()
	if err != nil {
		t.Fatal(err)
	}

	c2sA, s2cA, sasA, err := DeriveDirectionalSession(cPriv, sJWK, "grant-secret-1")
	if err != nil {
		t.Fatal(err)
	}
	c2sB, s2cB, sasB, err := DeriveDirectionalSession(sPriv, cJWK, "grant-secret-1")
	if err != nil {
		t.Fatal(err)
	}
	if sasA != sasB || string(c2sA) != string(c2sB) || string(s2cA) != string(s2cB) {
		t.Fatal("directional session key derivation mismatch between peers")
	}
	if string(c2sA) == string(s2cA) {
		t.Fatal("C2S and S2C keys must be distinct")
	}

	// Wrong authBinding yields completely different keys (prevents cross-grant MITM)
	c2sWrong, _, _, err := DeriveDirectionalSession(sPriv, cJWK, "grant-secret-2")
	if err != nil {
		t.Fatal(err)
	}
	if string(c2sA) == string(c2sWrong) {
		t.Fatal("grant binding failed to differentiate derived keys")
	}

	// Frame encrypted with C2S must NOT decrypt with S2C
	scC2S, _ := NewSessionCipher(c2sA)
	scS2C, _ := NewSessionCipher(s2cA)
	frame, err := scC2S.EncryptFrame(FrameChunk, 0, NewTxID(), 1, NewCounterNonce(), []byte("hello-dir-v1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scS2C.DecryptFrame(frame); err == nil {
		t.Fatal("expected S2C cipher to reject frame encrypted with C2S key")
	}
	dec, err := scC2S.DecryptFrame(frame)
	if err != nil || string(dec.Plain) != "hello-dir-v1" {
		t.Fatalf("expected C2S decrypt success, got %v %q", err, string(dec.Plain))
	}
}
