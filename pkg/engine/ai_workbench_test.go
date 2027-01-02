package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/dlp"
	"github.com/psprt/kwik/pkg/llm"
	"github.com/psprt/kwik/pkg/mitm"
)

func TestHITLApprovalQueueAndPrivateGuard(t *testing.T) {
	cfg := &config.Config{
		Mode: "client",
		Inbounds: []config.Inbound{
			{Tag: "mixed-in", Type: "mixed", Listen: "127.0.0.1:0"},
		},
		Outbounds: []config.Outbound{
			{Tag: "direct", Type: "direct"},
			{Tag: "block", Type: "block"},
		},
		Route: config.Route{Final: "direct"},
		AgentSandbox: &config.AgentSandboxConfig{
			Enabled:        true,
			Listen:         "127.0.0.1:0",
			AllowedDomains: []string{"allowed.example"},
			HITLEnabled:    true,
			HITLTimeoutSec: 5,
		},
	}
	eng, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	sb := newAgentSandbox(cfg.AgentSandbox, eng)

	// Private IP must still be blocked unconditionally.
	if ok, reason := sb.CheckTarget(context.Background(), "169.254.169.254:80"); ok || !strings.Contains(reason, "private/metadata") {
		t.Fatalf("expected metadata IP blocked, got ok=%v reason=%s", ok, reason)
	}

	done := make(chan struct {
		ok     bool
		reason string
	}, 1)
	go func() {
		ok, reason := sb.awaitApproval(context.Background(), "newtool.example:443", "newtool.example", "domain not in sandbox allowlist")
		done <- struct {
			ok     bool
			reason string
		}{ok, reason}
	}()

	var ticketID string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pend := sb.PendingApprovals()
		if len(pend) == 1 {
			ticketID = pend[0].ID
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ticketID == "" {
		t.Fatal("expected pending HITL approval ticket")
	}
	if _, err := sb.DecideApproval(ticketID, "allow_10m"); err != nil {
		t.Fatal(err)
	}
	res := <-done
	if !res.ok || !strings.Contains(res.reason, "allow_10m") {
		t.Fatalf("unexpected HITL decision result: %+v", res)
	}
	if len(sb.ActiveGrants()) != 1 {
		t.Fatalf("expected active 10m grant after allow_10m")
	}
}

func TestAppAwareSmartRoutingProfiles(t *testing.T) {
	if ClassifyProfile("api.openai.com", 443) != "llm" {
		t.Fatal("expected llm profile")
	}
	if ClassifyProfile("www.youtube.com", 443) != "video" {
		t.Fatal("expected video profile")
	}
	g := newOutboundGroup(config.Outbound{
		Tag:       "auto",
		Type:      "smart",
		Outbounds: []string{"node-a", "node-b"},
	})
	g.RecordResultForProfile("node-a", "llm", true, 30)
	g.RecordResultForProfile("node-b", "llm", true, 250)
	g.RecordResultForProfile("node-a", "video", true, 400)
	g.RecordResultForProfile("node-b", "video", true, 25)

	llmCands := g.SelectForProfile("api.openai.com", "llm")
	if llmCands[0] != "node-a" {
		t.Fatalf("expected node-a first for llm, got %v", llmCands)
	}
	vidCands := g.SelectForProfile("www.youtube.com", "video")
	if vidCands[0] != "node-b" {
		t.Fatalf("expected node-b first for video, got %v", vidCands)
	}
}

func TestMITMDLPAndLLMFailoverAndCassette(t *testing.T) {
	it, err := mitm.NewInterceptor(mitm.Options{
		Enabled:        true,
		AutoGenerateCA: true,
		Hostnames:      []string{"api.openai.com"},
		CaptureEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	dlpSc := dlp.New(dlp.Config{Enabled: true, Mode: dlp.ModeRedact})
	llmObs := llm.New(llm.Config{Enabled: true, FailoverEnabled: true, FailoverRetries: 2})
	it.SetDLP(dlpSc)
	it.SetLLM(llmObs)

	casPath := filepath.Join(t.TempDir(), "openai.cassette.json")
	if err := it.Cassette().StartRecord(casPath); err != nil {
		t.Fatal(err)
	}

	// Start a mock upstream HTTP server that returns 429 on first attempt and 200 on second.
	var hits atomic.Int32
	var seenBody string
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		seenBody = string(b)
		if n == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"gpt-4o-mini","usage":{"prompt_tokens":100,"completion_tokens":50}}`))
	}))
	defer upSrv.Close()
	upAddr := strings.TrimPrefix(upSrv.URL, "http://")

	reqBody := `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"secret sk-proj-1234567890abcdefghij123456"}]}`
	req, err := http.NewRequest(http.MethodPost, "http://api.openai.com/v1/chat/completions", strings.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "api.openai.com"
	req.Header.Set("Content-Type", "application/json")

	// Drive HandleHTTP with net.Pipe pointing to upSrv.
	cConn, sConn := net.Pipe()
	go func() {
		defer sConn.Close()
		_ = it.HandleHTTP(sConn, req, nil, func(_ string) (io.ReadWriteCloser, error) {
			return net.Dial("tcp", upAddr)
		})
	}()
	rawResp, _ := io.ReadAll(cConn)
	_ = cConn.Close()
	if !strings.Contains(string(rawResp), "200 OK") {
		t.Fatalf("expected failover 200 OK, got:\n%s", string(rawResp))
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 upstream attempts (1x429 + 1x200), got %d", hits.Load())
	}
	if strings.Contains(seenBody, "sk-proj-1234567890") || !strings.Contains(seenBody, "[REDACTED:OPENAI_KEY]") {
		t.Fatalf("DLP redaction did not apply before upstream: %s", seenBody)
	}
	if st := llmObs.Stats(); st.Requests != 1 || st.Retries != 1 || st.TotalTokens != 150 {
		t.Fatalf("unexpected llm stats: %+v", st)
	}

	if _, err := it.Cassette().Stop(); err != nil {
		t.Fatal(err)
	}
	// Replay should NOT hit upstream at all.
	if _, err := it.Cassette().StartReplay(casPath); err != nil {
		t.Fatal(err)
	}
	hits.Store(0)
	req2, _ := http.NewRequest(http.MethodPost, "http://api.openai.com/v1/chat/completions", strings.NewReader(reqBody))
	req2.Host = "api.openai.com"
	req2.Header.Set("Content-Type", "application/json")
	cConn2, sConn2 := net.Pipe()
	go func() {
		defer sConn2.Close()
		_ = it.HandleHTTP(sConn2, req2, nil, func(_ string) (io.ReadWriteCloser, error) {
			hits.Add(1)
			return nil, io.EOF
		})
	}()
	replayResp, _ := io.ReadAll(cConn2)
	_ = cConn2.Close()
	if !strings.Contains(string(replayResp), "X-Kwik-Cassette: replay") || hits.Load() != 0 {
		t.Fatalf("expected pure cassette replay with 0 upstream hits, hits=%d resp=%s", hits.Load(), string(replayResp))
	}
}

func TestKTPMCPAuthAndConfigEvolve(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "kwik.json")
	baseCfg := `{
  "mode": "client",
  "api_listen": "127.0.0.1:0",
  "inbounds": [{"tag":"mixed-in","type":"mixed","listen":"127.0.0.1:0"}],
  "outbounds": [{"tag":"direct","type":"direct"},{"tag":"block","type":"block"}],
  "route": {"rules": [], "final": "direct"},
  "kwikr": {
    "enabled": true,
    "listen": "127.0.0.1:0",
    "auth_token": "secret-mcp-tok",
    "mcp_enabled": true
  }
}`
	if err := os.WriteFile(cfgPath, []byte(baseCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	eng.SetConfigSource(cfgPath, "", nil)
	bound, err := eng.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	// Check /ktp-mcp rejects unauthorized and accepts valid bearer token.
	ktpURL := bound["kwikr"] + "/ktp-mcp"
	payload := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	resp, err := http.Post(ktpURL, "application/json", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPost, ktpURL, bytes.NewBufferString(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer secret-mcp-tok")
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(body2), "kwik_llm_stats") {
		t.Fatalf("expected 200 with kwik_llm_stats tool, got %d: %s", resp2.StatusCode, string(body2))
	}

	// Test /config/evolve (dry-run then apply with backup + hot reload).
	evRes, err := eng.EvolveConfig(context.Background(), EvolveRequest{Intent: "block UDP 443", Apply: true})
	if err != nil || !evRes.Applied || evRes.BackupPath == "" {
		t.Fatalf("evolve apply failed: res=%+v err=%v", evRes, err)
	}
	var saved map[string]any
	raw, _ := os.ReadFile(cfgPath)
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatalf("updated config invalid JSON: %v", err)
	}
	if _, err := os.Stat(evRes.BackupPath); err != nil {
		t.Fatalf("backup file missing: %v", err)
	}
}
