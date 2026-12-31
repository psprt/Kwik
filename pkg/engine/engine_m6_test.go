package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/dns"
)

func TestEngineM6ControlReloadGatewayMetricsAndAuth(t *testing.T) {
	// Write a JSONC config to temp file for hot-reload test.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "kwik.jsonc")
	cfgJSON := `{
		"mode": "client",
		"api_listen": "127.0.0.1:0",
		"api_secret": "top-secret-test",
		"dns": {
			"fakeip_enabled": true,
			"hosts": {
				"nas.lan": "192.168.10.20"
			}
		},
		"gateway": {
			"enabled": true,
			"dns_listen": "127.0.0.1:0",
			"allow_lan": true
		},
		"inbounds": [
			{ "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:0" }
		],
		"outbounds": [
			{ "tag": "direct", "type": "direct" },
			{ "tag": "block", "type": "block" }
		],
		"route": {
			"rules": [
				{ "domain_suffix": ["blocked-v1.test"], "outbound": "block" }
			],
			"final": "direct"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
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
	eng.SetConfigPath(cfgPath)
	bound, err := eng.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	apiURL := bound["api"]
	gwDNS := strings.TrimPrefix(bound["gateway_dns"], "udp://")

	// 1. CORS + PNA preflight bypasses auth.
	optReq, _ := http.NewRequest(http.MethodOptions, apiURL+"/health", nil)
	optResp, err := http.DefaultClient.Do(optReq)
	if err != nil {
		t.Fatal(err)
	}
	optResp.Body.Close()
	if optResp.StatusCode != http.StatusNoContent {
		t.Fatalf("OPTIONS status = %d", optResp.StatusCode)
	}
	if optResp.Header.Get("Access-Control-Allow-Private-Network") != "true" {
		t.Fatalf("missing PNA header")
	}

	// 2. Auth enforcement rejects unauthenticated GET.
	noAuth, err := http.Get(apiURL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	noAuth.Body.Close()
	if noAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without secret, got %d", noAuth.StatusCode)
	}

	authed := func(method, path string, body string) *http.Response {
		req, _ := http.NewRequest(method, apiURL+path, strings.NewReader(body))
		req.Header.Set("X-Kwik-Secret", "top-secret-test")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, rerr := http.DefaultClient.Do(req)
		if rerr != nil {
			t.Fatalf("%s %s failed: %v", method, path, rerr)
		}
		return resp
	}

	// 3. Gateway DNS static host query works over UDP.
	conn, err := net.Dial("udp", gwDNS)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(dns.EncodeQuery(42, "nas.lan", dns.TypeA)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if ip, ok := dns.DecodeResponseA(buf[:n]); !ok || ip != netip.MustParseAddr("192.168.10.20") {
		t.Fatalf("gateway DNS returned (%s, %v)", ip, ok)
	}

	// 4. Hot-reload updates route rules atomically.
	if got := eng.MatchRoute("foo.blocked-v2.test", 443, "tcp", ""); got != "direct" {
		t.Fatalf("expected direct before reload, got %s", got)
	}
	updated := strings.Replace(cfgJSON, "blocked-v1.test", "blocked-v2.test", 1)
	if err := os.WriteFile(cfgPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	rResp := authed(http.MethodPost, "/reload", `{}`)
	rResp.Body.Close()
	if rResp.StatusCode != http.StatusOK {
		t.Fatalf("/reload status = %d", rResp.StatusCode)
	}
	if got := eng.MatchRoute("foo.blocked-v2.test", 443, "tcp", ""); got != "block" {
		t.Fatalf("expected block after reload, got %s", got)
	}

	// 5. Prometheus /metrics, /connections, /requests, /gateway, /ktp/status.
	mResp := authed(http.MethodGet, "/metrics", "")
	var mBuf bytes.Buffer
	_, _ = mBuf.ReadFrom(mResp.Body)
	mResp.Body.Close()
	if !strings.Contains(mBuf.String(), "kwik_rule_reloads_total 1") {
		t.Fatalf("unexpected /metrics output:\n%s", mBuf.String())
	}

	gResp := authed(http.MethodPost, "/gateway", `{"enabled":false}`)
	var gMap map[string]any
	_ = json.NewDecoder(gResp.Body).Decode(&gMap)
	gResp.Body.Close()
	if gMap["enabled"] != false {
		t.Fatalf("expected gateway toggled off, got %+v", gMap)
	}

	// 6. SSE /events emits initial metrics event.
	sseCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	sReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, apiURL+"/events?secret=top-secret-test", nil)
	sResp, err := http.DefaultClient.Do(sReq)
	if err != nil {
		t.Fatal(err)
	}
	defer sResp.Body.Close()
	sc := bufio.NewScanner(sResp.Body)
	sawMetrics := false
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "event: metrics") {
			sawMetrics = true
			break
		}
	}
	if !sawMetrics {
		t.Fatal("did not receive SSE metrics event")
	}

	// 7. DialTCP through ConnTracker logs connection & supports Kill.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		c, aerr := echoLn.Accept()
		if aerr != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 128)
		_, _ = c.Read(buf)
	}()
	tc, err := eng.dialTCPTarget(echoLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	snap := eng.tracker.Snapshot()
	if snap["active_count"].(int) < 1 {
		t.Fatalf("expected active tracked connection, got %+v", snap)
	}
	if killed := eng.tracker.Kill("all"); killed < 1 {
		t.Fatalf("expected Kill(all) >= 1, got %d", killed)
	}
	_ = tc.Close()
}
