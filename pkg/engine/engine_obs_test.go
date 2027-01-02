package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/kpp"
)

func TestObsEndpointsCacheSubsEBPFBenchAndReloadHealth(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "cache.json")
	cfg := &config.Config{
		Mode:      "client",
		APIListen: "127.0.0.1:0",
		CacheFile: &config.CacheFileConfig{Enabled: true, Path: cachePath},
		Inbounds:  []config.Inbound{{Tag: "mixed-in", Type: "mixed", Listen: "127.0.0.1:0"}},
		Outbounds: []config.Outbound{{Tag: "direct", Type: "direct"}},
		Route:     config.Route{Final: "direct"},
	}
	eng, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := eng.Start()
	if err != nil {
		t.Fatal(err)
	}
	api := bound["api"]
	cli := &http.Client{Timeout: 10 * time.Second}

	// 1. /health includes reload metadata
	resp, err := cli.Get(api + "/health")
	if err != nil {
		t.Fatal(err)
	}
	var health map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&health)
	_ = resp.Body.Close()
	if _, ok := health["reload"]; !ok {
		t.Fatalf("expected reload object in /health, got %+v", health)
	}

	// 2. /cache/status & /cache/flush
	resp, err = cli.Get(api + "/cache/status")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /cache/status failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
	resp, err = cli.Post(api+"/cache/flush", "application/json", bytes.NewBufferString(`{}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /cache/flush failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 3. /subscriptions & /subscriptions/refresh
	resp, err = cli.Get(api + "/subscriptions")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /subscriptions failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
	resp, err = cli.Post(api+"/subscriptions/refresh", "application/json", bytes.NewBufferString(`{}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /subscriptions/refresh failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 4. /ebpf/status
	resp, err = cli.Get(api + "/ebpf/status")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /ebpf/status failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 5. /bench & /bench/history + persistence across restart
	resp, err = cli.Post(api+"/bench", "application/json", bytes.NewBufferString(`{"size_mb":1,"tun_mb":1,"lat_iters":5}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /bench failed: resp=%v err=%v", resp, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	var bResp struct {
		OK      bool `json:"ok"`
		History []struct {
			Results []any `json:"results"`
		} `json:"history"`
	}
	if err := json.Unmarshal(body, &bResp); err != nil || !bResp.OK || len(bResp.History) != 1 || len(bResp.History[0].Results) != 2 {
		t.Fatalf("unexpected /bench response: %s err=%v", string(body), err)
	}

	// 6. /doctor/system
	resp, err = cli.Get(api + "/doctor/system")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /doctor/system failed: resp=%v err=%v", resp, err)
	}
	var sysDoc struct {
		OK            bool   `json:"ok"`
		OverallStatus string `json:"overall_status"`
		Checks        []any  `json:"checks"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&sysDoc)
	_ = resp.Body.Close()
	if !sysDoc.OK || len(sysDoc.Checks) < 5 {
		t.Fatalf("unexpected /doctor/system response: %+v", sysDoc)
	}

	// Restart engine against same cache_file and verify bench history hydrated
	_ = eng.Close()
	eng2, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer eng2.Close()
	eng2.benchMu.Lock()
	gotHist := len(eng2.benchHistory)
	eng2.benchMu.Unlock()
	if gotHist != 1 {
		t.Fatalf("expected 1 persisted bench run after restart, got %d", gotHist)
	}
}

func TestSubscriptionRefreshHotUpdatesGroupMembers(t *testing.T) {
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "trojan://pw1@127.0.0.1:443?sni=a.example#node-a\ntrojan://pw2@127.0.0.1:444?sni=b.example#node-b\n")
	}))
	defer subSrv.Close()

	cfg := &config.Config{
		Mode:      "client",
		APIListen: "127.0.0.1:0",
		Subscriptions: []config.SubscriptionConfig{
			{Tag: "feed1", URL: subSrv.URL, GroupTag: "auto"},
		},
		Inbounds: []config.Inbound{{Tag: "mixed-in", Type: "mixed", Listen: "127.0.0.1:0"}},
		Outbounds: []config.Outbound{
			{Tag: "direct", Type: "direct"},
			{Tag: "auto", Type: "selector", Outbounds: []string{"direct"}},
		},
		Route: config.Route{Final: "auto"},
	}
	eng, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	bound, err := eng.Start()
	if err != nil {
		t.Fatal(err)
	}

	resp, err := http.Post(bound["api"]+"/subscriptions/refresh?tag=feed1", "application/json", bytes.NewBufferString(`{}`))
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("subscription refresh failed: resp=%v err=%v", resp, err)
	}
	var out struct {
		OK           bool `json:"ok"`
		AppliedNodes int  `json:"applied_nodes"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	_ = resp.Body.Close()
	if !out.OK || out.AppliedNodes != 2 {
		t.Fatalf("expected 2 applied nodes, got %+v", out)
	}
	g := eng.groups["auto"]
	snap := g.Snapshot()
	if len(snap.Members) != 2 || snap.Members[0].Tag != "node-a" || snap.Members[1].Tag != "node-b" {
		t.Fatalf("expected hot-updated group members [node-a node-b], got %+v", snap.Members)
	}
}

func TestKPPServerAndClientOverXHTTPTLS(t *testing.T) {
	psk, err := kpp.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	echoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "kpp-xhttp-ok")
	}))
	defer echoSrv.Close()
	echoAddr := echoSrv.Listener.Addr().String()

	srvCfg := &config.Config{
		Mode: "server",
		Inbounds: []config.Inbound{
			{
				Tag:       "kpp-xhttp-in",
				Type:      "kpp",
				Transport: "xhttp+tls",
				Listen:    "127.0.0.1:0",
				PSK:       psk,
				AutoTLS:   true,
				XHTTPPath: "/kpp-x",
			},
		},
		Outbounds: []config.Outbound{{Tag: "direct", Type: "direct"}},
		Route:     config.Route{Final: "direct"},
	}
	srvEng, err := New(srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer srvEng.Close()
	srvBound, err := srvEng.Start()
	if err != nil {
		t.Fatal(err)
	}

	cliCfg := &config.Config{
		Mode:     "client",
		Inbounds: []config.Inbound{{Tag: "mixed-in", Type: "mixed", Listen: "127.0.0.1:0"}},
		Outbounds: []config.Outbound{
			{
				Tag:                 "kpp-xhttp-out",
				Type:                "kpp",
				Transport:           "xhttp+tls",
				Server:              srvBound["kpp-xhttp-in"],
				ServerName:          "127.0.0.1",
				Insecure:            true,
				PSK:                 psk,
				XHTTPMode:           "stream-up",
				XHTTPPath:           "/kpp-x",
				XHTTPMaxConns:       1,
				XHTTPMaxReuse:       4,
				XHTTPIdleTimeoutSec: 30,
			},
			{Tag: "direct", Type: "direct"},
		},
		Route: config.Route{Final: "kpp-xhttp-out"},
	}
	cliEng, err := New(cliCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cliEng.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := cliEng.dialOutboundTagDepth(ctx, "kpp-xhttp-out", echoAddr, 0)
	if err != nil {
		t.Fatalf("kpp xhttp+tls dial failed: %v", err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n"))
	data, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("kpp xhttp+tls read failed: %v", err)
	}
	if !bytes.Contains(data, []byte("kpp-xhttp-ok")) {
		t.Fatalf("unexpected kpp xhttp+tls response: %q", string(data))
	}
}
