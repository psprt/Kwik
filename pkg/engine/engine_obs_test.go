package engine

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/config"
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
	defer eng.Close()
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

	// 5. /bench & /bench/history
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

	resp, err = cli.Get(api + "/bench/history")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /bench/history failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
}
