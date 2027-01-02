package engine

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/psprt/kwik/pkg/config"
)

func TestControllerAPICompatAndEmbeddedUI(t *testing.T) {
	cfg, err := config.Parse([]byte(`{
		"mode": "client",
		"api_listen": "127.0.0.1:0",
		"controller": { "external_ui": "builtin" },
		"mitm": { "enabled": false, "hostnames": ["example.com"] },
		"inbounds": [
			{ "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:0" }
		],
		"outbounds": [
			{ "tag": "direct", "type": "direct" },
			{ "tag": "block", "type": "block" },
			{ "tag": "Proxy", "type": "selector", "outbounds": ["direct", "block"], "default": "direct", "interrupt_exist_connections": true },
			{ "tag": "Smart", "type": "smart", "outbounds": ["direct", "block"] }
		],
		"route": {
			"rules": [
				{ "action": "sniff" },
				{ "protocol": "quic", "action": "reject" }
			],
			"final": "Proxy"
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := eng.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	api := bound["api"]
	if api == "" {
		t.Fatal("api listener missing")
	}

	// 1. Embedded Kwik Board at /ui/
	resp, err := http.Get(api + "/ui/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "Kwik Board") {
		t.Fatalf("unexpected /ui/ response: status=%d len=%d", resp.StatusCode, len(body))
	}

	// 2. /version
	resp, err = http.Get(api + "/version")
	if err != nil {
		t.Fatal(err)
	}
	var ver map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&ver)
	resp.Body.Close()
	if ver["meta"] != true || ver["kwik"] != true {
		t.Fatalf("unexpected /version: %v", ver)
	}

	// 3. /proxies & PUT /proxies/Proxy
	resp, err = http.Get(api + "/proxies")
	if err != nil {
		t.Fatal(err)
	}
	var prx map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&prx)
	resp.Body.Close()
	proxiesMap := prx["proxies"].(map[string]any)
	if _, ok := proxiesMap["Smart"]; !ok {
		t.Fatalf("expected Smart group in /proxies: %v", proxiesMap)
	}

	req, _ := http.NewRequest(http.MethodPut, api+"/proxies/Proxy", bytes.NewBufferString(`{"name":"block"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("PUT /proxies/Proxy failed: err=%v status=%v", err, resp)
	}
	resp.Body.Close()

	// 4. /rules
	resp, err = http.Get(api + "/rules")
	if err != nil {
		t.Fatal(err)
	}
	var rules map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&rules)
	resp.Body.Close()
	if len(rules["rules"].([]any)) < 2 {
		t.Fatalf("unexpected /rules: %v", rules)
	}

	// 5. /mitm/rules CRUD
	req, _ = http.NewRequest(http.MethodPost, api+"/mitm/rules", bytes.NewBufferString(`{"name":"r1","match_url":"^https://example\\.com/","action":"reject-tinygif"}`))
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /mitm/rules failed: err=%v", err)
	}
	resp.Body.Close()

	req, _ = http.NewRequest(http.MethodDelete, api+"/mitm/rules?name=r1", nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("DELETE /mitm/rules failed: err=%v", err)
	}
	resp.Body.Close()

	// 6. /cache/fakeip/flush
	resp, err = http.Post(api+"/cache/fakeip/flush", "application/json", nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("POST /cache/fakeip/flush failed: err=%v", err)
	}
	resp.Body.Close()
}

func TestFakeIP6WiringAndReverseLookup(t *testing.T) {
	cfg, err := config.Parse([]byte(`{
		"mode": "client",
		"dns": {
			"fakeip_enabled": true,
			"fakeip_cidr": "198.18.0.0/15",
			"fakeip6_cidr": "fc00::/18"
		},
		"inbounds": [
			{ "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:0" }
		],
		"outbounds": [
			{ "tag": "direct", "type": "direct" }
		],
		"route": { "rules": [], "final": "direct" }
	}`))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	if eng.FakeIP6() == nil {
		t.Fatal("expected FakeIP6 pool to be initialized when fakeip6_cidr is set")
	}
	a6 := eng.FakeIP6().Allocate("dualstack.example.com")
	if dom, ok := eng.FakeIP6().Lookup(a6); !ok || dom != "dualstack.example.com" {
		t.Fatalf("FakeIP6 lookup failed: %s -> (%q, %v)", a6, dom, ok)
	}
}

func TestControllerUIStaticShellExemptFromSecret(t *testing.T) {
	cfg, err := config.Parse([]byte(`{
		"mode": "client",
		"api_listen": "127.0.0.1:0",
		"api_secret": "super-secret-token",
		"inbounds": [{ "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:0" }],
		"outbounds": [{ "tag": "direct", "type": "direct" }],
		"route": { "rules": [], "final": "direct" }
	}`))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := eng.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	api := bound["api"]
	resp, err := http.Get(api + "/ui/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Kwik Board") {
		t.Fatalf("expected /ui/ 200 without secret, got %d len=%d", resp.StatusCode, len(body))
	}
	resp2, err := http.Get(api + "/health")
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected /health 401 without secret, got %d", resp2.StatusCode)
	}
}
