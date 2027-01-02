package engine

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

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

func TestShouldFakeCaseInsensitiveDirectAndDNSRuleSets(t *testing.T) {
	cfg, err := config.Parse([]byte(`{
		"mode": "client",
		"dns": {
			"fakeip_enabled": true,
			"fakeip_cidr": "198.18.0.0/15",
			"upstream": "223.5.5.5:53"
		},
		"inbounds": [{ "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:0" }],
		"outbounds": [
			{ "tag": "Direct", "type": "direct" },
			{ "tag": "Block", "type": "block" }
		],
		"route": {
			"rules": [
				{ "domain_suffix": ["cn"], "outbound": "Direct" },
				{ "domain_suffix": ["ads.invalid"], "outbound": "Block" }
			],
			"final": "Direct"
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	if eng.dnsSrv == nil {
		t.Fatal("expected dnsSrv initialized")
	}
	// Make a minimal DNS A query for example.cn; should NOT return 198.18.x.x Fake-IP.
	// Build wire query for example.cn (type A=1, class IN=1).
	var q []byte
	q = append(q, 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	q = append(q, 7)
	q = append(q, "example"...)
	q = append(q, 2)
	q = append(q, "cn"...)
	q = append(q, 0x00, 0x00, 0x01, 0x00, 0x01)
	resp, _ := eng.dnsSrv.HandlePacket(q)
	if len(resp) > 0 && bytes.Contains(resp, []byte{198, 18}) {
		t.Fatalf("expected capital Direct domain not to receive Fake-IP 198.18.x.x")
	}
}

func TestProbeOutboundHTTPSWrapsNonNetConn(t *testing.T) {
	// Ensure wrapping a bare io.ReadWriteCloser with rwcNetConnAdapter lets tls.Client emit a real ClientHello.
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	defer r1.Close()
	defer w1.Close()
	defer r2.Close()
	defer w2.Close()

	gotHello := make(chan byte, 1)
	go func() {
		var hdr [5]byte
		if _, err := io.ReadFull(r2, hdr[:]); err == nil {
			gotHello <- hdr[0]
		}
		_ = r2.Close()
		_ = w1.Close()
	}()
	nc := &rwcNetConnAdapter{ReadWriteCloser: struct {
		io.Reader
		io.Writer
		io.Closer
	}{r1, w2, w2}}
	tc := tls.Client(nc, &tls.Config{ServerName: "example.com", MinVersion: tls.VersionTLS12})
	_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
	_ = tc.Handshake()
	select {
	case recType := <-gotHello:
		if recType != 0x16 {
			t.Fatalf("expected TLS Handshake record type 0x16, got 0x%02x", recType)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for TLS ClientHello over rwcNetConnAdapter")
	}
}
