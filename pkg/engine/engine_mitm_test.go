package engine

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/mitm"
)

func TestEngineMITMControlAPIAndHealth(t *testing.T) {
	cfg := &config.Config{
		Mode:      "client",
		APIListen: "127.0.0.1:0",
		MITM: &config.MITMConfig{
			Enabled:        true,
			Hostnames:      []string{"*.example.com", "-auth.example.com"},
			CaptureEnabled: true,
			Rules: []mitm.Rule{
				{
					Name:     "block-ads",
					MatchURL: `^https://ads\.example\.com/`,
					Action:   "reject-dict",
				},
			},
		},
		Inbounds: []config.Inbound{
			{Tag: "mixed-in", Type: "mixed", Listen: "127.0.0.1:0"},
		},
		Outbounds: []config.Outbound{
			{Tag: "direct", Type: "direct"},
		},
		Route: config.Route{Final: "direct"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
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
	apiURL := bound["api"]
	if !strings.HasPrefix(apiURL, "http://") {
		apiURL = "http://" + apiURL
	}

	// 1. /mitm/status
	r, err := http.Get(apiURL + "/mitm/status")
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	_ = json.NewDecoder(r.Body).Decode(&st)
	_ = r.Body.Close()
	if st["configured"] != true || st["enabled"] != true {
		t.Fatalf("unexpected /mitm/status: %+v", st)
	}

	// 2. /mitm/ca.crt returns PEM certificate
	rCert, err := http.Get(apiURL + "/mitm/ca.crt")
	if err != nil {
		t.Fatal(err)
	}
	certBytes, _ := io.ReadAll(rCert.Body)
	_ = rCert.Body.Close()
	if rCert.StatusCode != 200 || !strings.Contains(string(certBytes), "BEGIN CERTIFICATE") {
		t.Fatalf("unexpected /mitm/ca.crt: %d %q", rCert.StatusCode, string(certBytes))
	}

	// 3. /mitm/toggle disables runtime MITM
	rTog, err := http.Post(apiURL+"/mitm/toggle", "application/json", bytes.NewBufferString(`{"enabled":false}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = rTog.Body.Close()
	if eng.mitm.Enabled() {
		t.Fatal("expected MITM disabled after toggle")
	}

	// 4. DELETE /mitm/captures succeeds
	req, _ := http.NewRequest(http.MethodDelete, apiURL+"/mitm/captures", nil)
	rDel, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = rDel.Body.Close()
	if rDel.StatusCode != 200 {
		t.Fatalf("expected 200 on DELETE /mitm/captures, got %d", rDel.StatusCode)
	}
}
