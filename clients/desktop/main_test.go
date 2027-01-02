package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/engine"
)

func TestDesktopEmbeddedUIAndConfigReload(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.jsonc")
	raw := starterConfig()
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	cfg.APIListen = "127.0.0.1:0"
	cfg.Inbounds[0].Listen = "127.0.0.1:0"
	eng, err := engine.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	eng.SetConfigPath(cfgPath)
	bound, err := eng.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	h, err := buildDesktopHandler(eng, cfgPath, bound["api"])
	if err != nil {
		t.Fatal(err)
	}

	// 1. Embedded HTML served at /
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Kwik Board") {
		t.Fatalf("unexpected UI response: code=%d", rec.Code)
	}

	// 2. GET /desktop/config returns api_url and config content
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, httptest.NewRequest(http.MethodGet, "/desktop/config", nil))
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET /desktop/config status=%d", recGet.Code)
	}
	var got map[string]any
	if err := json.Unmarshal(recGet.Body.Bytes(), &got); err != nil || got["api_url"] != bound["api"] {
		t.Fatalf("unexpected /desktop/config body: %s", recGet.Body.String())
	}

	// 3. PUT /desktop/config saves and reloads atomically
	updated := strings.Replace(raw, `"final": "direct"`, `"final": "block"`, 1)
	body, _ := json.Marshal(map[string]string{"content": updated})
	recPut := httptest.NewRecorder()
	h.ServeHTTP(recPut, httptest.NewRequest(http.MethodPut, "/desktop/config", strings.NewReader(string(body))))
	if recPut.Code != http.StatusOK {
		t.Fatalf("PUT /desktop/config status=%d body=%s", recPut.Code, recPut.Body.String())
	}
	if match := eng.MatchRoute("example.com", 443, "tcp", ""); match != "block" {
		t.Fatalf("expected reloaded final=block, got %s", match)
	}
}

func TestDesktopUISyncedWithWebBoard(t *testing.T) {
	webDir := filepath.Join("..", "..", "web-board")
	entries, err := os.ReadDir(webDir)
	if err != nil {
		t.Skipf("web-board not accessible from test dir: %v", err)
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		want, err := os.ReadFile(filepath.Join(webDir, ent.Name()))
		if err != nil {
			t.Fatalf("read web-board/%s: %v", ent.Name(), err)
		}
		got, err := os.ReadFile(filepath.Join("ui", ent.Name()))
		if err != nil {
			t.Fatalf("read clients/desktop/ui/%s: %v", ent.Name(), err)
		}
		if string(want) != string(got) {
			t.Fatalf("drift detected: clients/desktop/ui/%s differs from web-board/%s", ent.Name(), ent.Name())
		}
	}
}
