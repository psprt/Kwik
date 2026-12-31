package main

import (
	"context"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/engine"
)

//go:embed ui/*
var uiFS embed.FS

const desktopVersion = "0.6.1-alpha.1"

func starterConfig() string {
	return `{
  "mode": "client",
  "log_level": "info",
  "api_listen": "127.0.0.1:10811",
  "dns": {
    "fakeip_enabled": true,
    "fakeip_cidr": "198.18.0.0/15",
    "upstream": "223.5.5.5:53"
  },
  "inbounds": [
    { "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:10810" }
  ],
  "outbounds": [
    { "tag": "direct", "type": "direct" },
    { "tag": "block", "type": "block" }
  ],
  "route": {
    "rules": [
      { "ip_cidr": ["127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16"], "outbound": "direct" }
    ],
    "final": "direct"
  }
}
`
}

func defaultConfigPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "kwik-desktop.jsonc"
	}
	return filepath.Join(dir, "kwik", "config.jsonc")
}

func buildDesktopHandler(eng *engine.Engine, cfgPath, apiURL string) (http.Handler, error) {
	subFS, err := fs.Sub(uiFS, "ui")
	if err != nil {
		return nil, err
	}
	fileSrv := http.FileServer(http.FS(subFS))
	mux := http.NewServeMux()
	mux.HandleFunc("/desktop/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method {
		case http.MethodGet:
			data, _ := os.ReadFile(cfgPath)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":      true,
				"version": desktopVersion,
				"path":    cfgPath,
				"api_url": apiURL,
				"content": string(data),
			})
		case http.MethodPut, http.MethodPost:
			var req struct {
				Content string `json:"content"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "invalid json"})
				return
			}
			if _, err := config.Parse([]byte(req.Content)); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
				return
			}
			if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
				return
			}
			if err := os.WriteFile(cfgPath, []byte(req.Content), 0o600); err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
				return
			}
			res, err := eng.ReloadRules(r.Context())
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "reload": res})
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	mux.Handle("/", fileSrv)
	return mux, nil
}

func launchAppWindow(url string) {
	candidates := []string{"chromium", "chromium-browser", "google-chrome", "msedge"}
	for _, bin := range candidates {
		if path, err := exec.LookPath(bin); err == nil {
			_ = exec.Command(path, "--app="+url).Start()
			return
		}
	}
	switch runtime.GOOS {
	case "darwin":
		_ = exec.Command("open", url).Start()
	case "windows":
		_ = exec.Command("cmd", "/c", "start", "", url).Start()
	default:
		_ = exec.Command("xdg-open", url).Start()
	}
}

func main() {
	cfgFlag := flag.String("c", "", "path to JSONC config file (created if missing)")
	uiListen := flag.String("ui-listen", "127.0.0.1:10819", "desktop GUI HTTP listen address")
	noBrowser := flag.Bool("no-browser", false, "do not launch desktop app window automatically")
	showVer := flag.Bool("version", false, "print desktop version")
	flag.Parse()

	if *showVer {
		fmt.Printf("kwik-desktop %s\n", desktopVersion)
		return
	}

	cfgPath := *cfgFlag
	if cfgPath == "" {
		cfgPath = defaultConfigPath()
	}
	if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0o755); err != nil {
			log.Fatalf("create config dir: %v", err)
		}
		if err := os.WriteFile(cfgPath, []byte(starterConfig()), 0o600); err != nil {
			log.Fatalf("write starter config: %v", err)
		}
		log.Printf("[kwik-desktop] created starter config at %s", cfgPath)
	}

	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		log.Fatalf("load config %s: %v", cfgPath, err)
	}
	if cfg.APIListen == "" {
		cfg.APIListen = "127.0.0.1:10811"
	}

	eng, err := engine.New(cfg)
	if err != nil {
		log.Fatalf("init engine: %v", err)
	}
	eng.SetConfigPath(cfgPath)
	bound, err := eng.Start()
	if err != nil {
		log.Fatalf("start engine: %v", err)
	}
	defer eng.Close()

	apiURL := bound["api"]
	handler, err := buildDesktopHandler(eng, cfgPath, apiURL)
	if err != nil {
		log.Fatalf("init UI: %v", err)
	}
	ln, err := net.Listen("tcp", *uiListen)
	if err != nil {
		log.Fatalf("ui listen %s: %v", *uiListen, err)
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()

	uiURL := "http://" + ln.Addr().String()
	log.Printf("[kwik-desktop] %s ready — UI: %s | API: %s | Config: %s", desktopVersion, uiURL, apiURL, cfgPath)
	if !*noBrowser {
		launchAppWindow(uiURL)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
