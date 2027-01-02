package engine

import (
	"context"
	_ "embed"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/psprt/kwik/pkg/bench"
	"github.com/psprt/kwik/pkg/mitm"
)

//go:embed ui/index.html
var embeddedBoardHTML []byte

// ProbeGroup concurrently probes all members of groupTag and updates their health/latency.
func (e *Engine) ProbeGroup(ctx context.Context, groupTag, probeURL string) map[string]int64 {
	g, ok := e.groups[groupTag]
	if !ok {
		return map[string]int64{}
	}
	if probeURL == "" {
		probeURL = g.ProbeURL
	}
	out := make(map[string]int64, len(g.Members))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, m := range g.Members {
		wg.Add(1)
		go func(member string) {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			res := e.ProbeOutbound(pCtx, member, probeURL)
			var lat int64
			if res.OK {
				lat = res.LatencyMS
				g.RecordProbe(member, true, lat)
			} else {
				g.MarkFailed(member)
			}
			mu.Lock()
			out[member] = lat
			mu.Unlock()
		}(m)
	}
	wg.Wait()
	return out
}

func (e *Engine) securityWarnings() []string {
	var warns []string
	isWildcard := func(addr string) bool {
		if strings.HasPrefix(addr, ":") {
			return true
		}
		h, _, err := net.SplitHostPort(addr)
		if err != nil {
			h = addr
		}
		h = strings.Trim(h, "[]")
		return h == "" || h == "0.0.0.0" || h == "::"
	}
	for _, in := range e.cfg.Inbounds {
		if in.Type == "mixed" || in.Type == "http" || in.Type == "socks" {
			if isWildcard(in.Listen) {
				hasTLS := (in.TLS != nil && in.TLS.Enabled) || in.TLSCert != "" || in.AutoTLS
				if len(in.Users) == 0 {
					warns = append(warns, "inbound "+in.Tag+" ("+in.Listen+") is bound to wildcard without authentication")
				} else if !hasTLS {
					warns = append(warns, "inbound "+in.Tag+" ("+in.Listen+") exposes Basic/SOCKS5 credentials without TLS")
				}
			}
		}
	}
	if e.cfg.APIListen != "" && isWildcard(e.cfg.APIListen) && e.cfg.APIAuthSecret == "" {
		warns = append(warns, "api_listen ("+e.cfg.APIListen+") is bound to wildcard without api_secret")
	}
	if e.cfg.Controller != nil && e.cfg.Controller.ExternalController != "" && isWildcard(e.cfg.Controller.ExternalController) && e.cfg.Controller.Secret == "" {
		warns = append(warns, "controller.external_controller ("+e.cfg.Controller.ExternalController+") is bound to wildcard without secret")
	}
	return warns
}

func (e *Engine) controllerProxiesMap() map[string]any {
	proxies := make(map[string]any)
	for _, o := range e.cfg.Outbounds {
		if g, ok := e.groups[o.Tag]; ok {
			snap := g.Snapshot()
			all := make([]string, 0, len(snap.Members))
			hist := make([]map[string]any, 0)
			for _, m := range snap.Members {
				all = append(all, m.Tag)
				if m.LatencyMS > 0 {
					hist = append(hist, map[string]any{"delay": m.LatencyMS, "time": time.Now().Format(time.RFC3339)})
				}
			}
			tName := "Selector"
			switch snap.Type {
			case "urltest":
				tName = "URLTest"
			case "fallback":
				tName = "Fallback"
			case "smart":
				tName = "Smart"
			case "load-balance":
				tName = "LoadBalance"
			}
			proxies[o.Tag] = map[string]any{
				"name":    o.Tag,
				"type":    tName,
				"now":     snap.Active,
				"all":     all,
				"history": hist,
				"udp":     true,
			}
			continue
		}
		proxies[o.Tag] = map[string]any{
			"name":    o.Tag,
			"type":    o.Type,
			"history": []any{},
			"udp":     o.Type != "http" && o.Type != "ssh",
		}
	}
	return proxies
}

func (e *Engine) registerControllerAPI(mux *http.ServeMux, writeJSON func(http.ResponseWriter, int, any)) {
	// Embedded standalone Kwik Board UI (same-origin /ui/ avoids iOS Safari Mixed Content!)
	uiDir := ""
	if e.cfg.Controller != nil {
		uiDir = strings.TrimSpace(e.cfg.Controller.ExternalUI)
	}
	serveBoard := func(w http.ResponseWriter, r *http.Request) {
		if uiDir != "" && !strings.EqualFold(uiDir, "builtin") && !strings.EqualFold(uiDir, "ui") {
			rel := strings.TrimPrefix(r.URL.Path, "/ui")
			rel = strings.TrimPrefix(rel, "/")
			if rel == "" {
				rel = "index.html"
			}
			full := filepath.Join(uiDir, filepath.Clean(rel))
			if st, err := os.Stat(full); err == nil && !st.IsDir() {
				http.ServeFile(w, r, full)
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(embeddedBoardHTML)
	}
	mux.HandleFunc("/ui", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ui" {
			serveBoard(w, r)
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("/ui/", serveBoard)

	// Standard External Controller endpoints
	mux.HandleFunc("/version", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"version": "Kwik " + kwikVersion,
			"meta":    true,
			"kwik":    true,
		})
	})
	mux.HandleFunc("/rules", func(w http.ResponseWriter, _ *http.Request) {
		rt := e.rt.Load()
		if rt == nil {
			writeJSON(w, http.StatusOK, map[string]any{"rules": []any{}})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"rules": rt.RulesSummary()})
	})
	mux.HandleFunc("/proxies", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"proxies": e.controllerProxiesMap()})
	})
	mux.HandleFunc("/proxies/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/proxies/")
		if strings.HasSuffix(rest, "/delay") {
			name, _ := url.PathUnescape(strings.TrimSuffix(rest, "/delay"))
			ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
			defer cancel()
			res := e.ProbeOutbound(ctx, name, r.URL.Query().Get("url"))
			if !res.OK {
				writeJSON(w, http.StatusGatewayTimeout, map[string]any{"message": res.Error})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"delay": res.LatencyMS})
			return
		}
		name, _ := url.PathUnescape(rest)
		if r.Method == http.MethodPut {
			var body struct {
				Name string `json:"name"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"message": "invalid json"})
				return
			}
			if err := e.SelectOutbound(name, body.Name); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"message": err.Error()})
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		pm := e.controllerProxiesMap()
		item, ok := pm[name]
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"message": "proxy not found"})
			return
		}
		writeJSON(w, http.StatusOK, item)
	})
	mux.HandleFunc("/group/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/group/")
		if strings.HasSuffix(rest, "/delay") {
			name, _ := url.PathUnescape(strings.TrimSuffix(rest, "/delay"))
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			defer cancel()
			writeJSON(w, http.StatusOK, e.ProbeGroup(ctx, name, r.URL.Query().Get("url")))
			return
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("/dns/query", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSpace(r.URL.Query().Get("name"))
		if name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"message": "name required"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"Status": 2, "Answer": []any{}, "Error": err.Error()})
			return
		}
		answers := make([]map[string]any, 0, len(ips))
		for _, ip := range ips {
			rt := 1
			if ip.Is6() {
				rt = 28
			}
			answers = append(answers, map[string]any{"name": name, "type": rt, "TTL": 60, "data": ip.String()})
		}
		writeJSON(w, http.StatusOK, map[string]any{"Status": 0, "Answer": answers})
	})
	mux.HandleFunc("/cache/fakeip/flush", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		if e.dnsSrv != nil {
			e.dnsSrv.FlushFakeIP()
		}
		if e.cacheStore != nil {
			e.cacheStore.ClearFakeIP()
			_ = e.cacheStore.Flush(true)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("/cache/status", func(w http.ResponseWriter, _ *http.Request) {
		st := e.cacheStore.Stats()
		st["dns_fakeip_enabled"] = e.fakeIP != nil
		st["dns_fakeip6_enabled"] = e.fakeIP6 != nil
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cache": st})
	})
	mux.HandleFunc("/cache/flush", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		if e.dnsSrv != nil {
			e.dnsSrv.FlushFakeIP()
		}
		if e.cacheStore != nil {
			e.cacheStore.ClearFakeIP()
			e.cacheStore.ClearDNSCache()
			_ = e.cacheStore.Flush(true)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cache": e.cacheStore.Stats()})
	})
	mux.HandleFunc("/bench/history", func(w http.ResponseWriter, _ *http.Request) {
		e.benchMu.Lock()
		hist := append([]bench.Report(nil), e.benchHistory...)
		e.benchMu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "history": hist})
	})
	mux.HandleFunc("/bench", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		opts := bench.Options{SizeMB: 4, TUNMB: 1, LatIters: 15}
		if r.Body != nil {
			var req bench.Options
			if json.NewDecoder(r.Body).Decode(&req) == nil {
				if req.SizeMB > 0 {
					opts.SizeMB = req.SizeMB
				}
				if req.TUNMB > 0 {
					opts.TUNMB = req.TUNMB
				}
				if req.LatIters > 0 {
					opts.LatIters = req.LatIters
				}
			}
		}
		if opts.SizeMB > 16 {
			opts.SizeMB = 16
		}
		if opts.TUNMB > 4 {
			opts.TUNMB = 4
		}
		if opts.LatIters > 50 {
			opts.LatIters = 50
		}
		rep := bench.Run(opts)
		e.benchMu.Lock()
		e.benchHistory = append(e.benchHistory, rep)
		if len(e.benchHistory) > 20 {
			e.benchHistory = append([]bench.Report(nil), e.benchHistory[len(e.benchHistory)-20:]...)
		}
		hist := append([]bench.Report(nil), e.benchHistory...)
		e.benchMu.Unlock()
		if e.cacheStore != nil {
			rawItems := make([]json.RawMessage, 0, len(hist))
			for _, h := range hist {
				if b, merr := json.Marshal(h); merr == nil {
					rawItems = append(rawItems, b)
				}
			}
			e.cacheStore.SetBenchHistory(rawItems)
			go func() { _ = e.cacheStore.Flush(false) }()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": rep, "history": hist})
	})
	// Live MITM rule CRUD
	mux.HandleFunc("/mitm/rules", func(w http.ResponseWriter, r *http.Request) {
		if e.mitm == nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "mitm not configured"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, map[string]any{"rules": e.mitm.Rules()})
		case http.MethodPost:
			var rule mitm.Rule
			if err := json.NewDecoder(r.Body).Decode(&rule); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid json"})
				return
			}
			if err := e.mitm.AddRule(rule); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rules_count": len(e.mitm.Rules())})
		case http.MethodDelete:
			name := r.URL.Query().Get("name")
			removed := e.mitm.DeleteRule(name)
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": removed})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		}
	})
	// Note: /connections/trace and /connections/subrequests handled by extending /connections/ below via helper
	_ = strconv.Itoa
}

func (e *Engine) handleConnSubpath(w http.ResponseWriter, r *http.Request, writeJSON func(http.ResponseWriter, int, any)) bool {
	rest := strings.TrimPrefix(r.URL.Path, "/connections/")
	if strings.HasSuffix(rest, "/trace") {
		id := strings.TrimSuffix(rest, "/trace")
		tr, ok := e.tracker.Trace(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "trace not found"})
			return true
		}
		subs := []mitm.CaptureEntry{}
		if e.mitm != nil {
			subs = e.mitm.CapturesByConnID(id)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "trace": tr, "sub_requests": subs})
		return true
	}
	if strings.HasSuffix(rest, "/subrequests") {
		id := strings.TrimSuffix(rest, "/subrequests")
		subs := []mitm.CaptureEntry{}
		if e.mitm != nil {
			subs = e.mitm.CapturesByConnID(id)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "sub_requests": subs})
		return true
	}
	return false
}
