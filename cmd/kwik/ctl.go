package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func apiRequest(client *http.Client, method, endpoint, secret string, body any) ([]byte, int, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, endpoint, r)
	if err != nil {
		return nil, 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if secret != "" {
		req.Header.Set("X-Kwik-Secret", secret)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return data, resp.StatusCode, err
}

func emitJSONOutput(data []byte, rawJSON bool) {
	if rawJSON {
		var compact bytes.Buffer
		if json.Compact(&compact, data) == nil {
			fmt.Println(compact.String())
			return
		}
		fmt.Println(strings.TrimSpace(string(data)))
		return
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, data, "", "  ") == nil {
		fmt.Println(pretty.String())
	} else {
		fmt.Println(strings.TrimSpace(string(data)))
	}
}

func runCtlCommand(args []string) {
	fs := flag.NewFlagSet("ctl", flag.ExitOnError)
	api := fs.String("api", "http://127.0.0.1:10811", "Kwik control API base URL")
	secret := fs.String("secret", "", "optional api_secret token")
	rawJSON := fs.Bool("json", false, "emit compact machine-readable JSON")
	_ = fs.Parse(args)
	base := strings.TrimRight(*api, "/")
	rest := fs.Args()
	if len(rest) == 0 {
		log.Fatal("usage: kwik ctl [-api url] [-secret tok] [-json] <status|groups|mode [name]|conns [-outbound tag] [-host s] [-network tcp|udp]|kill <id>|trace <id> [-follow]|mitm rules [list|add|del]|dlp [stats|events]|llm [stats|calls]|sandbox [audit|grants|grant|approvals|decide]|cassette [status|record <path>|replay <path>|stop]|evolve [-apply] <intent>|subscriptions [status|refresh [tag]]|cache [status|flush [fakeip|all]]|ebpf [status]|bench [run|history]|captures|logs|reload|select <group> <member>|gateway [on|off]|metrics|probe [outbound]|flush-fakeip|doctor [host]>")
	}

	client := &http.Client{Timeout: 12 * time.Second}
	action := strings.ToLower(rest[0])
	var (
		data []byte
		code int
		err  error
	)
	switch action {
	case "status", "health":
		data, code, err = apiRequest(client, http.MethodGet, base+"/health", *secret, nil)
	case "mode":
		if len(rest) == 1 {
			data, code, err = apiRequest(client, http.MethodGet, base+"/mode", *secret, nil)
		} else {
			data, code, err = apiRequest(client, http.MethodPost, base+"/mode", *secret, map[string]string{"mode": rest[1]})
		}
	case "conns", "connections":
		runCtlConns(client, base, *secret, *rawJSON, rest[1:])
		return
	case "kill":
		if len(rest) < 2 {
			log.Fatal("usage: kwik ctl kill <id|all>")
		}
		data, code, err = apiRequest(client, http.MethodPost, base+"/connections/kill", *secret, map[string]string{"id": rest[1]})
	case "logs", "requests":
		data, code, err = apiRequest(client, http.MethodGet, base+"/requests?limit=50", *secret, nil)
	case "reload":
		data, code, err = apiRequest(client, http.MethodPost, base+"/reload", *secret, map[string]any{})
	case "select":
		if len(rest) < 3 {
			log.Fatal("usage: kwik ctl select <group> <member>")
		}
		data, code, err = apiRequest(client, http.MethodPost, base+"/select", *secret, map[string]string{"group": rest[1], "outbound": rest[2]})
	case "gateway":
		if len(rest) == 1 {
			data, code, err = apiRequest(client, http.MethodGet, base+"/gateway", *secret, nil)
		} else {
			enabled := rest[1] == "on" || rest[1] == "true" || rest[1] == "1"
			data, code, err = apiRequest(client, http.MethodPost, base+"/gateway", *secret, map[string]bool{"enabled": enabled})
		}
	case "metrics":
		data, code, err = apiRequest(client, http.MethodGet, base+"/metrics", *secret, nil)
		if err != nil {
			log.Fatalf("ctl metrics failed: %v", err)
		}
		fmt.Print(string(data))
		if code >= 400 {
			os.Exit(1)
		}
		return
	case "probe":
		ob := ""
		if len(rest) >= 2 {
			ob = rest[1]
		}
		ep := base + "/probe"
		if ob != "" {
			ep += "?outbound=" + url.QueryEscape(ob)
		}
		data, code, err = apiRequest(client, http.MethodGet, ep, *secret, nil)
	case "groups", "proxies":
		data, code, err = apiRequest(client, http.MethodGet, base+"/proxies", *secret, nil)
	case "trace":
		runCtlTrace(client, base, *secret, *rawJSON, rest[1:])
		return
	case "mitm":
		runCtlMITM(client, base, *secret, *rawJSON, rest[1:])
		return
	case "subscriptions", "subs":
		subAct := "status"
		if len(rest) >= 2 {
			subAct = strings.ToLower(rest[1])
		}
		switch subAct {
		case "status", "list", "ls":
			data, code, err = apiRequest(client, http.MethodGet, base+"/subscriptions", *secret, nil)
		case "refresh", "update":
			ep := base + "/subscriptions/refresh"
			if len(rest) >= 3 && strings.TrimSpace(rest[2]) != "" {
				ep += "?tag=" + url.QueryEscape(rest[2])
			}
			data, code, err = apiRequest(client, http.MethodPost, ep, *secret, map[string]any{})
		default:
			log.Fatalf("unknown subscriptions action %q (use status or refresh [tag])", subAct)
		}
	case "cache":
		subAct := "status"
		if len(rest) >= 2 {
			subAct = strings.ToLower(rest[1])
		}
		switch subAct {
		case "status":
			data, code, err = apiRequest(client, http.MethodGet, base+"/cache/status", *secret, nil)
		case "flush", "clear":
			scope := "all"
			if len(rest) >= 3 {
				scope = strings.ToLower(rest[2])
			}
			if scope == "fakeip" {
				data, code, err = apiRequest(client, http.MethodPost, base+"/cache/fakeip/flush", *secret, map[string]any{})
			} else {
				data, code, err = apiRequest(client, http.MethodPost, base+"/cache/flush", *secret, map[string]any{})
			}
		default:
			log.Fatalf("unknown cache action %q (use status or flush [fakeip|all])", subAct)
		}
	case "ebpf":
		subAct := "status"
		if len(rest) >= 2 {
			subAct = strings.ToLower(rest[1])
		}
		if subAct != "status" {
			log.Fatalf("unknown ebpf action %q (use status)", subAct)
		}
		data, code, err = apiRequest(client, http.MethodGet, base+"/ebpf/status", *secret, nil)
	case "bench":
		subAct := "run"
		if len(rest) >= 2 {
			subAct = strings.ToLower(rest[1])
		}
		switch subAct {
		case "history", "hist", "list":
			data, code, err = apiRequest(client, http.MethodGet, base+"/bench/history", *secret, nil)
		case "run":
			data, code, err = apiRequest(client, http.MethodPost, base+"/bench", *secret, map[string]any{})
		default:
			log.Fatalf("unknown bench action %q (use run or history)", subAct)
		}
	case "captures":
		data, code, err = apiRequest(client, http.MethodGet, base+"/mitm/captures?limit=50", *secret, nil)
	case "dlp":
		subAct := "stats"
		if len(rest) >= 2 {
			subAct = strings.ToLower(rest[1])
		}
		if subAct == "events" || subAct == "log" {
			data, code, err = apiRequest(client, http.MethodGet, base+"/dlp/events?limit=50", *secret, nil)
		} else {
			data, code, err = apiRequest(client, http.MethodGet, base+"/dlp/stats", *secret, nil)
		}
	case "llm":
		subAct := "stats"
		if len(rest) >= 2 {
			subAct = strings.ToLower(rest[1])
		}
		if subAct == "calls" || subAct == "list" || subAct == "log" {
			data, code, err = apiRequest(client, http.MethodGet, base+"/llm/calls?limit=50", *secret, nil)
		} else {
			data, code, err = apiRequest(client, http.MethodGet, base+"/llm/stats", *secret, nil)
		}
	case "sandbox":
		subAct := "audit"
		if len(rest) >= 2 {
			subAct = strings.ToLower(rest[1])
		}
		switch subAct {
		case "audit":
			data, code, err = apiRequest(client, http.MethodGet, base+"/sandbox/audit?limit=50", *secret, nil)
		case "grants":
			data, code, err = apiRequest(client, http.MethodGet, base+"/sandbox/grants", *secret, nil)
		case "grant":
			if len(rest) < 3 {
				log.Fatal("usage: kwik ctl sandbox grant <domain> [ttl_sec]")
			}
			ttl := 600
			if len(rest) >= 4 {
				_, _ = fmt.Sscanf(rest[3], "%d", &ttl)
			}
			data, code, err = apiRequest(client, http.MethodPost, base+"/sandbox/grant", *secret, map[string]any{"domain": rest[2], "ttl_sec": ttl})
		case "approvals", "pending":
			data, code, err = apiRequest(client, http.MethodGet, base+"/sandbox/approvals", *secret, nil)
		case "decide", "approve", "deny":
			if subAct == "decide" {
				if len(rest) < 4 {
					log.Fatal("usage: kwik ctl sandbox decide <id> <allow_once|allow_10m|allow_1h|deny>")
				}
				data, code, err = apiRequest(client, http.MethodPost, base+"/sandbox/decide", *secret, map[string]string{"id": rest[2], "decision": rest[3]})
			} else {
				if len(rest) < 3 {
					log.Fatalf("usage: kwik ctl sandbox %s <id>", subAct)
				}
				dec := "allow_10m"
				if subAct == "deny" {
					dec = "deny"
				}
				data, code, err = apiRequest(client, http.MethodPost, base+"/sandbox/decide", *secret, map[string]string{"id": rest[2], "decision": dec})
			}
		default:
			log.Fatalf("unknown sandbox action %q", subAct)
		}
	case "cassette":
		subAct := "status"
		if len(rest) >= 2 {
			subAct = strings.ToLower(rest[1])
		}
		switch subAct {
		case "status":
			data, code, err = apiRequest(client, http.MethodGet, base+"/mitm/cassette", *secret, nil)
		case "record":
			if len(rest) < 3 {
				log.Fatal("usage: kwik ctl cassette record <path>")
			}
			data, code, err = apiRequest(client, http.MethodPost, base+"/mitm/cassette/record", *secret, map[string]string{"path": rest[2]})
		case "replay":
			if len(rest) < 3 {
				log.Fatal("usage: kwik ctl cassette replay <path>")
			}
			data, code, err = apiRequest(client, http.MethodPost, base+"/mitm/cassette/replay", *secret, map[string]string{"path": rest[2]})
		case "stop":
			data, code, err = apiRequest(client, http.MethodPost, base+"/mitm/cassette/stop", *secret, map[string]any{})
		default:
			log.Fatalf("unknown cassette action %q (use status|record|replay|stop)", subAct)
		}
	case "evolve":
		apply := false
		var parts []string
		for _, a := range rest[1:] {
			if a == "-apply" || a == "--apply" {
				apply = true
			} else {
				parts = append(parts, a)
			}
		}
		intent := strings.TrimSpace(strings.Join(parts, " "))
		if intent == "" {
			log.Fatal(`usage: kwik ctl evolve [-apply] "<intent>"`)
		}
		data, code, err = apiRequest(client, http.MethodPost, base+"/config/evolve", *secret, map[string]any{"intent": intent, "apply": apply})
	case "flush-fakeip":
		data, code, err = apiRequest(client, http.MethodPost, base+"/cache/fakeip/flush", *secret, map[string]any{})
	case "doctor":
		if len(rest) >= 2 && (rest[1] == "-system" || rest[1] == "--system" || rest[1] == "system") {
			data, code, err = apiRequest(client, http.MethodGet, base+"/doctor/system", *secret, nil)
		} else {
			host := "cloudflare.com"
			if len(rest) >= 2 {
				host = rest[1]
			}
			data, code, err = apiRequest(client, http.MethodGet, base+"/doctor?host="+url.QueryEscape(host), *secret, nil)
		}
	default:
		log.Fatalf("unknown ctl action %q", action)
	}
	if err != nil {
		log.Fatalf("ctl %s failed: %v", action, err)
	}
	emitJSONOutput(data, *rawJSON)
	if code >= 400 {
		os.Exit(1)
	}
}

type ctlConnItem struct {
	ID        string `json:"id"`
	Network   string `json:"network"`
	Host      string `json:"host"`
	Port      uint16 `json:"port"`
	Outbound  string `json:"outbound"`
	Rule      string `json:"rule,omitempty"`
	UpBytes   int64  `json:"up_bytes"`
	DownBytes int64  `json:"down_bytes"`
}

func runCtlConns(client *http.Client, base, secret string, rawJSON bool, args []string) {
	fs := flag.NewFlagSet("ctl conns", flag.ExitOnError)
	outboundFilter := fs.String("outbound", "", "filter connections by outbound tag")
	hostFilter := fs.String("host", "", "filter connections by host substring")
	netFilter := fs.String("network", "", "filter connections by network (tcp|udp)")
	_ = fs.Parse(args)

	data, code, err := apiRequest(client, http.MethodGet, base+"/connections", secret, nil)
	if err != nil {
		log.Fatalf("ctl conns failed: %v", err)
	}
	if code >= 400 {
		emitJSONOutput(data, rawJSON)
		os.Exit(1)
	}
	var snap struct {
		Connections []ctlConnItem `json:"connections"`
	}
	if err := json.Unmarshal(data, &snap); err != nil {
		emitJSONOutput(data, rawJSON)
		return
	}
	obF := strings.ToLower(strings.TrimSpace(*outboundFilter))
	hF := strings.ToLower(strings.TrimSpace(*hostFilter))
	nF := strings.ToLower(strings.TrimSpace(*netFilter))
	filtered := make([]ctlConnItem, 0, len(snap.Connections))
	for _, c := range snap.Connections {
		if obF != "" && strings.ToLower(c.Outbound) != obF {
			continue
		}
		if hF != "" && !strings.Contains(strings.ToLower(c.Host), hF) {
			continue
		}
		if nF != "" && strings.ToLower(c.Network) != nF {
			continue
		}
		filtered = append(filtered, c)
	}
	if rawJSON {
		out, _ := json.Marshal(map[string]any{"count": len(filtered), "connections": filtered})
		fmt.Println(string(out))
		return
	}
	if len(filtered) == 0 {
		fmt.Println("(no matching connections)")
		return
	}
	fmt.Printf("%-10s %-5s %-32s %-14s %8s %8s\n", "ID", "NET", "TARGET", "OUTBOUND", "TX", "RX")
	for _, c := range filtered {
		tgt := fmt.Sprintf("%s:%d", c.Host, c.Port)
		if len(tgt) > 32 {
			tgt = tgt[:29] + "..."
		}
		fmt.Printf("%-10s %-5s %-32s %-14s %8s %8s\n", c.ID, c.Network, tgt, c.Outbound, fmtBytes(c.UpBytes), fmtBytes(c.DownBytes))
	}
}

func runCtlTrace(client *http.Client, base, secret string, rawJSON bool, args []string) {
	if len(args) == 0 {
		log.Fatal("usage: kwik ctl trace <conn-id> [-follow] [-interval 300ms]")
	}
	id := ""
	restArgs := args
	if !strings.HasPrefix(args[0], "-") {
		id = args[0]
		restArgs = args[1:]
	}
	fs := flag.NewFlagSet("ctl trace", flag.ExitOnError)
	follow := fs.Bool("follow", false, "poll trace continuously until connection closes")
	interval := fs.Duration("interval", 300*time.Millisecond, "poll interval in -follow mode")
	_ = fs.Parse(restArgs)
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	if id == "" {
		log.Fatal("usage: kwik ctl trace <conn-id> [-follow] [-interval 300ms]")
	}
	ep := base + "/connections/" + url.PathEscape(id) + "/trace"
	if !*follow {
		data, code, err := apiRequest(client, http.MethodGet, ep, secret, nil)
		if err != nil {
			log.Fatalf("ctl trace failed: %v", err)
		}
		emitJSONOutput(data, rawJSON)
		if code >= 400 {
			os.Exit(1)
		}
		return
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	seenEvents := 0
	seenSubs := 0
	seenOnce := false
	poll := func() bool {
		data, code, err := apiRequest(client, http.MethodGet, ep, secret, nil)
		if err != nil {
			fmt.Fprintf(os.Stderr, "trace poll error: %v\n", err)
			return false
		}
		if code == http.StatusNotFound {
			if seenOnce {
				return true
			}
			emitJSONOutput(data, rawJSON)
			return true
		}
		if code >= 400 {
			emitJSONOutput(data, rawJSON)
			return true
		}
		seenOnce = true
		var parsed struct {
			Trace struct {
				ClosedAt string            `json:"closed_at"`
				Events   []json.RawMessage `json:"events"`
			} `json:"trace"`
			ClosedAt    string            `json:"closed_at"`
			Events      []json.RawMessage `json:"events"`
			SubRequests []json.RawMessage `json:"sub_requests"`
		}
		if err := json.Unmarshal(data, &parsed); err != nil {
			return false
		}
		events := parsed.Events
		if len(events) == 0 && len(parsed.Trace.Events) > 0 {
			events = parsed.Trace.Events
		}
		closedAt := parsed.ClosedAt
		if closedAt == "" {
			closedAt = parsed.Trace.ClosedAt
		}
		for ; seenEvents < len(events); seenEvents++ {
			if rawJSON {
				fmt.Printf(`{"kind":"event","data":%s}`+"\n", string(events[seenEvents]))
			} else {
				fmt.Printf("[event] %s\n", string(events[seenEvents]))
			}
		}
		for ; seenSubs < len(parsed.SubRequests); seenSubs++ {
			if rawJSON {
				fmt.Printf(`{"kind":"sub_request","data":%s}`+"\n", string(parsed.SubRequests[seenSubs]))
			} else {
				fmt.Printf("[sub]   %s\n", string(parsed.SubRequests[seenSubs]))
			}
		}
		return closedAt != ""
	}

	if poll() {
		return
	}
	iv := *interval
	if iv < 50*time.Millisecond {
		iv = 50 * time.Millisecond
	}
	tk := time.NewTicker(iv)
	defer tk.Stop()
	for {
		select {
		case <-sigCh:
			return
		case <-tk.C:
			if poll() {
				return
			}
		}
	}
}

func runCtlMITM(client *http.Client, base, secret string, rawJSON bool, args []string) {
	if len(args) == 0 || strings.ToLower(args[0]) != "rules" {
		log.Fatal("usage: kwik ctl mitm rules [list | add <json|flags> | del <name>]")
	}
	sub := "list"
	rest := args[1:]
	if len(rest) > 0 {
		sub = strings.ToLower(rest[0])
		rest = rest[1:]
	}
	var (
		data []byte
		code int
		err  error
	)
	switch sub {
	case "list", "ls":
		data, code, err = apiRequest(client, http.MethodGet, base+"/mitm/rules", secret, nil)
	case "del", "delete", "rm":
		if len(rest) < 1 {
			log.Fatal("usage: kwik ctl mitm rules del <name>")
		}
		data, code, err = apiRequest(client, http.MethodDelete, base+"/mitm/rules?name="+url.QueryEscape(rest[0]), secret, nil)
	case "add":
		if len(rest) == 1 && strings.HasPrefix(strings.TrimSpace(rest[0]), "{") {
			var rule map[string]any
			if jerr := json.Unmarshal([]byte(rest[0]), &rule); jerr != nil {
				log.Fatalf("invalid rule JSON: %v", jerr)
			}
			data, code, err = apiRequest(client, http.MethodPost, base+"/mitm/rules", secret, rule)
		} else {
			fs := flag.NewFlagSet("ctl mitm rules add", flag.ExitOnError)
			name := fs.String("name", "", "rule name")
			matchURL := fs.String("match-url", "", "URL regex to match")
			action := fs.String("action", "", "optional action (redirect, reject, reject-200, reject-tinygif, mock)")
			hdrName := fs.String("header-name", "", "response header name to set")
			hdrVal := fs.String("header-value", "", "response header value to set")
			bodyFind := fs.String("body-find", "", "literal response body substring to replace")
			bodyReplace := fs.String("body-replace", "", "replacement text")
			mockStatus := fs.Int("mock-status", 200, "mock HTTP status code")
			mockBody := fs.String("mock-body", "", "mock HTTP response body")
			_ = fs.Parse(rest)
			if *matchURL == "" {
				log.Fatal("usage: kwik ctl mitm rules add '<json>' | -name n -match-url regex [-action a] [-header-name k -header-value v] [-body-find a -body-replace b] [-mock-status 200 -mock-body s]")
			}
			rule := map[string]any{
				"name":      *name,
				"match_url": *matchURL,
			}
			if *action != "" {
				rule["action"] = *action
			}
			if *hdrName != "" {
				rule["response_headers"] = []map[string]any{
					{"op": "set", "name": *hdrName, "value": *hdrVal},
				}
			}
			if *bodyFind != "" {
				rule["response_body_replace"] = []map[string]any{
					{"pattern": *bodyFind, "replace": *bodyReplace},
				}
			}
			if *action == "mock" || *mockBody != "" {
				rule["action"] = "mock"
				rule["mock_status"] = *mockStatus
				rule["mock_body"] = *mockBody
			}
			data, code, err = apiRequest(client, http.MethodPost, base+"/mitm/rules", secret, rule)
		}
	default:
		log.Fatalf("unknown mitm rules action %q (use list, add, or del)", sub)
	}
	if err != nil {
		log.Fatalf("ctl mitm rules %s failed: %v", sub, err)
	}
	emitJSONOutput(data, rawJSON)
	if code >= 400 {
		os.Exit(1)
	}
}

func runTopCommand(args []string) {
	fs := flag.NewFlagSet("top", flag.ExitOnError)
	api := fs.String("api", "http://127.0.0.1:10811", "Kwik control API base URL")
	secret := fs.String("secret", "", "optional api_secret token")
	interval := fs.Duration("interval", 1*time.Second, "refresh interval")
	_ = fs.Parse(args)
	base := strings.TrimRight(*api, "/")
	client := &http.Client{Timeout: 5 * time.Second}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	var prevUp, prevDown int64
	render := func() {
		hb, _, err := apiRequest(client, http.MethodGet, base+"/health", *secret, nil)
		if err != nil {
			fmt.Printf("\033[2J\033[HKwik Top — %s (error: %v)\n", base, err)
			return
		}
		var h struct {
			Version           string `json:"version"`
			Mode              string `json:"mode"`
			UptimeSec         int64  `json:"uptime_sec"`
			ActiveConnections int    `json:"active_connections"`
			TotalConnections  uint64 `json:"total_connections"`
			TotalUpBytes      int64  `json:"total_up_bytes"`
			TotalDownBytes    int64  `json:"total_down_bytes"`
			GatewayActive     bool   `json:"gateway_active"`
			ReloadCount       uint64 `json:"reload_count"`
		}
		_ = json.Unmarshal(hb, &h)
		sec := interval.Seconds()
		if sec <= 0 {
			sec = 1
		}
		txRate := float64(h.TotalUpBytes-prevUp) / sec
		rxRate := float64(h.TotalDownBytes-prevDown) / sec
		if prevUp == 0 && prevDown == 0 {
			txRate, rxRate = 0, 0
		}
		prevUp, prevDown = h.TotalUpBytes, h.TotalDownBytes

		cb, _, _ := apiRequest(client, http.MethodGet, base+"/connections", *secret, nil)
		var cSnap struct {
			Connections []struct {
				ID        string `json:"id"`
				Network   string `json:"network"`
				Host      string `json:"host"`
				Port      uint16 `json:"port"`
				Outbound  string `json:"outbound"`
				UpBytes   int64  `json:"up_bytes"`
				DownBytes int64  `json:"down_bytes"`
			} `json:"connections"`
		}
		_ = json.Unmarshal(cb, &cSnap)

		fmt.Printf("\033[2J\033[HKwik %s [%s] | up=%ds | gateway=%v | reloads=%d\n", h.Version, h.Mode, h.UptimeSec, h.GatewayActive, h.ReloadCount)
		fmt.Printf("Conns: %d active / %d total | TX: %s (%s/s) | RX: %s (%s/s)\n",
			h.ActiveConnections, h.TotalConnections, fmtBytes(h.TotalUpBytes), fmtBytes(int64(txRate)), fmtBytes(h.TotalDownBytes), fmtBytes(int64(rxRate)))
		fmt.Println(strings.Repeat("-", 74))
		fmt.Printf("%-8s %-5s %-30s %-12s %8s %8s\n", "ID", "NET", "TARGET", "OUTBOUND", "TX", "RX")
		for i, c := range cSnap.Connections {
			if i >= 18 {
				fmt.Printf("... (%d more)\n", len(cSnap.Connections)-i)
				break
			}
			tgt := fmt.Sprintf("%s:%d", c.Host, c.Port)
			if len(tgt) > 30 {
				tgt = tgt[:27] + "..."
			}
			fmt.Printf("%-8s %-5s %-30s %-12s %8s %8s\n", c.ID, c.Network, tgt, c.Outbound, fmtBytes(c.UpBytes), fmtBytes(c.DownBytes))
		}
	}

	render()
	tk := time.NewTicker(*interval)
	defer tk.Stop()
	for {
		select {
		case <-sigCh:
			return
		case <-tk.C:
			render()
		}
	}
}

func fmtBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1fGiB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1fMiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1fKiB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%dB", b)
	}
}
