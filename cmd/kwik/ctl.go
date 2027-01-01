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

func runCtlCommand(args []string) {
	fs := flag.NewFlagSet("ctl", flag.ExitOnError)
	api := fs.String("api", "http://127.0.0.1:10811", "Kwik control API base URL")
	secret := fs.String("secret", "", "optional api_secret token")
	_ = fs.Parse(args)
	base := strings.TrimRight(*api, "/")
	rest := fs.Args()
	if len(rest) == 0 {
		log.Fatal("usage: kwik ctl [-api url] [-secret tok] <status|groups|mode [name]|conns|kill <id>|trace <id>|captures|logs|reload|select <group> <member>|gateway [on|off]|metrics|probe [outbound]|flush-fakeip|doctor [host]>")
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
		data, code, err = apiRequest(client, http.MethodGet, base+"/connections", *secret, nil)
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
		if len(rest) < 2 {
			log.Fatal("usage: kwik ctl trace <conn-id>")
		}
		data, code, err = apiRequest(client, http.MethodGet, base+"/connections/"+url.PathEscape(rest[1])+"/trace", *secret, nil)
	case "captures":
		data, code, err = apiRequest(client, http.MethodGet, base+"/mitm/captures?limit=50", *secret, nil)
	case "flush-fakeip":
		data, code, err = apiRequest(client, http.MethodPost, base+"/cache/fakeip/flush", *secret, map[string]any{})
	case "doctor":
		host := "cloudflare.com"
		if len(rest) >= 2 {
			host = rest[1]
		}
		data, code, err = apiRequest(client, http.MethodGet, base+"/doctor?host="+url.QueryEscape(host), *secret, nil)
	default:
		log.Fatalf("unknown ctl action %q", action)
	}
	if err != nil {
		log.Fatalf("ctl %s failed: %v", action, err)
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, data, "", "  ") == nil {
		fmt.Println(pretty.String())
	} else {
		fmt.Println(strings.TrimSpace(string(data)))
	}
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
