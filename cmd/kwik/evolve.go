package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

func runEvolveCommand(args []string) {
	fs := flag.NewFlagSet("evolve", flag.ExitOnError)
	api := fs.String("api", "http://127.0.0.1:10811", "Kwik control API base URL")
	secret := fs.String("secret", "", "optional api_secret token")
	apply := fs.Bool("apply", false, "back up config, apply rule, dry-run validate, and hot-reload")
	rawJSON := fs.Bool("json", false, "emit compact JSON output")
	_ = fs.Parse(args)
	intent := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if intent == "" {
		log.Fatal(`usage: kwik evolve [-api url] [-secret tok] [-apply] [-json] "<intent>"`)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	data, code, err := apiRequest(client, http.MethodPost, strings.TrimRight(*api, "/")+"/config/evolve", *secret, map[string]any{
		"intent": intent,
		"apply":  *apply,
	})
	if err != nil {
		log.Fatalf("evolve failed: %v", err)
	}
	emitJSONOutput(data, *rawJSON)
	if code >= 400 {
		os.Exit(1)
	}
}

// runMCPRemoteCommand bridges local stdin/stdout JSON-RPC 2.0 MCP traffic to a remote Kwik node's
// /ktp-mcp endpoint using bearer token authentication (auth_token or "mcp"-scoped KTP Grant).
func runMCPRemoteCommand(args []string) {
	fs := flag.NewFlagSet("mcp-remote", flag.ExitOnError)
	endpoint := fs.String("url", "", "remote Kwik KTP/1 MCP URL (e.g. https://edge.example.com/ktp-mcp)")
	token := fs.String("token", "", "KTP auth_token or mcp-scoped grant secret")
	timeout := fs.Duration("timeout", 20*time.Second, "per-request HTTP timeout")
	_ = fs.Parse(args)
	target := strings.TrimSpace(*endpoint)
	if target == "" {
		log.Fatal("usage: kwik mcp-remote -url <http(s)://host/ktp-mcp> [-token <secret>]")
	}
	if !strings.HasSuffix(target, "/ktp-mcp") && !strings.HasSuffix(target, "/mcp") {
		target = strings.TrimRight(target, "/") + "/ktp-mcp"
	}
	tok := strings.TrimSpace(*token)
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("KWIK_MCP_TOKEN"))
	}

	client := &http.Client{Timeout: *timeout}
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		req, err := http.NewRequest(http.MethodPost, target, bytes.NewBufferString(line))
		if err != nil {
			fmt.Fprintf(os.Stderr, "mcp-remote request error: %v\n", err)
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
			req.Header.Set("X-Kwikr-Token", tok)
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(os.Stdout, `{"jsonrpc":"2.0","error":{"code":-32000,"message":%q}}`+"\n", err.Error())
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		trimmed := bytes.TrimSpace(body)
		if resp.StatusCode == http.StatusAccepted || len(trimmed) == 0 {
			continue
		}
		if resp.StatusCode >= 400 {
			fmt.Fprintf(os.Stdout, `{"jsonrpc":"2.0","error":{"code":-32001,"message":%q}}`+"\n", fmt.Sprintf("HTTP %d: %s", resp.StatusCode, string(trimmed)))
			continue
		}
		fmt.Println(string(trimmed))
	}
	if err := sc.Err(); err != nil {
		log.Fatalf("mcp-remote stdin error: %v", err)
	}
}
