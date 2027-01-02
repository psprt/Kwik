package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/engine"
	"github.com/psprt/kwik/pkg/kpp"
	"github.com/psprt/kwik/pkg/mcp"
	"github.com/psprt/kwik/pkg/mitm"
	"github.com/psprt/kwik/pkg/nlrule"
	"github.com/psprt/kwik/pkg/outbound"
	"github.com/psprt/kwik/pkg/ruleset"
	"github.com/psprt/kwik/pkg/sub"
	"github.com/psprt/kwik/pkg/transport"
)

const version = "1.0.0-beta.2 (KPP/1 + Full Protocols + HTTPUpgrade/gRPC + Dual-Stack TUN/FakeIPv6 + MITM Diffs + ConnTrace + Controller API + OpenWrt + MCP)"

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return fmt.Sprint([]string(*s)) }
func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func loadConfigWithOverrides(path, profile string, sets []string) (*config.Config, error) {
	if profile == "" && len(sets) == 0 {
		return config.LoadFile(path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if profile != "" {
		raw, err = config.ApplyProfile(raw, profile)
		if err != nil {
			return nil, err
		}
	}
	if len(sets) > 0 {
		raw, err = config.ApplyOverrides(raw, sets)
		if err != nil {
			return nil, err
		}
	}
	return config.Parse(raw)
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	switch cmd {
	case "version", "-v", "--version":
		fmt.Printf("kwik %s\n", version)
	case "keygen":
		psk, err := kpp.GeneratePSK()
		if err != nil {
			log.Fatalf("keygen psk failed: %v", err)
		}
		kp, err := transport.GenerateRealityKeypair()
		if err != nil {
			log.Fatalf("keygen reality failed: %v", err)
		}
		fmt.Printf("PSK:        %s\n", psk)
		fmt.Printf("PublicKey:  %s\n", kp.PublicKey)
		fmt.Printf("PrivateKey: %s\n", kp.PrivateKey)
		fmt.Printf("ShortID:    %s\n", kp.ShortID)
	case "ca":
		if len(os.Args) < 3 || os.Args[2] != "init" {
			log.Fatal("usage: kwik ca init [-cert kwik-ca.crt] [-key kwik-ca.key] [-cn \"Kwik Local MITM Root CA\"]")
		}
		fs := flag.NewFlagSet("ca init", flag.ExitOnError)
		certPath := fs.String("cert", "kwik-ca.crt", "output Root CA certificate PEM path")
		keyPath := fs.String("key", "kwik-ca.key", "output Root CA private key PEM path")
		cn := fs.String("cn", "Kwik Local MITM Root CA", "Root CA common name")
		_ = fs.Parse(os.Args[3:])
		ca, err := mitm.GenerateCA(*certPath, *keyPath, *cn)
		if err != nil {
			log.Fatalf("ca init failed: %v", err)
		}
		fmt.Printf("CA cert:     %s\nCA key:      %s\nFingerprint: %s\n", *certPath, *keyPath, ca.Fingerprint())
	case "parse-uri":
		if len(os.Args) < 3 {
			log.Fatal("usage: kwik parse-uri <uri>")
		}
		n, err := sub.ParseURI(os.Args[2])
		if err != nil {
			log.Fatalf("parse failed: %v", err)
		}
		b, _ := json.MarshalIndent(n, "", "  ")
		fmt.Println(string(b))
	case "import-uri":
		fs := flag.NewFlagSet("import-uri", flag.ExitOnError)
		listen := fs.String("listen", "127.0.0.1:10810", "local mixed inbound listen address")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() < 1 {
			log.Fatal("usage: kwik import-uri [-listen 127.0.0.1:10810] <uri>")
		}
		cfg, err := buildClientConfigFromURI(fs.Arg(0), *listen)
		if err != nil {
			log.Fatalf("import failed: %v", err)
		}
		b, _ := json.MarshalIndent(cfg, "", "  ")
		fmt.Println(string(b))
	case "quick":
		fs := flag.NewFlagSet("quick", flag.ExitOnError)
		uri := fs.String("u", "", "node / KPP share URI")
		listen := fs.String("l", "127.0.0.1:10810", "local mixed SOCKS5+HTTP listen address")
		_ = fs.Parse(os.Args[2:])
		if *uri == "" {
			log.Fatal("usage: kwik quick -u <uri> [-l 127.0.0.1:10810]")
		}
		cfg, err := buildClientConfigFromURI(*uri, *listen)
		if err != nil {
			log.Fatalf("quick URI error: %v", err)
		}
		runEngine(cfg, "", "", nil)
	case "test":
		fs := flag.NewFlagSet("test", flag.ExitOnError)
		cfgPath := fs.String("c", "", "path to JSONC config file")
		uri := fs.String("u", "", "node / KPP share URI")
		outbound := fs.String("outbound", "", "outbound tag to probe (default: route.final)")
		probeURL := fs.String("url", "http://cp.cloudflare.com/generate_204", "URL to probe through outbound")
		wantIP := fs.Bool("ip", false, "shorthand for -url http://api.ipify.org")
		matchTarget := fs.String("match", "", "test route decision for host[:port] without network I/O")
		_ = fs.Parse(os.Args[2:])
		if *cfgPath == "" && *uri == "" {
			log.Fatal("usage: kwik test (-c <config.jsonc> | -u <uri>) [-outbound tag] [-url http://...] [-ip] [-match host[:port]]")
		}
		var cfg *config.Config
		var err error
		if *cfgPath != "" {
			cfg, err = config.LoadFile(*cfgPath)
		} else {
			cfg, err = buildClientConfigFromURI(*uri, "127.0.0.1:10810")
		}
		if err != nil {
			log.Fatalf("load config failed: %v", err)
		}
		eng, err := engine.New(cfg)
		if err != nil {
			log.Fatalf("init engine failed: %v", err)
		}
		defer eng.Close()
		if *matchTarget != "" {
			host, portStr, merr := net.SplitHostPort(*matchTarget)
			var port uint16
			if merr != nil {
				host = *matchTarget
			} else if p, perr := strconv.Atoi(portStr); perr == nil && p > 0 && p <= 65535 {
				port = uint16(p)
			}
			tag := eng.MatchRoute(host, port, "tcp", "")
			fmt.Printf("MATCH target=%s outbound=%s\n", *matchTarget, tag)
			return
		}
		targetURL := *probeURL
		if *wantIP {
			targetURL = "http://api.ipify.org"
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		res := eng.ProbeOutbound(ctx, *outbound, targetURL)
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
		if !res.OK {
			os.Exit(1)
		}
	case "nl-rule":
		if len(os.Args) < 3 {
			log.Fatal(`usage: kwik nl-rule "<intent>"`)
		}
		res, err := nlrule.Compile(os.Args[2])
		if err != nil {
			log.Fatalf("nl-rule failed: %v", err)
		}
		fmt.Printf("// %s\n%s\n", res.Summary, res.JSONC)
	case "sub-import":
		fs := flag.NewFlagSet("sub-import", flag.ExitOnError)
		listen := fs.String("listen", "127.0.0.1:10810", "local mixed inbound listen address")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() < 1 {
			log.Fatal("usage: kwik sub-import [-listen 127.0.0.1:10810] <subscription-url>")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		nodes, err := sub.FetchSubscription(ctx, fs.Arg(0), 15*time.Second)
		if err != nil {
			log.Fatalf("fetch subscription failed: %v", err)
		}
		cfg, err := sub.BuildClientConfigFromNodes(nodes, *listen)
		if err != nil {
			log.Fatalf("build config failed: %v", err)
		}
		b, _ := json.MarshalIndent(cfg, "", "  ")
		fmt.Println(string(b))
	case "ssh-proxy":
		fs := flag.NewFlagSet("ssh-proxy", flag.ExitOnError)
		server := fs.String("server", "", "KTP Shell server address (host:port)")
		target := fs.String("target", "", "named ssh target declared in server kwikr.ssh_targets")
		token := fs.String("token", "", "auth token or scoped grant secret (scope: ssh)")
		trans := fs.String("transport", "ws+tls", "outer transport: ws | ws+tls | ws+utls | ws+reality")
		sni := fs.String("sni", "", "TLS server name override")
		fp := fs.String("fp", "", "uTLS fingerprint (chrome, firefox, safari, ios)")
		insecure := fs.Bool("insecure", false, "skip TLS certificate verification")
		_ = fs.Parse(os.Args[2:])
		if *server == "" || *target == "" {
			log.Fatal("usage: kwik ssh-proxy -server host:port -target <name> [-token tok] [-transport ws+tls]")
		}
		log.SetOutput(os.Stderr)
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		stream, err := outbound.DialNamedSSH(ctx, outbound.KTPExitOptions{
			Tag:    "ssh-proxy",
			Server: *server,
			Token:  *token,
			Outer: transport.OuterOptions{
				Transport:   *trans,
				ServerName:  *sni,
				Fingerprint: *fp,
				Insecure:    *insecure,
			},
		}, *target)
		if err != nil {
			log.Fatalf("ssh-proxy connect failed: %v", err)
		}
		defer stream.Close()
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(stream, os.Stdin); done <- struct{}{} }()
		go func() { _, _ = io.Copy(os.Stdout, stream); done <- struct{}{} }()
		select {
		case <-done:
		case <-ctx.Done():
		}
	case "mcp":
		fs := flag.NewFlagSet("mcp", flag.ExitOnError)
		cfgPath := fs.String("c", "", "path to JSONC config file")
		_ = fs.Parse(os.Args[2:])
		if *cfgPath == "" {
			log.Fatal("usage: kwik mcp -c <config.jsonc>")
		}
		// Never write logs to stdout in stdio MCP mode.
		log.SetOutput(os.Stderr)
		cfg, err := config.LoadFile(*cfgPath)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
		eng, err := engine.New(cfg)
		if err != nil {
			log.Fatalf("init engine: %v", err)
		}
		defer eng.Close()
		srv := mcp.NewServer(eng)
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		if err := srv.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil && ctx.Err() == nil {
			log.Fatalf("mcp server error: %v", err)
		}
	case "ruleset-info":
		if len(os.Args) < 3 {
			log.Fatal("usage: kwik ruleset-info <path.srs|.list|.jsonc>")
		}
		rs, err := ruleset.LoadFile(os.Args[2], "")
		if err != nil {
			log.Fatalf("load rule-set failed: %v", err)
		}
		st := rs.Stats()
		fmt.Printf("format=%s version=%d rules=%d domains=%d ip_ranges=%d keywords=%d regexes=%d\n",
			st.Format, st.Version, st.Rules, st.Domains, st.IPRanges, st.Keywords, st.Regexes)
	case "check":
		fs := flag.NewFlagSet("check", flag.ExitOnError)
		cfgPath := fs.String("c", "", "path to JSONC config file")
		profile := fs.String("profile", "", "optional profile override name from top-level profiles")
		var sets stringSliceFlag
		fs.Var(&sets, "set", "override key=value (repeatable, dot-path supported)")
		_ = fs.Parse(os.Args[2:])
		if *cfgPath == "" {
			log.Fatal("usage: kwik check -c <config.jsonc> [--profile name] [--set key=val]")
		}
		cfg, err := loadConfigWithOverrides(*cfgPath, *profile, sets)
		if err != nil {
			log.Fatalf("config invalid: %v", err)
		}
		fmt.Printf("OK: mode=%s inbounds=%d outbounds=%d rule_sets=%d rules=%d final=%s kwikr=%v low_memory=%v\n",
			cfg.Mode, len(cfg.Inbounds), len(cfg.Outbounds), len(cfg.Route.RuleSets), len(cfg.Route.Rules), cfg.Route.Final,
			cfg.Kwikr != nil && cfg.Kwikr.Enabled, cfg.LowMemory)
	case "fmt":
		fs := flag.NewFlagSet("fmt", flag.ExitOnError)
		writeInPlace := fs.Bool("w", false, "write formatted output back to file")
		checkOnly := fs.Bool("check", false, "exit non-zero if file is not formatted")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() < 1 {
			log.Fatal("usage: kwik fmt [-w] [-check] <file.jsonc> [more.jsonc...]")
		}
		if !*writeInPlace && !*checkOnly && fs.NArg() > 1 {
			log.Fatal("kwik fmt without -w or -check accepts a single file")
		}
		needsFmt := false
		for _, path := range fs.Args() {
			raw, err := os.ReadFile(path)
			if err != nil {
				log.Fatalf("read %s: %v", path, err)
			}
			formatted, err := config.FormatJSONC(raw)
			if err != nil {
				log.Fatalf("format %s: %v", path, err)
			}
			if *checkOnly {
				if !bytes.Equal(raw, formatted) {
					fmt.Fprintf(os.Stderr, "%s needs formatting\n", path)
					needsFmt = true
				}
				continue
			}
			if *writeInPlace {
				if err := os.WriteFile(path, formatted, 0o644); err != nil {
					log.Fatalf("write %s: %v", path, err)
				}
				continue
			}
			_, _ = os.Stdout.Write(formatted)
		}
		if needsFmt {
			os.Exit(1)
		}
	case "doctor":
		fs := flag.NewFlagSet("doctor", flag.ExitOnError)
		apiURL := fs.String("api", "http://127.0.0.1:10811", "control API base URL")
		secret := fs.String("secret", "", "optional control API secret")
		sysMode := fs.Bool("system", false, "run full system health audit with fix recommendations")
		rawJSON := fs.Bool("json", false, "emit compact JSON output")
		_ = fs.Parse(os.Args[2:])
		var u string
		if *sysMode {
			u = fmt.Sprintf("%s/doctor/system", *apiURL)
		} else {
			if fs.NArg() < 1 {
				log.Fatal("usage: kwik doctor [-api url] [-secret tok] [-system] [-json] [domain[:port]]")
			}
			target := fs.Arg(0)
			host, portStr, merr := net.SplitHostPort(target)
			port := 443
			if merr != nil {
				host = target
			} else if p, perr := strconv.Atoi(portStr); perr == nil && p > 0 && p <= 65535 {
				port = p
			}
			u = fmt.Sprintf("%s/doctor?host=%s&port=%d", *apiURL, url.QueryEscape(host), port)
		}
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			log.Fatalf("doctor request: %v", err)
		}
		if *secret != "" {
			req.Header.Set("X-Kwik-Secret", *secret)
		}
		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			log.Fatalf("doctor failed: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if *sysMode && !*rawJSON {
			var rep struct {
				OverallStatus string `json:"overall_status"`
				Checks        []struct {
					Component string `json:"component"`
					Status    string `json:"status"`
					Summary   string `json:"summary"`
					Fix       string `json:"fix"`
				} `json:"checks"`
				Recommendations []string `json:"recommendations"`
			}
			if json.Unmarshal(body, &rep) == nil && len(rep.Checks) > 0 {
				fmt.Printf("Kwik System Doctor — overall=%s\n", rep.OverallStatus)
				for _, c := range rep.Checks {
					badge := "[OK]  "
					if c.Status == "warn" {
						badge = "[WARN]"
					} else if c.Status == "error" {
						badge = "[ERR] "
					}
					fmt.Printf("%s %-14s %s\n", badge, c.Component, c.Summary)
					if c.Fix != "" {
						fmt.Printf("       Fix: %s\n", c.Fix)
					}
				}
				if resp.StatusCode != http.StatusOK || rep.OverallStatus == "error" {
					os.Exit(1)
				}
				return
			}
		}
		fmt.Println(string(body))
		if resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
	case "diff":
		runDiffCommand(os.Args[2:])
	case "evolve":
		runEvolveCommand(os.Args[2:])
	case "mcp-remote":
		runMCPRemoteCommand(os.Args[2:])
	case "ctl":
		runCtlCommand(os.Args[2:])
	case "top":
		runTopCommand(os.Args[2:])
	case "bench":
		runBenchCommand(os.Args[2:])
	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		cfgPath := fs.String("c", "", "path to JSONC config file")
		profile := fs.String("profile", "", "optional profile override name from top-level profiles")
		var sets stringSliceFlag
		fs.Var(&sets, "set", "override key=value (repeatable, dot-path supported)")
		_ = fs.Parse(os.Args[2:])
		if *cfgPath == "" {
			log.Fatal("usage: kwik run -c <config.jsonc> [--profile name] [--set key=val]")
		}
		cfg, err := loadConfigWithOverrides(*cfgPath, *profile, sets)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
		runEngine(cfg, *cfgPath, *profile, sets)
	default:
		printUsage()
		os.Exit(1)
	}
}

func buildClientConfigFromURI(uri, listen string) (*config.Config, error) {
	n, err := sub.ParseURI(uri)
	if err != nil {
		return nil, err
	}
	ob, err := n.ToOutbound("proxy")
	if err != nil {
		return nil, err
	}
	cfg := &config.Config{
		Mode:     "client",
		LogLevel: "info",
		Inbounds: []config.Inbound{
			{Tag: "mixed-in", Type: "mixed", Listen: listen},
		},
		Outbounds: []config.Outbound{
			ob,
			{Tag: "direct", Type: "direct"},
			{Tag: "block", Type: "block"},
		},
		Route: config.Route{
			Rules: []config.Rule{
				{IPCIDR: []string{"127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16"}, Outbound: "direct"},
			},
			Final: "proxy",
		},
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func runEngine(cfg *config.Config, cfgPath, profile string, sets []string) {
	eng, err := engine.New(cfg)
	if err != nil {
		log.Fatalf("init engine: %v", err)
	}
	if cfgPath != "" {
		eng.SetConfigSource(cfgPath, profile, sets)
	}
	bound, err := eng.Start()
	if err != nil {
		log.Fatalf("start engine: %v", err)
	}
	stopReload := setupReloadSignal(eng)
	defer stopReload()
	for tag, addr := range bound {
		log.Printf("[kwik] started %s inbound %q on %s", cfg.Mode, tag, addr)
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	log.Printf("[kwik] shutting down...")
	_ = eng.Close()
}

func printUsage() {
	fmt.Println("Usage: kwik <command> [options]")
	fmt.Println("  run -c <config.jsonc>          Start Kwik client or server (SIGHUP reloads rules)")
	fmt.Println("  ctl [-api url] [-json] <act>   Live control (status, mode, conns, trace, mitm rules, subscriptions, cache, ebpf, bench, reload)")
	fmt.Println("  diff [opts] <a.jsonc> <b.jsonc> Structural JSONC config or profile diff")
	fmt.Println("  top [-api url] [-interval 1s]  Live terminal traffic & connection monitor")
	fmt.Println("  bench [-mb 32] [-json]         Loopback splice(2) vs userspace TUN benchmark")
	fmt.Println("  test (-c cfg | -u uri) [opts]  Probe outbound latency/IP or test route match")
	fmt.Println("  quick -u <uri> [-l addr]       Start local mixed proxy straight from a node URI (default :10810)")
	fmt.Println("  import-uri [-listen addr] <uri> Convert a node URI into JSONC client config")
	fmt.Println("  ssh-proxy -server h:p -target n OpenSSH ProxyCommand over KTP Shell (/ktp-ssh)")
	fmt.Println("  mcp -c <config.jsonc>          Run zero-dependency stdio MCP control server")
	fmt.Println("  mcp-remote -url <u/ktp-mcp>    Bridge stdio MCP to a remote Kwik node over KTP/1")
	fmt.Println("  evolve [-apply] \"<intent>\"     Compile & safely apply intent-driven config evolution")
	fmt.Println("  nl-rule \"<intent>\"             Compile natural-language intent into a JSONC route rule")
	fmt.Println("  sub-import [-listen addr] <url> Fetch subscription URL and emit JSONC with sticky urltest")
	fmt.Println("  ruleset-info <file>            Inspect binary .srs / .list / .jsonc rule-set")
	fmt.Println("  check -c <config.jsonc>        Validate JSONC configuration")
	fmt.Println("  fmt [-w] [-check] <file.jsonc> Format JSONC preserving comments")
	fmt.Println("  doctor [-api url] [-system] [host] Diagnose route/DNS/dial or full system health")
	fmt.Println("  keygen                         Generate KPP/1 PSK + REALITY X25519 keypair")
	fmt.Println("  parse-uri <uri>                Parse node / KPP share URI")
	fmt.Println("  version                        Print version and protocol info")
}
