package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/engine"
	"github.com/psprt/kwik/pkg/kpp"
	"github.com/psprt/kwik/pkg/ruleset"
	"github.com/psprt/kwik/pkg/sub"
	"github.com/psprt/kwik/pkg/transport"
)

const version = "0.4.0-m4 (Route A-Lite · KPP/1 + SS/2022 + AnyTLS + TUIC v5 + Hysteria2 + TUN + SRS + KTP/1)"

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
		listen := fs.String("listen", "127.0.0.1:7890", "local mixed inbound listen address")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() < 1 {
			log.Fatal("usage: kwik import-uri [-listen 127.0.0.1:7890] <uri>")
		}
		cfg, err := buildClientConfigFromURI(fs.Arg(0), *listen)
		if err != nil {
			log.Fatalf("import failed: %v", err)
		}
		b, _ := json.MarshalIndent(cfg, "", "  ")
		fmt.Println(string(b))
	case "quick":
		fs := flag.NewFlagSet("quick", flag.ExitOnError)
		uri := fs.String("u", "", "airport / KPP share URI")
		listen := fs.String("l", "127.0.0.1:7890", "local mixed SOCKS5+HTTP listen address")
		_ = fs.Parse(os.Args[2:])
		if *uri == "" {
			log.Fatal("usage: kwik quick -u <uri> [-l 127.0.0.1:7890]")
		}
		cfg, err := buildClientConfigFromURI(*uri, *listen)
		if err != nil {
			log.Fatalf("quick URI error: %v", err)
		}
		runEngine(cfg)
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
		_ = fs.Parse(os.Args[2:])
		if *cfgPath == "" {
			log.Fatal("usage: kwik check -c <config.jsonc>")
		}
		cfg, err := config.LoadFile(*cfgPath)
		if err != nil {
			log.Fatalf("config invalid: %v", err)
		}
		fmt.Printf("OK: mode=%s inbounds=%d outbounds=%d rule_sets=%d rules=%d final=%s kwikr=%v\n",
			cfg.Mode, len(cfg.Inbounds), len(cfg.Outbounds), len(cfg.Route.RuleSets), len(cfg.Route.Rules), cfg.Route.Final,
			cfg.Kwikr != nil && cfg.Kwikr.Enabled)
	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		cfgPath := fs.String("c", "", "path to JSONC config file")
		_ = fs.Parse(os.Args[2:])
		if *cfgPath == "" {
			log.Fatal("usage: kwik run -c <config.jsonc>")
		}
		cfg, err := config.LoadFile(*cfgPath)
		if err != nil {
			log.Fatalf("load config: %v", err)
		}
		runEngine(cfg)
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

func runEngine(cfg *config.Config) {
	eng, err := engine.New(cfg)
	if err != nil {
		log.Fatalf("init engine: %v", err)
	}
	bound, err := eng.Start()
	if err != nil {
		log.Fatalf("start engine: %v", err)
	}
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
	fmt.Println("  run -c <config.jsonc>          Start Kwik client or server")
	fmt.Println("  quick -u <uri> [-l addr]       Start local mixed proxy straight from a node URI")
	fmt.Println("  import-uri [-listen addr] <uri> Convert an airport URI into JSONC client config")
	fmt.Println("  ruleset-info <file>            Inspect transparent proxy .srs / .list / .jsonc rule-set")
	fmt.Println("  check -c <config.jsonc>        Validate JSONC configuration")
	fmt.Println("  keygen                         Generate KPP/1 PSK + REALITY X25519 keypair")
	fmt.Println("  parse-uri <uri>                Parse airport / KPP share URI")
	fmt.Println("  version                        Print version and protocol info")
}
