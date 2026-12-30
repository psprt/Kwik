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
	"github.com/psprt/kwik/pkg/sub"
	"github.com/psprt/kwik/pkg/transport"
)

const version = "0.2.0-m2 (KPP/1 · uTLS/REALITY + QUIC/H3)"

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
		fmt.Printf("OK: mode=%s inbounds=%d outbounds=%d rules=%d final=%s\n",
			cfg.Mode, len(cfg.Inbounds), len(cfg.Outbounds), len(cfg.Route.Rules), cfg.Route.Final)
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
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("Usage: kwik <command> [options]")
	fmt.Println("  run -c <config.jsonc>    Start Kwik client or server")
	fmt.Println("  check -c <config.jsonc>  Validate JSONC configuration")
	fmt.Println("  keygen                   Generate KPP/1 PSK + REALITY X25519 keypair")
	fmt.Println("  parse-uri <uri>          Parse airport / KPP share URI")
	fmt.Println("  version                  Print version and protocol info")
}
