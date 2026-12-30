package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/engine"
	"github.com/psprt/kwik/pkg/kpp"
)

const version = "0.1.0-m1 (KPP/1)"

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
			log.Fatalf("keygen failed: %v", err)
		}
		fmt.Println(psk)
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
	fmt.Println("  keygen                   Generate a 256-bit KPP/1 PSK")
	fmt.Println("  version                  Print version and protocol info")
}
