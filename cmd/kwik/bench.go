package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"strings"

	"github.com/psprt/kwik/pkg/bench"
)

func runBenchCommand(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	sizeMB := fs.Int("mb", 32, "payload size in MiB for tcp-splice benchmark")
	tunMB := fs.Int("tun-mb", 4, "payload size in MiB for userspace TUN benchmark")
	latIters := fs.Int("lat-iters", 50, "round-trip iterations for p50/p95 latency probe")
	asJSON := fs.Bool("json", false, "emit benchmark results as JSON")
	_ = fs.Parse(args)

	rep := bench.Run(bench.Options{
		SizeMB:   *sizeMB,
		TUNMB:    *tunMB,
		LatIters: *latIters,
	})

	if *asJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
		return
	}

	fmt.Printf("Kwik local loopback benchmark (%s, %s)\n", rep.Platform, rep.GoVersion)
	fmt.Println("Comparing TPROXY/splice(2) zero-copy relay vs pure-Go userspace TUN (RFC 7323)")
	fmt.Println(strings.Repeat("-", 96))
	fmt.Printf("%-14s %9s %8s %8s %8s %8s %10s %9s %9s\n",
		"PATH", "MiB/s", "Gbps", "p50(ms)", "p95(ms)", "CPU(ms)", "Alloc/MiB", "HeapKiB", "RSSKiB")
	for _, r := range rep.Results {
		fmt.Printf("%-14s %9.1f %8.2f %8.3f %8.3f %8.1f %10.0f %9d %9d\n",
			r.Path, r.ThroughputMiBS, r.ThroughputGbps, r.LatencyP50MS, r.LatencyP95MS, r.CPUMS,
			r.AllocsPerMiB, r.HeapAllocKiB, r.RSSKiB)
	}
	if len(rep.Results) == 2 && rep.Results[1].ThroughputMiBS > 0 {
		fmt.Println(strings.Repeat("-", 96))
		fmt.Printf("Summary: tcp-splice is %.2fx faster than tun-userspace (MiB/s), latency p50 %.3fms vs %.3fms\n",
			rep.ThroughputRatioSpliceTUN, rep.Results[0].LatencyP50MS, rep.Results[1].LatencyP50MS)
	}
}
