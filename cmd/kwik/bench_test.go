package main

import (
	"testing"

	"github.com/psprt/kwik/pkg/bench"
)

func TestBenchMeasureSpliceVsTUN(t *testing.T) {
	rep := bench.Run(bench.Options{SizeMB: 1, TUNMB: 1, LatIters: 20})
	if len(rep.Results) != 2 {
		t.Fatalf("expected 2 benchmark results, got %d", len(rep.Results))
	}
	for _, r := range rep.Results {
		if r.ThroughputMiBS <= 0 || r.LatencyP50MS < 0 {
			t.Fatalf("invalid benchmark result for %s: %+v", r.Path, r)
		}
	}
	if rep.ThroughputRatioSpliceTUN <= 0 {
		t.Fatalf("expected positive throughput ratio, got %f", rep.ThroughputRatioSpliceTUN)
	}
}
