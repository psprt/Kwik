package main

import (
	"testing"
	"time"
)

func TestBenchMeasureSpliceVsTUN(t *testing.T) {
	r1, err := measurePath("tcp-splice", 1<<20,
		func() (time.Duration, error) { return benchTCPZeroCopy(1 << 20) },
		func() ([]time.Duration, error) { return benchTCPLatency(5) },
	)
	if err != nil || r1.ThroughputMiBS <= 0 || r1.LatencyP50MS < 0 {
		t.Fatalf("tcp-splice bench failed: res=%+v err=%v", r1, err)
	}
	r2, err := measurePath("tun-userspace", 512<<10,
		func() (time.Duration, error) { return benchTUNStack(512 << 10) },
		func() ([]time.Duration, error) { return benchTUNLatency(20) },
	)
	if err != nil || r2.ThroughputMiBS <= 0 || r2.LatencyP50MS < 0 {
		t.Fatalf("tun-userspace bench failed: res=%+v err=%v", r2, err)
	}
}
