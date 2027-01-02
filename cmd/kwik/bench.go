package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/ruleset"
	"github.com/psprt/kwik/pkg/tun"
)

type benchChanDevice struct {
	rx     chan []byte
	tx     chan []byte
	mtu    int
	once   sync.Once
	closed chan struct{}
}

func newBenchChanDevice(mtu, bufSize int) *benchChanDevice {
	return &benchChanDevice{
		rx:     make(chan []byte, bufSize),
		tx:     make(chan []byte, bufSize),
		mtu:    mtu,
		closed: make(chan struct{}),
	}
}

func (d *benchChanDevice) Name() string { return "bench0" }
func (d *benchChanDevice) MTU() int     { return d.mtu }

func (d *benchChanDevice) ReadPacket(buf []byte) (int, error) {
	select {
	case pkt := <-d.rx:
		return copy(buf, pkt), nil
	case <-d.closed:
		return 0, io.EOF
	}
}

func (d *benchChanDevice) WritePacket(pkt []byte) (int, error) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case d.tx <- cp:
		return len(cp), nil
	case <-d.closed:
		return 0, io.EOF
	}
}

func (d *benchChanDevice) sendToStack(pkt []byte) error {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case d.rx <- cp:
		return nil
	case <-d.closed:
		return io.EOF
	}
}

func (d *benchChanDevice) recvFromStack(timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		select {
		case pkt := <-d.tx:
			return pkt, nil
		case <-d.closed:
			return nil, io.EOF
		}
	}
	tk := time.NewTimer(timeout)
	defer tk.Stop()
	select {
	case pkt := <-d.tx:
		return pkt, nil
	case <-tk.C:
		return nil, os.ErrDeadlineExceeded
	case <-d.closed:
		return nil, io.EOF
	}
}

func (d *benchChanDevice) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

type benchResult struct {
	Path             string  `json:"path"`
	BytesMiB         float64 `json:"bytes_mib"`
	ElapsedMS        float64 `json:"elapsed_ms"`
	ThroughputMiBS   float64 `json:"throughput_mib_s"`
	ThroughputGbps   float64 `json:"throughput_gbps"`
	LatencyP50MS     float64 `json:"latency_p50_ms"`
	LatencyP95MS     float64 `json:"latency_p95_ms"`
	CPUMS            float64 `json:"cpu_ms"`
	AllocsPerMiB     float64 `json:"allocs_per_mib"`
	AllocBytesPerMiB float64 `json:"alloc_bytes_per_mib"`
	HeapAllocKiB     uint64  `json:"heap_alloc_kib"`
	RSSKiB           uint64  `json:"rss_kib"`
}

func getCPUTimeMS() float64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	user := float64(ru.Utime.Sec)*1000 + float64(ru.Utime.Usec)/1000
	sys := float64(ru.Stime.Sec)*1000 + float64(ru.Stime.Usec)/1000
	return user + sys
}

func getRSSKiB() uint64 {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		return 0
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	return pages * uint64(os.Getpagesize()) / 1024
}

func percentileMS(samples []time.Duration, p float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), samples...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(float64(len(cp)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return float64(cp[idx].Microseconds()) / 1000.0
}

func measurePath(name string, totalBytes int64, runThroughput func() (time.Duration, error), runLatency func() ([]time.Duration, error)) (benchResult, error) {
	runtime.GC()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)
	cpuBefore := getCPUTimeMS()

	elapsed, err := runThroughput()
	if err != nil {
		return benchResult{}, err
	}

	cpuAfter := getCPUTimeMS()
	runtime.ReadMemStats(&mAfter)

	latSamples, lerr := runLatency()
	if lerr != nil {
		latSamples = nil
	}

	mib := float64(totalBytes) / (1 << 20)
	sec := elapsed.Seconds()
	if sec <= 0 {
		sec = 1e-6
	}
	deltaAllocs := float64(mAfter.Mallocs - mBefore.Mallocs)
	deltaBytes := float64(mAfter.TotalAlloc - mBefore.TotalAlloc)

	return benchResult{
		Path:             name,
		BytesMiB:         mib,
		ElapsedMS:        float64(elapsed.Microseconds()) / 1000.0,
		ThroughputMiBS:   mib / sec,
		ThroughputGbps:   float64(totalBytes*8) / 1e9 / sec,
		LatencyP50MS:     percentileMS(latSamples, 0.50),
		LatencyP95MS:     percentileMS(latSamples, 0.95),
		CPUMS:            cpuAfter - cpuBefore,
		AllocsPerMiB:     deltaAllocs / mib,
		AllocBytesPerMiB: deltaBytes / mib,
		HeapAllocKiB:     mAfter.HeapAlloc / 1024,
		RSSKiB:           getRSSKiB(),
	}, nil
}

func runBenchCommand(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	sizeMB := fs.Int("mb", 32, "payload size in MiB for tcp-splice benchmark")
	tunMB := fs.Int("tun-mb", 4, "payload size in MiB for userspace TUN benchmark")
	latIters := fs.Int("lat-iters", 50, "round-trip iterations for p50/p95 latency probe")
	asJSON := fs.Bool("json", false, "emit benchmark results as JSON")
	_ = fs.Parse(args)
	if *sizeMB <= 0 {
		*sizeMB = 32
	}
	if *tunMB <= 0 {
		*tunMB = 4
	}
	if *latIters <= 0 {
		*latIters = 50
	}

	totalBytes := int64(*sizeMB) << 20
	tunBytes := int64(*tunMB) << 20
	if tunBytes > totalBytes {
		tunBytes = totalBytes
	}

	results := make([]benchResult, 0, 2)
	r1, err := measurePath("tcp-splice", totalBytes,
		func() (time.Duration, error) { return benchTCPZeroCopy(totalBytes) },
		func() ([]time.Duration, error) { return benchTCPLatency(*latIters) },
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[tcp-splice] ERROR: %v\n", err)
	} else {
		results = append(results, r1)
	}

	r2, err := measurePath("tun-userspace", tunBytes,
		func() (time.Duration, error) { return benchTUNStack(tunBytes) },
		func() ([]time.Duration, error) { return benchTUNLatency(*latIters) },
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[tun-userspace] ERROR: %v\n", err)
	} else {
		results = append(results, r2)
	}

	if *asJSON {
		out := map[string]any{
			"platform": runtime.GOOS + "/" + runtime.GOARCH,
			"go":       runtime.Version(),
			"results":  results,
		}
		if len(results) == 2 && results[1].ThroughputMiBS > 0 {
			out["throughput_ratio_splice_vs_tun"] = results[0].ThroughputMiBS / results[1].ThroughputMiBS
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(b))
		return
	}

	fmt.Printf("Kwik local loopback benchmark (%s/%s, %s)\n", runtime.GOOS, runtime.GOARCH, runtime.Version())
	fmt.Println("Comparing TPROXY/splice(2) zero-copy relay vs pure-Go userspace TUN (RFC 7323)")
	fmt.Println(strings.Repeat("-", 96))
	fmt.Printf("%-14s %9s %8s %8s %8s %8s %10s %9s %9s\n",
		"PATH", "MiB/s", "Gbps", "p50(ms)", "p95(ms)", "CPU(ms)", "Alloc/MiB", "HeapKiB", "RSSKiB")
	for _, r := range results {
		fmt.Printf("%-14s %9.1f %8.2f %8.3f %8.3f %8.1f %10.0f %9d %9d\n",
			r.Path, r.ThroughputMiBS, r.ThroughputGbps, r.LatencyP50MS, r.LatencyP95MS, r.CPUMS,
			r.AllocsPerMiB, r.HeapAllocKiB, r.RSSKiB)
	}
	if len(results) == 2 && results[1].ThroughputMiBS > 0 {
		fmt.Println(strings.Repeat("-", 96))
		fmt.Printf("Summary: tcp-splice is %.2fx faster than tun-userspace (MiB/s), latency p50 %.3fms vs %.3fms\n",
			results[0].ThroughputMiBS/results[1].ThroughputMiBS, results[0].LatencyP50MS, results[1].LatencyP50MS)
	}
}

func benchTCPZeroCopy(totalBytes int64) (time.Duration, error) {
	sinkLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer sinkLn.Close()

	relayLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer relayLn.Close()

	sinkDone := make(chan struct{})
	go func() {
		defer close(sinkDone)
		c, err := sinkLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
	}()

	go func() {
		in, err := relayLn.Accept()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp", sinkLn.Addr().String())
		if err != nil {
			_ = in.Close()
			return
		}
		inbound.RelayBidirectional(in, out)
	}()

	client, err := net.Dial("tcp", relayLn.Addr().String())
	if err != nil {
		return 0, err
	}
	chunk := make([]byte, 64*1024)
	_, _ = rand.Read(chunk)

	start := time.Now()
	var written int64
	for written < totalBytes {
		rem := totalBytes - written
		if rem > int64(len(chunk)) {
			rem = int64(len(chunk))
		}
		n, err := client.Write(chunk[:rem])
		if err != nil {
			_ = client.Close()
			return 0, err
		}
		written += int64(n)
	}
	_ = client.(*net.TCPConn).CloseWrite()
	_ = client.Close()
	<-sinkDone
	return time.Since(start), nil
}

func benchTCPLatency(iters int) ([]time.Duration, error) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer echoLn.Close()
	relayLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer relayLn.Close()

	go func() {
		c, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	go func() {
		in, err := relayLn.Accept()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp", echoLn.Addr().String())
		if err != nil {
			_ = in.Close()
			return
		}
		inbound.RelayBidirectional(in, out)
	}()

	cli, err := net.Dial("tcp", relayLn.Addr().String())
	if err != nil {
		return nil, err
	}
	defer cli.Close()
	if tc, ok := cli.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	req := []byte("KWIK-PING-32-BYTES-PAYLOAD-00001")
	resp := make([]byte, len(req))
	samples := make([]time.Duration, 0, iters)
	for i := 0; i < iters; i++ {
		t0 := time.Now()
		if _, err := cli.Write(req); err != nil {
			return samples, err
		}
		if _, err := io.ReadFull(cli, resp); err != nil {
			return samples, err
		}
		samples = append(samples, time.Since(t0))
	}
	return samples, nil
}

func benchTUNStack(totalBytes int64) (time.Duration, error) {
	dev := newBenchChanDevice(1500, 256)
	defer dev.Close()

	st := tun.NewStack(tun.StackOptions{
		Device: dev,
		DialTCP: func(_ ruleset.MatchMeta) (io.ReadWriteCloser, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				_, _ = io.Copy(io.Discard, c2)
			}()
			return c1, nil
		},
	})
	st.Start()
	defer st.Close()

	src := [4]byte{172, 24, 0, 2}
	dst := [4]byte{198, 51, 100, 10}
	syn := tun.BuildIPv4TCPOpts(src, dst, 40001, 443, 1, 0, tun.TCPSYN, 65535, tun.TCPOptions{
		MSS:           1460,
		WScale:        6,
		SACKPermitted: true,
	}, nil)
	if err := dev.sendToStack(syn); err != nil {
		return 0, err
	}

	synAck, err := dev.recvFromStack(2 * time.Second)
	if err != nil {
		return 0, err
	}
	ipPkt, _, err := tun.ParseIPv4(synAck)
	if err != nil {
		return 0, err
	}
	th, err := tun.ParseTCP(ipPkt.Payload)
	if err != nil {
		return 0, err
	}
	ack := tun.BuildIPv4TCP(src, dst, 40001, 443, 2, th.Seq+1, tun.TCPACK, 65535, 0, nil)
	_ = dev.sendToStack(ack)

	stopDrain := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopDrain:
				return
			case <-dev.tx:
			}
		}
	}()

	payload := make([]byte, 1400)
	binary.BigEndian.PutUint64(payload[:8], 0x4b57494b42454e43)
	start := time.Now()
	seq := uint32(2)
	var sent int64
	for sent < totalBytes {
		rem := totalBytes - sent
		if rem > int64(len(payload)) {
			rem = int64(len(payload))
		}
		seg := tun.BuildIPv4TCP(src, dst, 40001, 443, seq, th.Seq+1, tun.TCPPSH|tun.TCPACK, 65535, 0, payload[:rem])
		if err := dev.sendToStack(seg); err != nil {
			close(stopDrain)
			wg.Wait()
			return 0, err
		}
		seq += uint32(rem)
		sent += rem
	}
	elapsed := time.Since(start)
	close(stopDrain)
	wg.Wait()
	return elapsed, nil
}

func benchTUNLatency(iters int) ([]time.Duration, error) {
	dev := newBenchChanDevice(1500, 256)
	defer dev.Close()

	st := tun.NewStack(tun.StackOptions{
		Device: dev,
		DialTCP: func(_ ruleset.MatchMeta) (io.ReadWriteCloser, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				_, _ = io.Copy(c2, c2)
			}()
			return c1, nil
		},
	})
	st.Start()
	defer st.Close()

	src := [4]byte{172, 24, 0, 2}
	dst := [4]byte{198, 51, 100, 11}
	syn := tun.BuildIPv4TCPOpts(src, dst, 40002, 443, 1, 0, tun.TCPSYN, 65535, tun.TCPOptions{
		MSS:    1460,
		WScale: 6,
	}, nil)
	if err := dev.sendToStack(syn); err != nil {
		return nil, err
	}
	synAck, err := dev.recvFromStack(2 * time.Second)
	if err != nil {
		return nil, err
	}
	ipPkt, _, err := tun.ParseIPv4(synAck)
	if err != nil {
		return nil, err
	}
	th, err := tun.ParseTCP(ipPkt.Payload)
	if err != nil {
		return nil, err
	}
	seq := uint32(2)
	ackNum := th.Seq + 1
	_ = dev.sendToStack(tun.BuildIPv4TCP(src, dst, 40002, 443, seq, ackNum, tun.TCPACK, 65535, 0, nil))

	req := []byte("KWIK-PING-32-BYTES-PAYLOAD-00001")
	samples := make([]time.Duration, 0, iters)
	for i := 0; i < iters; i++ {
		t0 := time.Now()
		seg := tun.BuildIPv4TCP(src, dst, 40002, 443, seq, ackNum, tun.TCPPSH|tun.TCPACK, 65535, 0, req)
		if err := dev.sendToStack(seg); err != nil {
			return samples, err
		}
		seq += uint32(len(req))
		gotEcho := false
		for !gotEcho {
			pkt, err := dev.recvFromStack(2 * time.Second)
			if err != nil {
				return samples, err
			}
			rip, _, perr := tun.ParseIPv4(pkt)
			if perr != nil {
				continue
			}
			rth, terr := tun.ParseTCP(rip.Payload)
			if terr != nil {
				continue
			}
			if len(rth.Payload) > 0 {
				ackNum = rth.Seq + uint32(len(rth.Payload))
				gotEcho = true
			}
		}
		samples = append(samples, time.Since(t0))
	}
	return samples, nil
}
