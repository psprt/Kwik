package main

import (
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/ruleset"
	"github.com/psprt/kwik/pkg/tun"
)

type benchPipeDevice struct {
	conn net.Conn
	mtu  int
}

func (d *benchPipeDevice) Name() string                      { return "bench0" }
func (d *benchPipeDevice) MTU() int                          { return d.mtu }
func (d *benchPipeDevice) ReadPacket(buf []byte) (int, error) { return d.conn.Read(buf) }
func (d *benchPipeDevice) WritePacket(pkt []byte) (int, error) { return d.conn.Write(pkt) }
func (d *benchPipeDevice) Close() error                      { return d.conn.Close() }

func runBenchCommand(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	sizeMB := fs.Int("mb", 32, "payload size in MiB per benchmark")
	_ = fs.Parse(args)
	if *sizeMB <= 0 {
		*sizeMB = 32
	}
	totalBytes := int64(*sizeMB) << 20
	fmt.Printf("Kwik local loopback throughput benchmark (%d MiB)\n", *sizeMB)
	fmt.Println("------------------------------------------------------------")

	// 1. Direct TCP RelayBidirectional (uses Linux splice(2) kernel zero-copy)
	d, err := benchTCPZeroCopy(totalBytes)
	if err != nil {
		fmt.Printf("[tcp-splice] ERROR: %v\n", err)
	} else {
		mbs := float64(totalBytes) / (1 << 20) / d.Seconds()
		gbps := float64(totalBytes*8) / 1e9 / d.Seconds()
		fmt.Printf("[tcp-splice] %7.1f MiB/s  (%5.2f Gbps)  elapsed=%v\n", mbs, gbps, d.Round(time.Millisecond))
	}

	// 2. Pure-Go TUN userspace stack (RFC 7323 window-scaled)
	tunBytes := int64(4) << 20
	if totalBytes < tunBytes {
		tunBytes = totalBytes
	}
	td, err := benchTUNStack(tunBytes)
	if err != nil {
		fmt.Printf("[tun-rfc7323] ERROR: %v\n", err)
	} else {
		mbs := float64(tunBytes) / (1 << 20) / td.Seconds()
		gbps := float64(tunBytes*8) / 1e9 / td.Seconds()
		fmt.Printf("[tun-rfc7323] %6.1f MiB/s  (%5.2f Gbps)  elapsed=%v  (%d MiB)\n", mbs, gbps, td.Round(time.Millisecond), tunBytes>>20)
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

func benchTUNStack(totalBytes int64) (time.Duration, error) {
	clientSide, stackSide := net.Pipe()
	defer clientSide.Close()

	st := tun.NewStack(tun.StackOptions{
		Device: &benchPipeDevice{conn: stackSide, mtu: 1500},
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
	if _, err := clientSide.Write(syn); err != nil {
		return 0, err
	}

	buf := make([]byte, 2048)
	n, err := clientSide.Read(buf)
	if err != nil {
		return 0, err
	}
	ipPkt, _, err := tun.ParseIPv4(buf[:n])
	if err != nil {
		return 0, err
	}
	th, err := tun.ParseTCP(ipPkt.Payload)
	if err != nil {
		return 0, err
	}
	ack := tun.BuildIPv4TCP(src, dst, 40001, 443, 2, th.Seq+1, tun.TCPACK, 65535, 0, nil)
	_, _ = clientSide.Write(ack)

	stopDrain := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		db := make([]byte, 2048)
		for {
			select {
			case <-stopDrain:
				return
			default:
				_ = clientSide.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				_, _ = clientSide.Read(db)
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
		if _, err := clientSide.Write(seg); err != nil {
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
