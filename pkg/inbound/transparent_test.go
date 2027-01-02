package inbound

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
)

func TestParseOrigDstSockaddrIPv4AndIPv6(t *testing.T) {
	// IPv4 198.51.100.42:443
	v4 := make([]byte, 16)
	binary.NativeEndian.PutUint16(v4[0:2], 2) // AF_INET
	binary.BigEndian.PutUint16(v4[2:4], 443)
	copy(v4[4:8], []byte{198, 51, 100, 42})
	ap4, err := ParseOrigDstSockaddr(v4)
	if err != nil {
		t.Fatalf("ParseOrigDstSockaddr v4 failed: %v", err)
	}
	if ap4.String() != "198.51.100.42:443" {
		t.Fatalf("got %s, want 198.51.100.42:443", ap4.String())
	}

	// IPv6 [2001:db8::9]:8443
	v6 := make([]byte, 28)
	binary.NativeEndian.PutUint16(v6[0:2], 10) // AF_INET6
	binary.BigEndian.PutUint16(v6[2:4], 8443)
	v6[8] = 0x20
	v6[9] = 0x01
	v6[10] = 0x0d
	v6[11] = 0xb8
	v6[23] = 0x09
	ap6, err := ParseOrigDstSockaddr(v6)
	if err != nil {
		t.Fatalf("ParseOrigDstSockaddr v6 failed: %v", err)
	}
	if ap6.String() != "[2001:db8::9]:8443" {
		t.Fatalf("got %s, want [2001:db8::9]:8443", ap6.String())
	}
}

func TestRelayBidirectionalZeroCopyTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Echo server
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()

	relayDone := make(chan [2]int64, 1)
	go func() {
		in, err := proxyLn.Accept()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			_ = in.Close()
			return
		}
		up, down := RelayBidirectional(in, out)
		relayDone <- [2]int64{up, down}
	}()

	client, err := net.Dial("tcp", proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("kwik-splice-0copy!"), 8192) // 147,456 bytes
	go func() {
		_, _ = client.Write(payload)
		_ = client.(*net.TCPConn).CloseWrite()
	}()
	got, err := io.ReadAll(client)
	_ = client.Close()
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: got %d bytes, want %d", len(got), len(payload))
	}
	stats := <-relayDone
	if stats[0] != int64(len(payload)) || stats[1] != int64(len(payload)) {
		t.Fatalf("unexpected relay counters: %v (want %d each)", stats, len(payload))
	}
}

func TestSniffTransparentTCPPreservesPayload(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	rawHTTP := []byte("GET /pixel HTTP/1.1\r\nHost: doubleclick.net\r\nConnection: close\r\n\r\n")
	go func() {
		_, _ = c1.Write(rawHTTP)
	}()

	rw, target := sniffTransparentTCP(c2, "142.250.1.1:80", true)
	if target != "doubleclick.net:80" {
		t.Fatalf("expected sniffed target doubleclick.net:80, got %s", target)
	}
	got := make([]byte, len(rawHTTP))
	if _, err := io.ReadFull(rw, got); err != nil {
		t.Fatalf("ReadFull failed: %v", err)
	}
	if !bytes.Equal(got, rawHTTP) {
		t.Fatalf("payload mismatch after sniff peek: got %q, want %q", got, rawHTTP)
	}
}
