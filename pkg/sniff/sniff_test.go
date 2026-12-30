package sniff

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestSniffTLSClientHello(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := c2.Read(buf)
		done <- buf[:n]
	}()

	go func() {
		tc := tls.Client(c1, &tls.Config{ServerName: "api.example.com", InsecureSkipVerify: true})
		_ = tc.Handshake()
		_ = tc.Close()
	}()

	peek := <-done
	res := SniffTCP(peek)
	if res.Protocol != "tls" || res.Host != "api.example.com" {
		t.Fatalf("unexpected sniff result: %+v", res)
	}
}

func TestSniffHTTPHost(t *testing.T) {
	req := []byte("GET /index.html HTTP/1.1\r\nUser-Agent: kwik-test\r\nHost: Sub.Example.Org:8080\r\n\r\n")
	res := SniffTCP(req)
	if res.Protocol != "http" || res.Host != "sub.example.org" {
		t.Fatalf("unexpected HTTP sniff result: %+v", res)
	}
}

func TestSniffQUICInitial(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer pc.Close()

	captured := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 2048)
		_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := pc.ReadFrom(buf)
		if err == nil && n > 0 {
			cp := make([]byte, n)
			copy(cp, buf[:n])
			captured <- cp
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	go func() {
		_, _ = quic.DialAddr(ctx, pc.LocalAddr().String(), &tls.Config{
			ServerName:         "quic.sniff.test",
			InsecureSkipVerify: true,
			NextProtos:         []string{"h3"},
		}, nil)
	}()

	select {
	case pkt := <-captured:
		host := SniffQUICInitial(pkt)
		if host != "quic.sniff.test" {
			t.Fatalf("SniffQUICInitial got %q, want %q", host, "quic.sniff.test")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not capture QUIC Initial packet")
	}
}

func TestSniffMalformedInputs(t *testing.T) {
	cases := [][]byte{
		nil,
		{},
		{0x16, 0x03, 0x01, 0x00, 0x05, 0x01},
		{0xC0, 0x00, 0x00, 0x00, 0x01, 0xFF},
		[]byte("GET / HTTP/1.1\r\n"),
		[]byte("UNKNOWN / HTTP/1.1\r\nHost: foo\r\n\r\n"),
	}
	for i, c := range cases {
		_ = SniffTCP(c)
		_ = SniffQUICInitial(c)
		if len(c) > 0 && bytes.Equal(c, []byte("UNKNOWN / HTTP/1.1\r\nHost: foo\r\n\r\n")) {
			if got := SniffTCP(c); got.Host != "" {
				t.Fatalf("case %d: expected empty host, got %+v", i, got)
			}
		}
	}
}

type bufRWC struct {
	bytes.Buffer
}

func (b *bufRWC) Close() error { return nil }

func TestPeekConn(t *testing.T) {
	inner := &bufRWC{}
	inner.WriteString("world")
	pc := NewPeekConn(inner, []byte("hello "))
	all, err := io.ReadAll(pc)
	if err != nil {
		t.Fatal(err)
	}
	if string(all) != "hello world" {
		t.Fatalf("got %q, want %q", string(all), "hello world")
	}
}
