package sniff

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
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

// buildPQClientHello builds a realistic ~1.4-1.7 KB TLS 1.3 ClientHello where a
// 1216-byte X25519MLKEM768 (0x11ec) key_share precedes X25519 (0x001d) and SNI (0x0000).
func buildPQClientHelloHandshake(sni string) []byte {
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // legacy_version TLS 1.2
	body.Write(make([]byte, 32))   // random
	body.WriteByte(32)
	body.Write(make([]byte, 32))       // session_id
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // TLS_AES_128_GCM_SHA256
	body.Write([]byte{0x01, 0x00})     // compression_methods: null

	var exts bytes.Buffer
	// key_share (0x0033): 0x11ec (1216B) followed by 0x001d (32B)
	var ksList bytes.Buffer
	ksList.Write([]byte{0x11, 0xec})
	_ = binary.Write(&ksList, binary.BigEndian, uint16(1216))
	ksList.Write(bytes.Repeat([]byte{0x5a}, 1216))
	ksList.Write([]byte{0x00, 0x1d})
	_ = binary.Write(&ksList, binary.BigEndian, uint16(32))
	ksList.Write(bytes.Repeat([]byte{0x2b}, 32))

	exts.Write([]byte{0x00, 0x33})
	_ = binary.Write(&exts, binary.BigEndian, uint16(2+ksList.Len()))
	_ = binary.Write(&exts, binary.BigEndian, uint16(ksList.Len()))
	exts.Write(ksList.Bytes())

	// server_name (0x0000) placed AFTER the large PQ key_share
	var sniEntry bytes.Buffer
	sniEntry.WriteByte(0x00)
	_ = binary.Write(&sniEntry, binary.BigEndian, uint16(len(sni)))
	sniEntry.WriteString(sni)
	exts.Write([]byte{0x00, 0x00})
	_ = binary.Write(&exts, binary.BigEndian, uint16(2+sniEntry.Len()))
	_ = binary.Write(&exts, binary.BigEndian, uint16(sniEntry.Len()))
	exts.Write(sniEntry.Bytes())

	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	ln := body.Len()
	hs.Write([]byte{byte(ln >> 16), byte(ln >> 8), byte(ln)})
	hs.Write(body.Bytes())
	return hs.Bytes()
}

func wrapTLSRecord(hs []byte) []byte {
	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(len(hs)))
	rec.Write(hs)
	return rec.Bytes()
}

func TestSniffLargePQClientHelloMultiSegmentAndMultiRecord(t *testing.T) {
	hs := buildPQClientHelloHandshake("pq.example.com")
	if len(hs) < 1300 {
		t.Fatalf("expected large PQ ClientHello (>1300B), got %d", len(hs))
	}

	// 1. Single TLS record split across 2 TCP chunks (first chunk ends inside 0x11ec key_share)
	single := wrapTLSRecord(hs)
	chunks := [][]byte{single[:900], single[900:]}
	idx := 0
	peek, err := ReadPeekTLS(func(_ time.Duration) ([]byte, error) {
		if idx >= len(chunks) {
			return nil, io.EOF
		}
		c := chunks[idx]
		idx++
		return c, nil
	}, 200*time.Millisecond, 16*1024)
	if err != nil {
		t.Fatalf("ReadPeekTLS multi-segment failed: %v", err)
	}
	if got := SniffTCP(peek); got.Protocol != "tls" || got.Host != "pq.example.com" {
		t.Fatalf("multi-segment PQ sniff mismatch: got %+v", got)
	}

	// 2. ClientHello split across 2 TLS Handshake records
	rec1 := wrapTLSRecord(hs[:700])
	rec2 := wrapTLSRecord(hs[700:])
	multi := [][]byte{rec1, rec2}
	idx = 0
	peek2, err := ReadPeekTLS(func(_ time.Duration) ([]byte, error) {
		if idx >= len(multi) {
			return nil, io.EOF
		}
		c := multi[idx]
		idx++
		return c, nil
	}, 200*time.Millisecond, 16*1024)
	if err != nil {
		t.Fatalf("ReadPeekTLS multi-record failed: %v", err)
	}
	if got := SniffTLSClientHello(peek2); got != "pq.example.com" {
		t.Fatalf("multi-record PQ sniff mismatch: got %q", got)
	}
}
