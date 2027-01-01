package outbound

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/transport"
	"golang.org/x/crypto/curve25519"
)

func TestVLESSOutboundRoundTrip(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var hdr [19]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		if hdr[0] != 0x00 || hdr[18] != vlessCmdTCP {
			return
		}
		// consume addr (port 2 + atyp 1 + ipv4 4 = 7 bytes)
		var ab [7]byte
		_, _ = io.ReadFull(c, ab[:])
		_, _ = c.Write([]byte{0x00, 0x00})
		_, _ = io.Copy(c, c)
	}()

	ob, err := NewVLESSOutbound(VLESSOptions{
		Tag:    "vless-test",
		Server: ln.Addr().String(),
		UUID:   "12345678-1234-1234-1234-1234567890ab",
		Outer:  transport.OuterOptions{Transport: "tcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	st, err := ob.DialTCP(ctx, "1.1.1.1:80")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	want := []byte("hello-vless")
	if _, err := st.Write(want); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestTrojanOutboundRoundTrip(t *testing.T) {
	pw := "secret-trojan"
	sum := sha256.Sum224([]byte(pw))
	wantHex := hex.EncodeToString(sum[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		line, err := br.ReadString('\n')
		if err != nil || line[:len(line)-2] != wantHex {
			return
		}
		// cmd(1) + atyp(1) + ip(4) + port(2) + CRLF(2)
		var meta [10]byte
		if _, err := io.ReadFull(br, meta[:]); err != nil {
			return
		}
		_, _ = io.Copy(c, br)
	}()

	ob, err := NewTrojanOutbound(TrojanOptions{
		Tag:      "trojan-test",
		Server:   ln.Addr().String(),
		Password: pw,
		Outer:    transport.OuterOptions{Transport: "tcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	st, err := ob.DialTCP(ctx, "8.8.8.8:443")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	want := []byte("hello-trojan")
	if _, err := st.Write(want); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestSOCKS5AndHTTPOutbound(t *testing.T) {
	// Mock SOCKS5 server requiring RFC 1929 user/pass auth
	sLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sLn.Close()
	go func() {
		c, err := sLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var b [4]byte
		_, _ = io.ReadFull(c, b[:])
		_, _ = c.Write([]byte{0x05, 0x02})
		var aver [2]byte
		_, _ = io.ReadFull(c, aver[:])
		u := make([]byte, aver[1])
		_, _ = io.ReadFull(c, u)
		var pl [1]byte
		_, _ = io.ReadFull(c, pl[:])
		p := make([]byte, pl[0])
		_, _ = io.ReadFull(c, p)
		_, _ = c.Write([]byte{0x01, 0x00})
		var req [10]byte
		_, _ = io.ReadFull(c, req[:])
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		_, _ = io.Copy(c, c)
	}()

	so, err := NewSOCKS5Outbound(SOCKS5Options{
		Tag:      "s5",
		Server:   sLn.Addr().String(),
		Username: "u",
		Password: "p",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	st, err := so.DialTCP(ctx, "1.1.1.1:80")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write([]byte("ping"))
	var buf [4]byte
	if _, err := io.ReadFull(st, buf[:]); err != nil || string(buf[:]) != "ping" {
		t.Fatalf("socks5 echo failed: %q %v", buf, err)
	}
	_ = st.Close()

	// Mock HTTP CONNECT server
	hLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hLn.Close()
	go func() {
		c, err := hLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != http.MethodConnect {
			return
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		_, _ = io.Copy(c, br)
	}()

	ho, err := NewHTTPOutbound(HTTPOptions{
		Tag:      "h1",
		Server:   hLn.Addr().String(),
		Username: "u",
		Password: "p",
	})
	if err != nil {
		t.Fatal(err)
	}
	hst, err := ho.DialTCP(ctx, "1.1.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = hst.Write([]byte("pong"))
	if _, err := io.ReadFull(hst, buf[:]); err != nil || string(buf[:]) != "pong" {
		t.Fatalf("http echo failed: %q %v", buf, err)
	}
	_ = hst.Close()
}

func TestWireGuardBuildInitiation(t *testing.T) {
	var priv, peerPriv, peerPub [32]byte
	_, _ = rand.Read(priv[:])
	_, _ = rand.Read(peerPriv[:])
	curve25519.ScalarBaseMult(&peerPub, &peerPriv)

	ob, err := NewWireGuardOutbound(WireGuardOptions{
		Tag:           "wg-warp",
		Server:        "127.0.0.1:2408",
		PrivateKey:    base64.StdEncoding.EncodeToString(priv[:]),
		PeerPublicKey: base64.StdEncoding.EncodeToString(peerPub[:]),
		Reserved:      []uint8{1, 2, 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	msg, _, _, _, err := ob.BuildInitiation(42)
	if err != nil {
		t.Fatal(err)
	}
	if msg[0] != wgMsgInitiation || msg[1] != 1 || msg[2] != 2 || msg[3] != 3 {
		t.Fatalf("unexpected wg initiation header: %v", msg[:8])
	}
}
