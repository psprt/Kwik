package inbound

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
)

func TestSocks5UDPCodecRoundTrip(t *testing.T) {
	pkt, err := encodeSocks5UDP("8.8.8.8:53", []byte("hello-dns"))
	if err != nil {
		t.Fatal(err)
	}
	addr, data, err := decodeSocks5UDP(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if addr != "8.8.8.8:53" || !bytes.Equal(data, []byte("hello-dns")) {
		t.Fatalf("unexpected round-trip: addr=%q data=%q", addr, data)
	}

	pkt2, err := encodeSocks5UDP("example.com:443", []byte("domain-payload"))
	if err != nil {
		t.Fatal(err)
	}
	addr2, data2, err := decodeSocks5UDP(pkt2)
	if err != nil {
		t.Fatal(err)
	}
	if addr2 != "example.com:443" || !bytes.Equal(data2, []byte("domain-payload")) {
		t.Fatalf("unexpected domain round-trip: addr=%q data=%q", addr2, data2)
	}
}

func TestMixedServerPolicyDenialStatusCodes(t *testing.T) {
	dial := func(target string) (io.ReadWriteCloser, error) {
		if target == "blocked.example:80" || target == "blocked.example:443" {
			return nil, fmt.Errorf("%w: denied %s", ErrForbidden, target)
		}
		return nil, errors.New("upstream dial failed")
	}
	srv := NewMixedServer("127.0.0.1:0", dial, nil)
	addr, err := srv.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	proxyURL, err := url.Parse("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	resp, err := client.Get("http://blocked.example/test")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for ErrForbidden, got %d", resp.StatusCode)
	}

	resp2, err := client.Get("http://down.example/test")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected HTTP 502 for generic dial error, got %d", resp2.StatusCode)
	}

	// SOCKS5 CONNECT reply code check: 0x02 for ErrForbidden, 0x05 for generic error.
	checkSocks := func(host string, port byte, want byte) {
		t.Helper()
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			t.Fatal(err)
		}
		var greet [2]byte
		if _, err := io.ReadFull(c, greet[:]); err != nil {
			t.Fatal(err)
		}
		req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, []byte(host)...)
		req = append(req, 0x00, port)
		if _, err := c.Write(req); err != nil {
			t.Fatal(err)
		}
		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			t.Fatal(err)
		}
		if rep[1] != want {
			t.Fatalf("socks5 %s expected reply 0x%02x, got 0x%02x", host, want, rep[1])
		}
	}
	checkSocks("blocked.example", 80, 0x02)
	checkSocks("down.example", 80, 0x05)
}
