package inbound

import (
	"bytes"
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
