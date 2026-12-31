package dns

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestFakeIPPoolIdempotentAndWrap(t *testing.T) {
	pool, err := NewFakeIPPool("198.18.0.0/29") // 8 addresses: .0 skip, .1-.7 valid
	if err != nil {
		t.Fatal(err)
	}
	a1 := pool.Allocate("Example.COM.")
	a2 := pool.Allocate("example.com")
	if a1 != a2 {
		t.Fatalf("expected idempotent Fake-IP, got %s vs %s", a1, a2)
	}
	if !pool.Contains(a1) {
		t.Fatalf("Contains(%s) = false", a1)
	}
	dom, ok := pool.Lookup(a1)
	if !ok || dom != "example.com" {
		t.Fatalf("Lookup(%s) = (%q, %v)", a1, dom, ok)
	}
	// Wrap around pool size
	for i := range 12 {
		ip := pool.Allocate(strings.Repeat("a", i%3+1) + string(rune('a'+i)) + ".test")
		if !pool.Contains(ip) {
			t.Fatalf("wrapped IP %s outside pool", ip)
		}
	}
}

func TestDNSServerFakeAAndAAAAAndForward(t *testing.T) {
	// Start mock upstream UDP DNS responder
	up, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := up.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := buildFakeAResponse(buf[:n], netip.MustParseAddr("114.114.114.114"))
			_, _ = up.WriteTo(resp, addr)
		}
	}()

	pool, err := NewFakeIPPool("198.18.0.0/15")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Options{
		FakeIP:   pool,
		Upstream: up.LocalAddr().String(),
		ShouldFake: func(d string) bool {
			return !strings.HasSuffix(d, ".cn")
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Proxied domain A query -> Fake-IP
	respA, err := srv.HandlePacket(EncodeQuery(0x1234, "api.openai.com", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	ip, ok := DecodeResponseA(respA)
	if !ok || !pool.Contains(ip) {
		t.Fatalf("expected Fake-IP A record, got (%s, %v)", ip, ok)
	}
	if dom, ok := pool.Lookup(ip); !ok || dom != "api.openai.com" {
		t.Fatalf("reverse lookup failed: (%q, %v)", dom, ok)
	}

	// 2. Proxied domain AAAA query -> NODATA (ANCOUNT=0)
	respAAAA, err := srv.HandlePacket(EncodeQuery(0x1235, "api.openai.com", TypeAAAA))
	if err != nil {
		t.Fatal(err)
	}
	if an := binary.BigEndian.Uint16(respAAAA[6:8]); an != 0 {
		t.Fatalf("expected ANCOUNT=0 for AAAA Fake-IP NODATA, got %d", an)
	}

	// 3. Direct .cn domain -> forwarded to upstream mock
	respCN, err := srv.HandlePacket(EncodeQuery(0x1236, "www.baidu.cn", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	cnIP, ok := DecodeResponseA(respCN)
	if !ok || cnIP != netip.MustParseAddr("114.114.114.114") {
		t.Fatalf("expected upstream 114.114.114.114, got (%s, %v)", cnIP, ok)
	}
}

func TestDNSStaticHostsAndServeUDP(t *testing.T) {
	srv, err := NewServer(Options{
		Hosts: map[string]netip.Addr{
			"router.lan":  netip.MustParseAddr("192.168.1.1"),
			"*.local.dev": netip.MustParseAddr("127.0.0.1"),
			"v6.lan":      netip.MustParseAddr("fd00::1"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Exact IPv4 host
	resp, err := srv.HandlePacket(EncodeQuery(1, "router.lan", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if ip, ok := DecodeResponseA(resp); !ok || ip != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("expected 192.168.1.1, got (%s, %v)", ip, ok)
	}
	// Family mismatch -> NODATA
	resp46, err := srv.HandlePacket(EncodeQuery(2, "router.lan", TypeAAAA))
	if err != nil || binary.BigEndian.Uint16(resp46[6:8]) != 0 {
		t.Fatalf("expected NODATA for AAAA on IPv4 host, err=%v", err)
	}
	// Wildcard match
	respW, err := srv.HandlePacket(EncodeQuery(3, "api.app.local.dev", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if ip, ok := DecodeResponseA(respW); !ok || ip != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("expected wildcard 127.0.0.1, got (%s, %v)", ip, ok)
	}
	// Exact IPv6 host
	resp6, err := srv.HandlePacket(EncodeQuery(4, "v6.lan", TypeAAAA))
	if err != nil {
		t.Fatal(err)
	}
	if ip, ok := DecodeResponseAAAA(resp6); !ok || ip != netip.MustParseAddr("fd00::1") {
		t.Fatalf("expected fd00::1, got (%s, %v)", ip, ok)
	}

	// ServeUDP real socket test
	pc, err := srv.ServeUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	cli, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if _, err := cli.Write(EncodeQuery(5, "router.lan", TypeA)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	n, err := cli.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if ip, ok := DecodeResponseA(buf[:n]); !ok || ip != netip.MustParseAddr("192.168.1.1") {
		t.Fatalf("ServeUDP expected 192.168.1.1, got (%s, %v)", ip, ok)
	}
}
