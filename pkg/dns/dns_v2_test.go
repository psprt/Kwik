package dns

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  nil,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

func TestFakeIPv6AndSplitDoHWithCache(t *testing.T) {
	// 1. Fake-IPv6 pool allocation & reverse lookup
	pool6, err := NewFakeIP6Pool("fc00::/18")
	if err != nil {
		t.Fatal(err)
	}
	ip6 := pool6.Allocate("ipv6.example.com")
	if !ip6.Is6() {
		t.Fatalf("expected IPv6 Fake-IP, got %s", ip6)
	}
	if dom, ok := pool6.Lookup(ip6); !ok || dom != "ipv6.example.com" {
		t.Fatalf("FakeIP6 reverse lookup failed: (%q, %v)", dom, ok)
	}

	// 2. DoH mock server returning 93.184.216.34
	var dohHits int
	dohSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dohHits++
		q, _ := io.ReadAll(r.Body)
		resp := buildAResponse(q, netip.MustParseAddr("93.184.216.34"), 60)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	// 3. DoT mock server returning 1.1.1.1
	dotLn, err := tls.Listen("tcp", "127.0.0.1:0", selfSignedTLSConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	defer dotLn.Close()
	go func() {
		for {
			c, err := dotLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				resp := buildAResponse(q, netip.MustParseAddr("1.1.1.1"), 60)
				frame := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
				copy(frame[2:], resp)
				_, _ = c.Write(frame)
			}()
		}
	}()

	srv, err := NewServer(Options{
		FakeIP6:     pool6,
		Upstream:    dohSrv.URL + "/dns-query",
		InsecureTLS: true,
		Servers: map[string]string{
			"dot": "tls://" + dotLn.Addr().String(),
		},
		Rules: []SplitRule{
			{DomainSuffix: []string{"dot.test"}, Server: "dot"},
		},
		ShouldFake: func(d string) bool { return d == "ipv6.example.com" },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Query Fake-IPv6 AAAA
	r6, err := srv.HandlePacket(EncodeQuery(1, "ipv6.example.com", TypeAAAA))
	if err != nil {
		t.Fatal(err)
	}
	if a6, ok := DecodeResponseAAAA(r6); !ok || a6 != ip6 {
		t.Fatalf("expected FakeIP6 %s, got (%s, %v)", ip6, a6, ok)
	}

	// Query DoH twice -> second MUST hit TTL cache (dohHits == 1)
	r1, err := srv.HandlePacket(EncodeQuery(2, "doh.test", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if ip, ok := DecodeResponseA(r1); !ok || ip.String() != "93.184.216.34" {
		t.Fatalf("DoH response mismatch: (%s, %v)", ip, ok)
	}
	r2, err := srv.HandlePacket(EncodeQuery(3, "doh.test", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if ip, ok := DecodeResponseA(r2); !ok || ip.String() != "93.184.216.34" {
		t.Fatalf("cached DoH response mismatch: (%s, %v)", ip, ok)
	}
	if dohHits != 1 {
		t.Fatalf("expected 1 DoH upstream hit (second cached), got %d", dohHits)
	}

	// Query split DNS rule -> routed to DoT server
	rd, err := srv.HandlePacket(EncodeQuery(4, "sub.dot.test", TypeA))
	if err != nil {
		t.Fatal(err)
	}
	if ip, ok := DecodeResponseA(rd); !ok || ip.String() != "1.1.1.1" {
		t.Fatalf("DoT split rule mismatch: (%s, %v)", ip, ok)
	}
	st := srv.Stats()
	if st.CacheHits < 1 {
		t.Fatalf("expected cache hits >= 1, got %+v", st)
	}
}
