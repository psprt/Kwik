package dns

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/config"
)

func TestDNSRulesHelpersAndFlush(t *testing.T) {
	pool, err := NewFakeIPPool("198.18.0.0/15")
	if err != nil {
		t.Fatal(err)
	}
	a1 := pool.Allocate("example.com")
	exp := pool.Export()
	if exp["example.com"] != a1.String() {
		t.Fatalf("export mismatch: %v", exp)
	}
	pool.Flush()
	if _, ok := pool.Lookup(a1); ok {
		t.Fatal("expected pool to be empty after Flush")
	}
	pool.Import(exp)
	dom, ok := pool.Lookup(a1)
	if !ok || dom != "example.com" {
		t.Fatalf("expected imported mapping, got %q (ok=%v)", dom, ok)
	}

	if qt, ok := ParseQueryType("HTTPS"); !ok || qt != TypeHTTPS {
		t.Fatalf("ParseQueryType(HTTPS) failed: %d %v", qt, ok)
	}
	if ParseRCode("NXDOMAIN") != RCodeNXDomain {
		t.Fatal("ParseRCode(NXDOMAIN) mismatch")
	}
	resp := BuildPredefinedResponse(make([]byte, 16), RCodeNXDomain)
	if resp[3]&0x0F != RCodeNXDomain {
		t.Fatalf("expected NXDOMAIN rcode in response, got %02x", resp[3])
	}
}

func TestDNSRulePredefinedDetourAndOptimistic(t *testing.T) {
	detourCalled := false
	srv, err := NewServer(Options{
		Servers:       map[string]string{"remote": "udp://1.1.1.1:53"},
		ServerDetours: map[string]string{"remote": "Proxy"},
		DialForDetour: func(detour string) DialContextFunc {
			return func(ctx context.Context, network, addr string) (net.Conn, error) {
				if detour == "Proxy" {
					detourCalled = true
				}
				c1, c2 := net.Pipe()
				go func() {
					defer c2.Close()
					buf := make([]byte, 512)
					n, _ := c2.Read(buf)
					if n >= 12 {
						_, _ = c2.Write(BuildPredefinedResponse(buf[:n], RCodeNoError))
					}
				}()
				return c1, nil
			}
		},
		FullRules: []config.DNSRuleConfig{
			{QueryType: []string{"HTTPS", "SVCB"}, Action: "predefined", RCode: "NOERROR"},
			{DomainSuffix: []string{"ads.example"}, Action: "predefined", RCode: "NXDOMAIN"},
			{DomainSuffix: []string{"detour.example"}, Server: "remote"},
		},
		Optimistic: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	qHTTPS := EncodeQuery(1, "example.com", TypeHTTPS)
	rHTTPS, err := srv.HandlePacket(qHTTPS)
	if err != nil || len(rHTTPS) < 12 || rHTTPS[3]&0x0F != RCodeNoError {
		t.Fatalf("expected NOERROR for HTTPS predefined rule, got %v err=%v", rHTTPS, err)
	}

	qAds := EncodeQuery(2, "tracker.ads.example", TypeA)
	rAds, err := srv.HandlePacket(qAds)
	if err != nil || len(rAds) < 12 || rAds[3]&0x0F != RCodeNXDomain {
		t.Fatalf("expected NXDOMAIN for ads rule, got %v err=%v", rAds, err)
	}

	qDet := EncodeQuery(3, "api.detour.example", TypeA)
	if _, err := srv.HandlePacket(qDet); err != nil {
		t.Fatalf("detour query failed: %v", err)
	}
	if !detourCalled {
		t.Fatal("expected detour dialer to be invoked")
	}

	// Expire cached entry and verify optimistic cache returns immediately
	srv.cacheMu.Lock()
	for k, v := range srv.cache {
		v.expires = time.Now().Add(-time.Second)
		srv.cache[k] = v
	}
	srv.cacheMu.Unlock()
	rStale, err := srv.HandlePacket(EncodeQuery(4, "api.detour.example", TypeA))
	if err != nil || len(rStale) < 2 || rStale[1] != 4 {
		t.Fatalf("optimistic stale hit failed: err=%v len=%d", err, len(rStale))
	}
}
