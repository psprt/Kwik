package fw

import (
	"strings"
	"testing"
)

func TestRenderNFTablesRedirectAndTProxy(t *testing.T) {
	redir := RenderNFTables(Options{
		Mode:         ModeRedirect,
		Port:         10812,
		RoutingMark:  0xff,
		ExcludeCIDRs: []string{"198.51.100.0/24"},
	})
	for _, want := range []string{
		"table inet kwik_tproxy",
		"192.168.0.0/16",
		"198.51.100.0/24",
		"meta mark 0xff return",
		"meta l4proto tcp redirect to :10812",
	} {
		if !strings.Contains(redir, want) {
			t.Fatalf("redirect nft script missing %q:\n%s", want, redir)
		}
	}

	tp := RenderNFTables(Options{
		Mode:       ModeTProxy,
		Port:       10813,
		Network:    "both",
		TProxyMark: 0x1,
	})
	for _, want := range []string{
		"tproxy ip to 127.0.0.1:10813 meta mark set 0x1 accept",
		"meta l4proto udp tproxy ip to 127.0.0.1:10813",
	} {
		if !strings.Contains(tp, want) {
			t.Fatalf("tproxy nft script missing %q:\n%s", want, tp)
		}
	}
	if !strings.Contains(RenderNFTablesTeardown(), "delete table inet kwik_tproxy") {
		t.Fatal("unexpected nft teardown script")
	}
}

func TestRenderIPTablesOpenWrt21Compat(t *testing.T) {
	cmds := RenderIPTablesSetup(Options{
		Mode:         ModeTProxy,
		Port:         10813,
		Network:      "both",
		RoutingMark:  0xff,
		TProxyMark:   1,
		RouteTable:   100,
		ExcludeCIDRs: []string{"203.0.113.0/24"},
	})
	joined := ""
	for _, c := range cmds {
		joined += strings.Join(c, " ") + "\n"
	}
	for _, want := range []string{
		"ip rule add fwmark 0x1 table 100",
		"ip route replace local 0.0.0.0/0 dev lo table 100",
		"iptables -t mangle -N KWIK_TPROXY",
		"-m mark --mark 0xff -j RETURN",
		"-d 203.0.113.0/24 -j RETURN",
		"-p tcp -j TPROXY --on-port 10813 --tproxy-mark 0x1",
		"-p udp -j TPROXY --on-port 10813 --tproxy-mark 0x1",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("iptables setup missing %q:\n%s", want, joined)
		}
	}

	td := RenderIPTablesTeardown(Options{Mode: ModeTProxy, TProxyMark: 1, RouteTable: 100})
	if len(td) != 5 {
		t.Fatalf("expected 5 teardown cmds, got %d", len(td))
	}
}

func TestDualStackIPv6FirewallRules(t *testing.T) {
	nft := RenderNFTables(Options{
		Mode:       ModeTProxy,
		Port:       10813,
		Network:    "both",
		EnableIPv6: true,
	})
	for _, want := range []string{
		"set bypass_v6",
		"fc00::/7",
		"ip6 saddr fe80::/10 return",
		"ip6 daddr @bypass_v6 return",
		"tproxy ip6 to [::1]:10813",
	} {
		if !strings.Contains(nft, want) {
			t.Fatalf("IPv6 nft script missing %q:\n%s", want, nft)
		}
	}

	v6Cmds := RenderIP6TablesSetup(Options{
		Mode:       ModeTProxy,
		Port:       10813,
		Network:    "both",
		EnableIPv6: true,
		TProxyMark: 1,
		RouteTable: 100,
	})
	joined := ""
	for _, c := range v6Cmds {
		joined += strings.Join(c, " ") + "\n"
	}
	for _, want := range []string{
		"ip -6 rule add fwmark 0x1 table 100",
		"ip -6 route replace local ::/0 dev lo table 100",
		"ip6tables -t mangle -A KWIK_TPROXY -p tcp -j TPROXY",
		"ip6tables -t mangle -A KWIK_TPROXY -p udp -j TPROXY",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("ip6tables setup missing %q:\n%s", want, joined)
		}
	}
	if len(RenderIP6TablesTeardown(Options{Mode: ModeTProxy, TProxyMark: 1, RouteTable: 100})) != 5 {
		t.Fatal("expected 5 ip6tables teardown commands")
	}
}
