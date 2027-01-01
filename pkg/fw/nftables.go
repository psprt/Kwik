package fw

import (
	"fmt"
	"strings"
)

const nftTableName = "kwik_tproxy"

// RenderNFTables generates an atomic dual-stack `nft -f -` script for modern Linux and OpenWrt 22+ (fw4).
func RenderNFTables(opts Options) string {
	o := opts.normalized()
	v4 := filterIPv4CIDRs(o.ExcludeCIDRs)
	v6 := filterIPv6CIDRs(o.ExcludeCIDRs)

	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\n", nftTableName)
	fmt.Fprintf(&b, "flush table inet %s\n", nftTableName)
	fmt.Fprintf(&b, "table inet %s {\n", nftTableName)
	fmt.Fprintf(&b, "  set bypass_v4 {\n")
	fmt.Fprintf(&b, "    type ipv4_addr\n")
	fmt.Fprintf(&b, "    flags interval\n")
	fmt.Fprintf(&b, "    elements = { %s }\n", strings.Join(v4, ", "))
	fmt.Fprintf(&b, "  }\n")
	if o.EnableIPv6 && len(v6) > 0 {
		fmt.Fprintf(&b, "  set bypass_v6 {\n")
		fmt.Fprintf(&b, "    type ipv6_addr\n")
		fmt.Fprintf(&b, "    flags interval\n")
		fmt.Fprintf(&b, "    elements = { %s }\n", strings.Join(v6, ", "))
		fmt.Fprintf(&b, "  }\n")
	}

	if o.Mode == ModeRedirect {
		for _, chain := range []struct{ name, hook, prio string }{
			{"prerouting", "prerouting", "dstnat - 10"},
			{"output", "output", "-100"},
		} {
			fmt.Fprintf(&b, "  chain %s {\n", chain.name)
			fmt.Fprintf(&b, "    type nat hook %s priority %s; policy accept;\n", chain.hook, chain.prio)
			if o.RoutingMark > 0 {
				fmt.Fprintf(&b, "    meta mark 0x%x return\n", o.RoutingMark)
			}
			fmt.Fprintf(&b, "    ip daddr @bypass_v4 return\n")
			if o.EnableIPv6 && len(v6) > 0 {
				fmt.Fprintf(&b, "    ip6 saddr fe80::/10 return\n")
				fmt.Fprintf(&b, "    ip6 daddr @bypass_v6 return\n")
			}
			if o.Network == "tcp" || o.Network == "both" {
				fmt.Fprintf(&b, "    meta l4proto tcp redirect to :%d\n", o.Port)
			}
			fmt.Fprintf(&b, "  }\n")
		}
	} else {
		fmt.Fprintf(&b, "  chain prerouting {\n")
		fmt.Fprintf(&b, "    type filter hook prerouting priority mangle; policy accept;\n")
		if o.RoutingMark > 0 {
			fmt.Fprintf(&b, "    meta mark 0x%x return\n", o.RoutingMark)
		}
		fmt.Fprintf(&b, "    ip daddr @bypass_v4 return\n")
		if o.EnableIPv6 && len(v6) > 0 {
			fmt.Fprintf(&b, "    ip6 saddr fe80::/10 return\n")
			fmt.Fprintf(&b, "    ip6 daddr @bypass_v6 return\n")
		}
		if o.Network == "tcp" || o.Network == "both" {
			fmt.Fprintf(&b, "    meta l4proto tcp tproxy ip to 127.0.0.1:%d meta mark set 0x%x accept\n", o.Port, o.TProxyMark)
			if o.EnableIPv6 && len(v6) > 0 {
				fmt.Fprintf(&b, "    meta l4proto tcp tproxy ip6 to [::1]:%d meta mark set 0x%x accept\n", o.Port, o.TProxyMark)
			}
		}
		if o.Network == "udp" || o.Network == "both" {
			fmt.Fprintf(&b, "    meta l4proto udp tproxy ip to 127.0.0.1:%d meta mark set 0x%x accept\n", o.Port, o.TProxyMark)
			if o.EnableIPv6 && len(v6) > 0 {
				fmt.Fprintf(&b, "    meta l4proto udp tproxy ip6 to [::1]:%d meta mark set 0x%x accept\n", o.Port, o.TProxyMark)
			}
		}
		fmt.Fprintf(&b, "  }\n")
	}
	fmt.Fprintf(&b, "}\n")
	return b.String()
}

// RenderNFTablesTeardown returns the atomic nft command deleting Kwik's table.
func RenderNFTablesTeardown() string {
	return fmt.Sprintf("delete table inet %s\n", nftTableName)
}

func filterIPv4CIDRs(cidrs []string) []string {
	out := make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		if !strings.Contains(c, ":") {
			out = append(out, c)
		}
	}
	return out
}

func filterIPv6CIDRs(cidrs []string) []string {
	out := make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		if strings.Contains(c, ":") {
			out = append(out, c)
		}
	}
	return out
}
