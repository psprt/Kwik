package fw

import (
	"fmt"
	"strings"
)

const nftTableName = "kwik_tproxy"

// RenderNFTables generates an atomic `nft -f -` script supporting modern Linux and OpenWrt 22+ (fw4).
func RenderNFTables(opts Options) string {
	o := opts.normalized()
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\n", nftTableName)
	fmt.Fprintf(&b, "flush table inet %s\n", nftTableName)
	fmt.Fprintf(&b, "table inet %s {\n", nftTableName)
	fmt.Fprintf(&b, "  set bypass_v4 {\n")
	fmt.Fprintf(&b, "    type ipv4_addr\n")
	fmt.Fprintf(&b, "    flags interval\n")
	fmt.Fprintf(&b, "    elements = { %s }\n", strings.Join(filterIPv4CIDRs(o.ExcludeCIDRs), ", "))
	fmt.Fprintf(&b, "  }\n")

	if o.Mode == ModeRedirect {
		fmt.Fprintf(&b, "  chain prerouting {\n")
		fmt.Fprintf(&b, "    type nat hook prerouting priority dstnat - 10; policy accept;\n")
		if o.RoutingMark > 0 {
			fmt.Fprintf(&b, "    meta mark 0x%x return\n", o.RoutingMark)
		}
		fmt.Fprintf(&b, "    ip daddr @bypass_v4 return\n")
		if o.Network == "tcp" || o.Network == "both" {
			fmt.Fprintf(&b, "    meta l4proto tcp redirect to :%d\n", o.Port)
		}
		fmt.Fprintf(&b, "  }\n")
		fmt.Fprintf(&b, "  chain output {\n")
		fmt.Fprintf(&b, "    type nat hook output priority -100; policy accept;\n")
		if o.RoutingMark > 0 {
			fmt.Fprintf(&b, "    meta mark 0x%x return\n", o.RoutingMark)
		}
		fmt.Fprintf(&b, "    ip daddr @bypass_v4 return\n")
		if o.Network == "tcp" || o.Network == "both" {
			fmt.Fprintf(&b, "    meta l4proto tcp redirect to :%d\n", o.Port)
		}
		fmt.Fprintf(&b, "  }\n")
	} else {
		fmt.Fprintf(&b, "  chain prerouting {\n")
		fmt.Fprintf(&b, "    type filter hook prerouting priority mangle; policy accept;\n")
		if o.RoutingMark > 0 {
			fmt.Fprintf(&b, "    meta mark 0x%x return\n", o.RoutingMark)
		}
		fmt.Fprintf(&b, "    ip daddr @bypass_v4 return\n")
		if o.Network == "tcp" || o.Network == "both" {
			fmt.Fprintf(&b, "    meta l4proto tcp tproxy ip to 127.0.0.1:%d meta mark set 0x%x accept\n", o.Port, o.TProxyMark)
		}
		if o.Network == "udp" || o.Network == "both" {
			fmt.Fprintf(&b, "    meta l4proto udp tproxy ip to 127.0.0.1:%d meta mark set 0x%x accept\n", o.Port, o.TProxyMark)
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
