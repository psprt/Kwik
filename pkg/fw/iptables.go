package fw

import (
	"fmt"
	"strconv"
)

const (
	iptRedirectChain = "KWIK_REDIRECT"
	iptTProxyChain   = "KWIK_TPROXY"
)

// RenderIPTablesSetup returns OpenWrt 21 (fw3 / iptables) compatible shell commands.
func RenderIPTablesSetup(opts Options) [][]string {
	o := opts.normalized()
	var cmds [][]string
	if o.Mode == ModeRedirect {
		cmds = append(cmds,
			[]string{"iptables", "-t", "nat", "-N", iptRedirectChain},
			[]string{"iptables", "-t", "nat", "-F", iptRedirectChain},
		)
		if o.RoutingMark > 0 {
			cmds = append(cmds, []string{"iptables", "-t", "nat", "-A", iptRedirectChain, "-m", "mark", "--mark", fmt.Sprintf("0x%x", o.RoutingMark), "-j", "RETURN"})
		}
		for _, cidr := range filterIPv4CIDRs(o.ExcludeCIDRs) {
			cmds = append(cmds, []string{"iptables", "-t", "nat", "-A", iptRedirectChain, "-d", cidr, "-j", "RETURN"})
		}
		cmds = append(cmds,
			[]string{"iptables", "-t", "nat", "-A", iptRedirectChain, "-p", "tcp", "-j", "REDIRECT", "--to-ports", strconv.Itoa(o.Port)},
			[]string{"iptables", "-t", "nat", "-I", "PREROUTING", "1", "-p", "tcp", "-j", iptRedirectChain},
			[]string{"iptables", "-t", "nat", "-I", "OUTPUT", "1", "-p", "tcp", "-j", iptRedirectChain},
		)
		return cmds
	}

	markHex := fmt.Sprintf("0x%x", o.TProxyMark)
	tableStr := strconv.Itoa(o.RouteTable)
	cmds = append(cmds,
		[]string{"ip", "rule", "add", "fwmark", markHex, "table", tableStr},
		[]string{"ip", "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", tableStr},
		[]string{"iptables", "-t", "mangle", "-N", iptTProxyChain},
		[]string{"iptables", "-t", "mangle", "-F", iptTProxyChain},
	)
	if o.RoutingMark > 0 {
		cmds = append(cmds, []string{"iptables", "-t", "mangle", "-A", iptTProxyChain, "-m", "mark", "--mark", fmt.Sprintf("0x%x", o.RoutingMark), "-j", "RETURN"})
	}
	for _, cidr := range filterIPv4CIDRs(o.ExcludeCIDRs) {
		cmds = append(cmds, []string{"iptables", "-t", "mangle", "-A", iptTProxyChain, "-d", cidr, "-j", "RETURN"})
	}
	portStr := strconv.Itoa(o.Port)
	if o.Network == "tcp" || o.Network == "both" {
		cmds = append(cmds, []string{"iptables", "-t", "mangle", "-A", iptTProxyChain, "-p", "tcp", "-j", "TPROXY", "--on-port", portStr, "--tproxy-mark", markHex})
	}
	if o.Network == "udp" || o.Network == "both" {
		cmds = append(cmds, []string{"iptables", "-t", "mangle", "-A", iptTProxyChain, "-p", "udp", "-j", "TPROXY", "--on-port", portStr, "--tproxy-mark", markHex})
	}
	cmds = append(cmds, []string{"iptables", "-t", "mangle", "-I", "PREROUTING", "1", "-j", iptTProxyChain})
	return cmds
}

// RenderIPTablesTeardown returns idempotent cleanup commands removing Kwik chains and policy routes.
func RenderIPTablesTeardown(opts Options) [][]string {
	o := opts.normalized()
	if o.Mode == ModeRedirect {
		return [][]string{
			{"iptables", "-t", "nat", "-D", "PREROUTING", "-p", "tcp", "-j", iptRedirectChain},
			{"iptables", "-t", "nat", "-D", "OUTPUT", "-p", "tcp", "-j", iptRedirectChain},
			{"iptables", "-t", "nat", "-F", iptRedirectChain},
			{"iptables", "-t", "nat", "-X", iptRedirectChain},
		}
	}
	markHex := fmt.Sprintf("0x%x", o.TProxyMark)
	tableStr := strconv.Itoa(o.RouteTable)
	return [][]string{
		{"iptables", "-t", "mangle", "-D", "PREROUTING", "-j", iptTProxyChain},
		{"iptables", "-t", "mangle", "-F", iptTProxyChain},
		{"iptables", "-t", "mangle", "-X", iptTProxyChain},
		{"ip", "rule", "del", "fwmark", markHex, "table", tableStr},
		{"ip", "route", "flush", "table", tableStr},
	}
}

// RenderIP6TablesSetup returns OpenWrt 21 (fw3 / ip6tables) compatible IPv6 transparent proxy commands.
func RenderIP6TablesSetup(opts Options) [][]string {
	o := opts.normalized()
	v6 := filterIPv6CIDRs(o.ExcludeCIDRs)
	var cmds [][]string
	if o.Mode == ModeRedirect {
		cmds = append(cmds,
			[]string{"ip6tables", "-t", "nat", "-N", iptRedirectChain},
			[]string{"ip6tables", "-t", "nat", "-F", iptRedirectChain},
		)
		if o.RoutingMark > 0 {
			cmds = append(cmds, []string{"ip6tables", "-t", "nat", "-A", iptRedirectChain, "-m", "mark", "--mark", fmt.Sprintf("0x%x", o.RoutingMark), "-j", "RETURN"})
		}
		// Never hijack IPv6 link-local (fe80::/10) so OpenWrt IPv6 Passthrough ND/DNS works cleanly.
		cmds = append(cmds,
			[]string{"ip6tables", "-t", "nat", "-A", iptRedirectChain, "-s", "fe80::/10", "-j", "RETURN"},
			[]string{"ip6tables", "-t", "nat", "-A", iptRedirectChain, "-d", "fe80::/10", "-j", "RETURN"},
		)
		for _, cidr := range v6 {
			if cidr == "fe80::/10" {
				continue
			}
			cmds = append(cmds, []string{"ip6tables", "-t", "nat", "-A", iptRedirectChain, "-d", cidr, "-j", "RETURN"})
		}
		cmds = append(cmds,
			[]string{"ip6tables", "-t", "nat", "-A", iptRedirectChain, "-p", "tcp", "-j", "REDIRECT", "--to-ports", strconv.Itoa(o.Port)},
			[]string{"ip6tables", "-t", "nat", "-I", "PREROUTING", "1", "-p", "tcp", "-j", iptRedirectChain},
			[]string{"ip6tables", "-t", "nat", "-I", "OUTPUT", "1", "-p", "tcp", "-j", iptRedirectChain},
		)
		return cmds
	}
	markHex := fmt.Sprintf("0x%x", o.TProxyMark)
	tableStr := strconv.Itoa(o.RouteTable)
	cmds = append(cmds,
		[]string{"ip", "-6", "rule", "add", "fwmark", markHex, "table", tableStr},
		[]string{"ip", "-6", "route", "replace", "local", "::/0", "dev", "lo", "table", tableStr},
		[]string{"ip6tables", "-t", "mangle", "-N", iptTProxyChain},
		[]string{"ip6tables", "-t", "mangle", "-F", iptTProxyChain},
	)
	if o.RoutingMark > 0 {
		cmds = append(cmds, []string{"ip6tables", "-t", "mangle", "-A", iptTProxyChain, "-m", "mark", "--mark", fmt.Sprintf("0x%x", o.RoutingMark), "-j", "RETURN"})
	}
	cmds = append(cmds,
		[]string{"ip6tables", "-t", "mangle", "-A", iptTProxyChain, "-s", "fe80::/10", "-j", "RETURN"},
		[]string{"ip6tables", "-t", "mangle", "-A", iptTProxyChain, "-d", "fe80::/10", "-j", "RETURN"},
	)
	for _, cidr := range v6 {
		if cidr == "fe80::/10" {
			continue
		}
		cmds = append(cmds, []string{"ip6tables", "-t", "mangle", "-A", iptTProxyChain, "-d", cidr, "-j", "RETURN"})
	}
	portStr := strconv.Itoa(o.Port)
	if o.Network == "tcp" || o.Network == "both" {
		cmds = append(cmds, []string{"ip6tables", "-t", "mangle", "-A", iptTProxyChain, "-p", "tcp", "-j", "TPROXY", "--on-port", portStr, "--tproxy-mark", markHex})
	}
	if o.Network == "udp" || o.Network == "both" {
		cmds = append(cmds, []string{"ip6tables", "-t", "mangle", "-A", iptTProxyChain, "-p", "udp", "-j", "TPROXY", "--on-port", portStr, "--tproxy-mark", markHex})
	}
	cmds = append(cmds, []string{"ip6tables", "-t", "mangle", "-I", "PREROUTING", "1", "-j", iptTProxyChain})
	return cmds
}

// RenderIP6TablesTeardown returns idempotent IPv6 cleanup commands for OpenWrt 21.
func RenderIP6TablesTeardown(opts Options) [][]string {
	o := opts.normalized()
	if o.Mode == ModeRedirect {
		return [][]string{
			{"ip6tables", "-t", "nat", "-D", "PREROUTING", "-p", "tcp", "-j", iptRedirectChain},
			{"ip6tables", "-t", "nat", "-D", "OUTPUT", "-p", "tcp", "-j", iptRedirectChain},
			{"ip6tables", "-t", "nat", "-F", iptRedirectChain},
			{"ip6tables", "-t", "nat", "-X", iptRedirectChain},
		}
	}
	markHex := fmt.Sprintf("0x%x", o.TProxyMark)
	tableStr := strconv.Itoa(o.RouteTable)
	return [][]string{
		{"ip6tables", "-t", "mangle", "-D", "PREROUTING", "-j", iptTProxyChain},
		{"ip6tables", "-t", "mangle", "-F", iptTProxyChain},
		{"ip6tables", "-t", "mangle", "-X", iptTProxyChain},
		{"ip", "-6", "rule", "del", "fwmark", markHex, "table", tableStr},
		{"ip", "-6", "route", "flush", "table", tableStr},
	}
}
