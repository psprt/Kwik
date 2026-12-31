package fw

import (
	"fmt"
	"strings"
)

// Backend selects which Linux firewall engine manages transparent redirect rules.
type Backend string

const (
	BackendAuto     Backend = "auto"
	BackendNFTables Backend = "nftables"
	BackendIPTables Backend = "iptables"
	BackendNone     Backend = "none"
)

// Mode describes the transparent redirection mechanism.
type Mode string

const (
	ModeRedirect Mode = "redirect"
	ModeTProxy   Mode = "tproxy"
)

// Options defines the firewall rules to install or render.
type Options struct {
	Backend      Backend
	Mode         Mode
	Port         int
	Network      string // "tcp", "udp", or "both"
	RoutingMark  uint32 // SO_MARK exempting Kwik's own outbound traffic
	TProxyMark   uint32 // fwmark used to steer packets into policy route table
	RouteTable   int    // policy route table ID (defaults to 100 for TPROXY)
	ExcludeCIDRs []string
	EnableIPv6   bool
}

// Status reports the active firewall manager state for /health and /firewall/status.
type Status struct {
	Active  bool     `json:"active"`
	Backend string   `json:"backend"`
	Mode    string   `json:"mode,omitempty"`
	Port    int      `json:"port,omitempty"`
	Table   int      `json:"route_table,omitempty"`
	Mark    uint32   `json:"tproxy_mark,omitempty"`
	Notes   string   `json:"notes,omitempty"`
	Exclude []string `json:"exclude_cidrs,omitempty"`
}

// DefaultExcludeCIDRs are always bypassed so loopback, LAN, link-local, and multicast stay direct.
var DefaultExcludeCIDRs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
}

// DefaultExcludeCIDRsV6 are always bypassed for IPv6 loopback, ULA, link-local, multicast, and v4-mapped prefixes.
var DefaultExcludeCIDRsV6 = []string{
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
	"::ffff:0:0/96",
}

func (o Options) normalized() Options {
	out := o
	if out.Backend == "" {
		out.Backend = BackendAuto
	}
	if out.Mode == "" {
		out.Mode = ModeRedirect
	}
	if out.Network == "" {
		if out.Mode == ModeRedirect {
			out.Network = "tcp"
		} else {
			out.Network = "both"
		}
	}
	out.Network = strings.ToLower(out.Network)
	if out.TProxyMark == 0 {
		out.TProxyMark = 1
	}
	if out.RouteTable == 0 {
		out.RouteTable = 100
	}
	seen := make(map[string]bool)
	var excl []string
	all := append([]string(nil), DefaultExcludeCIDRs...)
	if out.EnableIPv6 {
		all = append(all, DefaultExcludeCIDRsV6...)
	}
	all = append(all, out.ExcludeCIDRs...)
	for _, c := range all {
		c = strings.TrimSpace(c)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		excl = append(excl, c)
	}
	out.ExcludeCIDRs = excl
	return out
}

func validateOptions(o Options) error {
	if o.Port <= 0 || o.Port > 65535 {
		return fmt.Errorf("invalid firewall redirect port %d", o.Port)
	}
	return nil
}
