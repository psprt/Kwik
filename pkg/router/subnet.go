package router

import (
	"net"
	"net/netip"
	"strings"

	"github.com/psprt/kwik/pkg/config"
)

// EvaluateSubnetRules inspects local active network interfaces and returns the first
// matching Surge-style SubnetRule outbound mode (or "" if none matched).
func EvaluateSubnetRules(rules []config.SubnetRule) string {
	if len(rules) == 0 {
		return ""
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, r := range rules {
		mode := strings.TrimSpace(r.OutboundMode)
		if mode == "" {
			continue
		}
		var prefix netip.Prefix
		hasCIDR := false
		if strings.TrimSpace(r.CIDR) != "" {
			p, err := netip.ParsePrefix(strings.TrimSpace(r.CIDR))
			if err != nil {
				continue
			}
			prefix = p
			hasCIDR = true
		}
		wantIface := strings.ToLower(strings.TrimSpace(r.Interface))
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
				continue
			}
			if wantIface != "" && strings.ToLower(ifc.Name) != wantIface {
				continue
			}
			if !hasCIDR {
				return mode
			}
			addrs, err := ifc.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil {
					continue
				}
				addr, ok := netip.AddrFromSlice(ip)
				if ok && prefix.Contains(addr.Unmap()) {
					return mode
				}
			}
		}
	}
	return ""
}
