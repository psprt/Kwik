//go:build linux

package tun

import (
	"strings"
	"testing"
)

func TestBuildLinuxRouteCommandsDualStack(t *testing.T) {
	setup, cleanups := buildLinuxRouteCommands(LinuxRouteOptions{
		Name:         "kwik0",
		CIDR:         "172.24.0.1/30",
		CIDR6:        "fdfe:dcba:9876::1/126",
		MTU:          1500,
		AutoRoute:    true,
		RoutingMark:  0xff,
		RouteTable:   200,
		ExcludeCIDRs: []string{"192.168.8.0/24", "fe80::/10", "2408:823d:1610:421c::/64"},
	})
	join := func(list [][]string) string {
		var b strings.Builder
		for _, c := range list {
			b.WriteString(strings.Join(c, " "))
			b.WriteByte('\n')
		}
		return b.String()
	}
	s := join(setup)
	for _, want := range []string{
		"ip addr replace 172.24.0.1/30 dev kwik0",
		"ip -6 addr replace fdfe:dcba:9876::1/126 dev kwik0",
		"ip link set dev kwik0 mtu 1500 up",
		"ip route replace default dev kwik0 table 200",
		"ip rule add to 192.168.8.0/24 lookup main priority 9000",
		"ip rule add not fwmark 0xff lookup 200 priority 10000",
		"ip -6 route replace default dev kwik0 table 200",
		"ip -6 rule add to fe80::/10 lookup main priority 9000",
		"ip -6 rule add to 2408:823d:1610:421c::/64 lookup main priority 9000",
		"ip -6 rule add not fwmark 0xff lookup 200 priority 10000",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("setup missing %q:\n%s", want, s)
		}
	}
	// Ensure fe80::/10 is not duplicated
	if strings.Count(s, "to fe80::/10") != 1 {
		t.Fatalf("expected single fe80::/10 rule, got:\n%s", s)
	}
	td := join(cleanups)
	for _, want := range []string{
		"ip route flush table 200",
		"ip rule del to 192.168.8.0/24 lookup main priority 9000",
		"ip rule del not fwmark 0xff lookup 200 priority 10000",
		"ip -6 route flush table 200",
		"ip -6 rule del to fe80::/10 lookup main priority 9000",
		"ip -6 rule del to 2408:823d:1610:421c::/64 lookup main priority 9000",
		"ip -6 rule del not fwmark 0xff lookup 200 priority 10000",
	} {
		if !strings.Contains(td, want) {
			t.Fatalf("cleanup missing %q:\n%s", want, td)
		}
	}
}
