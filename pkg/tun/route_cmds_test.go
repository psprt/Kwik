package tun

import (
	"strings"
	"testing"
)

func joinCmds(list [][]string) string {
	var b strings.Builder
	for _, c := range list {
		b.WriteString(strings.Join(c, " "))
		b.WriteByte('\n')
	}
	return b.String()
}

func TestBuildDarwinRouteCommandsDualStack(t *testing.T) {
	setup, cleanups, err := buildDarwinRouteCommands(RouteOptions{
		Name:      "utun7",
		CIDR:      "172.24.0.1/30",
		CIDR6:     "fdfe:dcba:9876::1/126",
		MTU:       1500,
		AutoRoute: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	s := joinCmds(setup)
	for _, want := range []string{
		"ifconfig utun7 inet 172.24.0.1 172.24.0.2 netmask 255.255.255.252 mtu 1500 up",
		"route -n add -net 0.0.0.0/1 -interface utun7",
		"route -n add -net 128.0.0.0/1 -interface utun7",
		"ifconfig utun7 inet6 fdfe:dcba:9876::1 prefixlen 126 up",
		"route -n add -inet6 ::/1 -interface utun7",
		"route -n add -inet6 8000::/1 -interface utun7",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("darwin setup missing %q:\n%s", want, s)
		}
	}
	td := joinCmds(cleanups)
	for _, want := range []string{
		"route -n delete -net 0.0.0.0/1 -interface utun7",
		"route -n delete -net 128.0.0.0/1 -interface utun7",
		"route -n delete -inet6 ::/1 -interface utun7",
		"route -n delete -inet6 8000::/1 -interface utun7",
	} {
		if !strings.Contains(td, want) {
			t.Fatalf("darwin cleanup missing %q:\n%s", want, td)
		}
	}
	if _, _, err := buildDarwinRouteCommands(RouteOptions{Name: "utun7", CIDR6: "10.0.0.1/24"}); err == nil {
		t.Fatal("expected error for IPv4 CIDR passed as inet6_address")
	}
	if _, _, err := buildDarwinRouteCommands(RouteOptions{Name: "utun7"}); err == nil {
		t.Fatal("expected error when both CIDR and CIDR6 are empty")
	}
}

func TestBuildWindowsRouteCommandsDualStack(t *testing.T) {
	setup, cleanups, err := buildWindowsRouteCommands(RouteOptions{
		Name:      "kwik0",
		CIDR:      "172.24.0.1/30",
		CIDR6:     "fdfe:dcba:9876::1/126",
		MTU:       1500,
		AutoRoute: true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	s := joinCmds(setup)
	for _, want := range []string{
		"netsh interface ipv4 set address name=kwik0 source=static address=172.24.0.1 mask=255.255.255.252",
		"netsh interface ipv4 set subinterface kwik0 mtu=1500 store=active",
		"netsh interface ipv4 add route 0.0.0.0/1 kwik0 metric=5 store=active",
		"netsh interface ipv4 add route 128.0.0.0/1 kwik0 metric=5 store=active",
		"netsh interface ipv6 set address interface=kwik0 address=fdfe:dcba:9876::1/126 store=active",
		"netsh interface ipv6 set subinterface kwik0 mtu=1500 store=active",
		"netsh interface ipv6 add route ::/1 kwik0 metric=5 store=active",
		"netsh interface ipv6 add route 8000::/1 kwik0 metric=5 store=active",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("windows setup missing %q:\n%s", want, s)
		}
	}
	td := joinCmds(cleanups)
	for _, want := range []string{
		"netsh interface ipv4 delete route 0.0.0.0/1 kwik0 store=active",
		"netsh interface ipv4 delete route 128.0.0.0/1 kwik0 store=active",
		"netsh interface ipv6 delete route ::/1 kwik0 store=active",
		"netsh interface ipv6 delete route 8000::/1 kwik0 store=active",
	} {
		if !strings.Contains(td, want) {
			t.Fatalf("windows cleanup missing %q:\n%s", want, td)
		}
	}
	// IPv6-only case
	s6, _, err := buildWindowsRouteCommands(RouteOptions{Name: "kwik0", CIDR6: "fc00::1/64", AutoRoute: false})
	if err != nil || len(s6) != 2 {
		t.Fatalf("expected 2 IPv6-only cmds, got %d err=%v", len(s6), err)
	}
}
