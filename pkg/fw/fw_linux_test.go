//go:build linux

package fw

import (
	"strings"
	"testing"
)

func TestTProxyPolicyRouteHelpers(t *testing.T) {
	o := Options{Mode: ModeTProxy, EnableIPv6: true, TProxyMark: 1, RouteTable: 100}.normalized()
	setup := tproxyPolicyRouteSetup(o)
	td := tproxyPolicyRouteTeardown(o)
	if len(setup) != 4 || len(td) != 4 {
		t.Fatalf("expected 4 setup & 4 teardown cmds for dual-stack tproxy, got %d / %d", len(setup), len(td))
	}
	j := ""
	for _, c := range setup {
		j += strings.Join(c, " ") + "\n"
	}
	for _, want := range []string{
		"ip rule add fwmark 0x1 table 100",
		"ip route replace local 0.0.0.0/0 dev lo table 100",
		"ip -6 rule add fwmark 0x1 table 100",
		"ip -6 route replace local ::/0 dev lo table 100",
	} {
		if !strings.Contains(j, want) {
			t.Fatalf("missing %q in:\n%s", want, j)
		}
	}
}
