package router

import (
	"net/netip"
	"testing"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/ruleset"
)

func TestGranularRoutingSrcIPInterfaceAndProcess(t *testing.T) {
	rt, err := New(config.Route{
		Rules: []config.Rule{
			{SrcIPCIDR: []string{"192.168.10.0/24"}, Outbound: "lan-group"},
			{InInterface: []string{"br-guest"}, Outbound: "guest-exit"},
			{ProcessName: []string{"curl"}, Outbound: "direct"},
		},
		Final: "default-out",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := rt.MatchMeta(ruleset.MatchMeta{Host: "example.com", SrcIP: netip.MustParseAddr("192.168.10.42")}); got != "lan-group" {
		t.Fatalf("src_ip_cidr got %q, want lan-group", got)
	}
	if got := rt.MatchMeta(ruleset.MatchMeta{Host: "example.com", InInterface: "br-guest"}); got != "guest-exit" {
		t.Fatalf("in_interface got %q, want guest-exit", got)
	}
	if got := rt.MatchMeta(ruleset.MatchMeta{Host: "example.com", ProcessName: "curl"}); got != "direct" {
		t.Fatalf("process_name got %q, want direct", got)
	}
	if got := rt.MatchMeta(ruleset.MatchMeta{Host: "example.com", SrcIP: netip.MustParseAddr("10.0.0.5"), ProcessName: "wget"}); got != "default-out" {
		t.Fatalf("fallback got %q, want default-out", got)
	}
}
