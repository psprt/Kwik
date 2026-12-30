package router

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/ruleset"
)

func TestRouterWithSRSRuleSetAndLogicalRules(t *testing.T) {
	cnRS, err := ruleset.ParseList(bytes.NewBufferString("DOMAIN-SUFFIX,cn\nIP-CIDR,223.5.5.0/24\n"))
	if err != nil {
		t.Fatal(err)
	}
	// Round-trip through SRS binary format
	var srsBuf bytes.Buffer
	cnRS.Rules[0].DomainMatcher = ruleset.NewSuccinctDomainMatcher(nil, []string{"cn"})
	if err := ruleset.WriteSRS(&srsBuf, cnRS, ruleset.SRSVersion2); err != nil {
		t.Fatal(err)
	}
	loadedCN, err := ruleset.ReadSRS(bytes.NewReader(srsBuf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}

	rt, err := NewWithRuleSets(config.Route{
		Rules: []config.Rule{
			{RuleSet: []string{"cn"}, Outbound: "direct"},
			{
				Type: "logical",
				Mode: "and",
				Rules: []config.Rule{
					{Network: []string{"udp"}},
					{Port: []uint16{443}},
				},
				Outbound: "block",
			},
			{Protocol: []string{"tls"}, DomainSuffix: []string{"internal.corp"}, Outbound: "direct"},
			{PortRange: []string{"8000:8080"}, Outbound: "alt"},
			{DomainRegex: []string{`^ads?\.\w+\.com$`}, Outbound: "block"},
			{DomainSuffix: []string{"doubleclick.net"}, Outbound: "block"},
			{IPCIDR: []string{"10.0.0.0/8"}, Outbound: "direct"},
		},
		Final: "proxy",
	}, map[string]*ruleset.RuleSet{"cn": loadedCN})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		meta ruleset.MatchMeta
		want string
	}{
		{ruleset.MatchMeta{Host: "www.qq.cn", Port: 443, Network: "tcp"}, "direct"},
		{ruleset.MatchMeta{IP: netip.MustParseAddr("223.5.5.5"), Port: 53, Network: "udp"}, "direct"},
		{ruleset.MatchMeta{Host: "google.com", Port: 443, Network: "udp"}, "block"},
		{ruleset.MatchMeta{Host: "google.com", Port: 443, Network: "tcp"}, "proxy"},
		{ruleset.MatchMeta{Host: "git.internal.corp", Protocol: "tls", Port: 443}, "direct"},
		{ruleset.MatchMeta{Host: "git.internal.corp", Protocol: "http", Port: 80}, "proxy"},
		{ruleset.MatchMeta{Host: "svc.example.com", Port: 8050, Network: "tcp"}, "alt"},
		{ruleset.MatchMeta{Host: "ads.tracker.com", Port: 443}, "block"},
		{ruleset.MatchMeta{Host: "10.2.3.4", Port: 22}, "direct"},
		{ruleset.MatchMeta{Host: "example.org", Port: 443}, "proxy"},
	}
	for _, tc := range cases {
		if got := rt.MatchMeta(tc.meta); got != tc.want {
			t.Errorf("MatchMeta(%+v) = %q, want %q", tc.meta, got, tc.want)
		}
	}

	if got := rt.Match("sub.doubleclick.net:443"); got != "block" {
		t.Fatalf("Match doubleclick = %q, want block", got)
	}

	expRS := rt.ExplainMeta(ruleset.MatchMeta{Host: "www.qq.cn", Port: 443, Network: "tcp"})
	if !expRS.Matched || expRS.RuleIndex != 0 || expRS.RuleSet != "cn" || expRS.Outbound != "direct" {
		t.Fatalf("unexpected ExplainMeta for rule_set: %+v", expRS)
	}
	expFinal := rt.ExplainMeta(ruleset.MatchMeta{Host: "example.org", Port: 443})
	if expFinal.Matched || expFinal.RuleIndex != -1 || expFinal.Outbound != "proxy" {
		t.Fatalf("unexpected ExplainMeta for final: %+v", expFinal)
	}
}
