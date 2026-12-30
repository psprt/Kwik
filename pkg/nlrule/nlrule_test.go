package nlrule

import (
	"slices"
	"testing"
)

func TestCompileNaturalLanguageRules(t *testing.T) {
	r1, err := Compile("把 OpenAI 和 Claude 都走 us-node")
	if err != nil {
		t.Fatal(err)
	}
	if r1.Rule.Outbound != "us-node" {
		t.Fatalf("outbound = %q, want us-node", r1.Rule.Outbound)
	}
	if !slices.Contains(r1.Rule.DomainSuffix, "openai.com") || !slices.Contains(r1.Rule.DomainSuffix, "anthropic.com") {
		t.Fatalf("missing expected AI domains: %+v", r1.Rule.DomainSuffix)
	}

	r2, err := Compile("拦截 UDP 443")
	if err != nil {
		t.Fatal(err)
	}
	if r2.Rule.Outbound != "block" || !slices.Contains(r2.Rule.Network, "udp") || !slices.Contains(r2.Rule.Port, uint16(443)) {
		t.Fatalf("unexpected UDP 443 block rule: %+v", r2.Rule)
	}

	r3, err := Compile("局域网和 .cn 域名直连")
	if err != nil {
		t.Fatal(err)
	}
	if r3.Rule.Outbound != "direct" || !slices.Contains(r3.Rule.DomainSuffix, "cn") || len(r3.Rule.IPCIDR) == 0 {
		t.Fatalf("unexpected LAN/.cn rule: %+v", r3.Rule)
	}

	r4, err := Compile("route example.com through hk-anytls")
	if err != nil {
		t.Fatal(err)
	}
	if r4.Rule.Outbound != "hk-anytls" || !slices.Contains(r4.Rule.DomainSuffix, "example.com") {
		t.Fatalf("unexpected English rule: %+v", r4.Rule)
	}

	if _, err := Compile("你好世界"); err == nil {
		t.Fatal("expected error for unrecognized intent")
	}
	if _, err := Compile(""); err == nil {
		t.Fatal("expected error for empty intent")
	}
}
