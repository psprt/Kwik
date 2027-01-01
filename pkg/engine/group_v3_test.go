package engine

import (
	"testing"

	"github.com/psprt/kwik/pkg/config"
)

func TestSmartAndLoadBalanceGroups(t *testing.T) {
	sg := newOutboundGroupWithAll(config.Outbound{
		Tag:          "Smart",
		Type:         "smart",
		Outbounds:    []string{"JP-01", "SG-01", "HK-01"},
		Filter:       "^(JP|SG)",
		StickyTTLSec: 60,
	}, nil)
	if len(sg.Members) != 2 {
		t.Fatalf("expected filter to keep JP-01 & SG-01, got %v", sg.Members)
	}
	// JP-01 has lower raw ping (45ms) but high failure rate; SG-01 has higher ping (65ms) and 100% success.
	sg.RecordDialResult("JP-01", false, 0)
	sg.RecordDialResult("JP-01", true, 45)
	sg.RecordDialResult("SG-01", true, 65)
	sg.RecordDialResult("SG-01", true, 62)

	cands := sg.Candidates("api.openai.com")
	if len(cands) == 0 || cands[0] != "SG-01" {
		t.Fatalf("expected smart group to prefer reliable SG-01, got %v", cands)
	}

	lb := newOutboundGroup(config.Outbound{
		Tag:       "LB",
		Type:      "load-balance",
		Outbounds: []string{"A", "B", "C"},
		Strategy:  "round-robin",
	})
	first := lb.Candidates("example.com")[0]
	second := lb.Candidates("example.com")[0]
	if first == second {
		t.Fatalf("expected round-robin to alternate, got %q then %q", first, second)
	}

	ch := newOutboundGroup(config.Outbound{
		Tag:       "CH",
		Type:      "load-balance",
		Outbounds: []string{"A", "B", "C"},
		Strategy:  "consistent-hashing",
	})
	if ch.Candidates("google.com")[0] != ch.Candidates("google.com")[0] {
		t.Fatal("expected consistent-hashing to stay deterministic for same host")
	}
}
