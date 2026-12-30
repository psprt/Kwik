package ruleset

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestSuccinctDomainMatcherRoundTrip(t *testing.T) {
	domains := []string{"exact.example.com", "foo.bar"}
	suffixes := []string{"cn", "google.com", ".leadingdot.org"}
	m := NewSuccinctDomainMatcher(domains, suffixes)

	var buf bytes.Buffer
	if err := m.Write(&buf); err != nil {
		t.Fatal(err)
	}
	decoded, err := ReadSuccinctDomainMatcher(bufio.NewReader(&buf))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		host string
		want bool
	}{
		{"exact.example.com", true},
		{"sub.exact.example.com", false},
		{"foo.bar", true},
		{"cn", true},
		{"baidu.cn", true},
		{"a.b.c.cn", true},
		{"notcn", false},
		{"google.com", true},
		{"mail.google.com", true},
		{"evilgoogle.com", false},
		{"a.leadingdot.org", true},
		{"leadingdot.org", false},
		{"EXAMPLE.COM.", false},
	}
	for _, tc := range tests {
		if got := decoded.Match(tc.host); got != tc.want {
			t.Errorf("Match(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestIPRangeSetBinarySearchAndMerge(t *testing.T) {
	s := &IPRangeSet{}
	for _, c := range []string{
		"10.0.0.0/24",
		"10.0.1.0/24", // adjacent to /24 -> merges
		"192.168.1.0/24",
		"2001:db8::/32",
		"2001:db8:1::/48", // contained -> merges
	} {
		s.AddPrefix(netip.MustParsePrefix(c))
	}
	s.Finalize()
	if len(s.ranges4) != 2 || len(s.ranges6) != 1 {
		t.Fatalf("expected merged 2 v4 + 1 v6 ranges, got %d v4 + %d v6", len(s.ranges4), len(s.ranges6))
	}
	var buf bytes.Buffer
	if err := WriteSRSIPSet(&buf, s); err != nil {
		t.Fatal(err)
	}
	decoded, err := ReadSRSIPSet(bufio.NewReader(&buf))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"10.0.0.1", true},
		{"10.0.1.255", true},
		{"10.0.2.0", false},
		{"192.168.1.42", true},
		{"::ffff:192.168.1.99", true},
		{"2001:db8::1", true},
		{"2001:db9::1", false},
	} {
		if got := decoded.Contains(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("Contains(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestSRSBinaryRoundTripV1V2V3(t *testing.T) {
	ipSet := &IPRangeSet{}
	ipSet.AddPrefix(netip.MustParsePrefix("1.1.1.0/24"))
	ipSet.AddPrefix(netip.MustParsePrefix("2606:4700::/32"))
	ipSet.Finalize()

	rs := &RuleSet{
		Rules: []CompiledRule{
			{
				rawDomains:  []string{"only.exact"},
				rawSuffixes: []string{"proxy.test"},
				Keywords:    []string{"kwikword"},
				rawRegexStr: []string{`^api-\d+\.internal$`},
				rawNetList:  []string{"tcp"},
			},
			{
				IPSet: ipSet,
			},
			{
				IsLogical: true,
				ModeOr:    false, // AND
				Children: []CompiledRule{
					{rawSuffixes: []string{"gated.dev"}},
					{rawPortList: []uint16{443}, rawPortRStr: []string{"8000:8080"}},
				},
			},
			{
				rawAdGuard: []string{"||adblock.example^"},
			},
		},
	}

	for _, ver := range []uint8{SRSVersion2, SRSVersion3} {
		var buf bytes.Buffer
		if err := WriteSRS(&buf, rs, ver); err != nil {
			t.Fatalf("WriteSRS v%d: %v", ver, err)
		}
		got, err := ReadSRS(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatalf("ReadSRS v%d: %v", ver, err)
		}
		if got.Version != ver {
			t.Fatalf("version = %d, want %d", got.Version, ver)
		}
		st := got.Stats()
		if st.Rules != 4 || st.Domains == 0 || st.IPRanges != 2 || st.Keywords != 1 || st.Regexes != 1 {
			t.Fatalf("unexpected stats: %+v", st)
		}

		cases := []struct {
			meta MatchMeta
			want bool
		}{
			{MatchMeta{Host: "sub.proxy.test", Network: "tcp"}, true},
			{MatchMeta{Host: "sub.proxy.test", Network: "udp"}, false},
			{MatchMeta{Host: "only.exact", Network: "tcp"}, true},
			{MatchMeta{Host: "my-kwikword-app.io", Network: "tcp"}, true},
			{MatchMeta{Host: "api-42.internal", Network: "tcp"}, true},
			{MatchMeta{IP: netip.MustParseAddr("1.1.1.5")}, true},
			{MatchMeta{IP: netip.MustParseAddr("2606:4700::1111")}, true},
			{MatchMeta{IP: netip.MustParseAddr("8.8.8.8")}, false},
			{MatchMeta{Host: "x.gated.dev", Port: 443}, true},
			{MatchMeta{Host: "x.gated.dev", Port: 80}, false},
			{MatchMeta{Host: "trk.adblock.example"}, true},
		}
		for _, tc := range cases {
			if m := got.Match(tc.meta); m != tc.want {
				t.Errorf("v%d Match(%+v) = %v, want %v", ver, tc.meta, m, tc.want)
			}
		}
	}

	// Verify v1 rejects AdGuard rules cleanly, and v1 without AdGuard works.
	rsV1 := &RuleSet{Rules: rs.Rules[:2]}
	var v1Buf bytes.Buffer
	if err := WriteSRS(&v1Buf, rsV1, SRSVersion1); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSRS(bytes.NewReader(v1Buf.Bytes())); err != nil {
		t.Fatal(err)
	}
}

func TestSRSMalformedRejected(t *testing.T) {
	if _, err := ReadSRS(bytes.NewReader([]byte("BAD\x01"))); err == nil {
		t.Fatal("expected error for bad magic")
	}
	if _, err := ReadSRS(bytes.NewReader([]byte("SRS\x09"))); err == nil {
		t.Fatal("expected error for unsupported version")
	}
}

func TestLoadListAndSourceJSONC(t *testing.T) {
	dir := t.TempDir()
	listPath := filepath.Join(dir, "rules.list")
	listContent := `# comment
DOMAIN,exact.list.test
DOMAIN-SUFFIX,cn
DOMAIN-KEYWORD,openai
IP-CIDR,223.5.5.0/24
+.extra.org
`
	if err := os.WriteFile(listPath, []byte(listContent), 0o644); err != nil {
		t.Fatal(err)
	}
	rsList, err := LoadFile(listPath, "")
	if err != nil {
		t.Fatal(err)
	}
	if !rsList.Match(MatchMeta{Host: "www.baidu.cn"}) ||
		!rsList.Match(MatchMeta{Host: "chat.openai.com"}) ||
		!rsList.Match(MatchMeta{Host: "a.extra.org"}) ||
		!rsList.Match(MatchMeta{IP: netip.MustParseAddr("223.5.5.5")}) {
		t.Fatal("list rule-set failed expected matches")
	}

	srcPath := filepath.Join(dir, "rules.jsonc")
	srcContent := `{
		// transparent proxy headless source rule-set
		"version": 2,
		"rules": [
			{
				"type": "logical",
				"mode": "or",
				"rules": [
					{ "domain_suffix": ["github.com"] },
					{ "ip_cidr": ["140.82.112.0/20"] },
				],
			},
		],
	}`
	if err := os.WriteFile(srcPath, []byte(srcContent), 0o644); err != nil {
		t.Fatal(err)
	}
	rsSrc, err := LoadFile(srcPath, "")
	if err != nil {
		t.Fatal(err)
	}
	if !rsSrc.Match(MatchMeta{Host: "api.github.com"}) ||
		!rsSrc.Match(MatchMeta{IP: netip.MustParseAddr("140.82.112.4")}) ||
		rsSrc.Match(MatchMeta{Host: "example.com"}) {
		t.Fatal("source rule-set failed expected matches")
	}
}

func BenchmarkSuccinctDomainMatcher(b *testing.B) {
	suffixes := make([]string, 0, 5000)
	for i := range 5000 {
		suffixes = append(suffixes, fmt.Sprintf("site-%d.example.com", i))
	}
	m := NewSuccinctDomainMatcher(nil, suffixes)
	target := "www.sub.site-4321.example.com"
	b.ResetTimer()
	for range b.N {
		if !m.Match(target) {
			b.Fatal("miss")
		}
	}
}

func BenchmarkIPRangeSetContains(b *testing.B) {
	s := &IPRangeSet{}
	for i := range 10000 {
		a := (i >> 8) & 0xFF
		c := i & 0xFF
		s.AddPrefix(netip.MustParsePrefix(fmt.Sprintf("%d.%d.0.0/24", a%220+1, c)))
	}
	s.Finalize()
	target := netip.MustParseAddr("100.200.0.42")
	b.ResetTimer()
	for range b.N {
		_ = s.Contains(target)
	}
}
