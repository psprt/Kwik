package config

import (
	"os"
	"strings"
	"testing"
)

func TestFormatJSONCPreservesCommentsAndRoundTrips(t *testing.T) {
	input := `{
// top comment
"mode":   "client",   // inline comment
/* block comment */
"inbounds":[{"tag":"m","type":"mixed","listen":"127.0.0.1:0"}],
"outbounds":[
{"tag":"direct","type":"direct"},
{"tag":"block","type":"block"}
],
"route":{"rules":[],"final":"direct"}
}`
	formatted, err := FormatJSONC([]byte(input))
	if err != nil {
		t.Fatalf("FormatJSONC failed: %v", err)
	}
	s := string(formatted)
	for _, want := range []string{"// top comment", "// inline comment", "/* block comment */", "  \"mode\": \"client\","} {
		if !strings.Contains(s, want) {
			t.Fatalf("formatted output missing %q:\n%s", want, s)
		}
	}
	if _, err := Parse(formatted); err != nil {
		t.Fatalf("formatted output failed Parse: %v\n%s", err, s)
	}
}

func TestFormatJSONCPreservesInlineContainers(t *testing.T) {
	input := `{
  "dns": {
    "direct_domains": ["local", "lan"]
  },
  "outbounds": [
    { "tag": "direct", "type": "direct" },
    { "tag": "block", "type": "block" }
  ],
  "route": { "rules": [], "final": "direct" }
}
`
	out, err := FormatJSONC([]byte(input))
	if err != nil {
		t.Fatalf("FormatJSONC failed: %v", err)
	}
	if string(out) != input {
		t.Fatalf("inline containers were not preserved:\nGOT:\n%s\nWANT:\n%s", string(out), input)
	}
}

func TestFormatJSONCOnExamples(t *testing.T) {
	for _, path := range []string{
		"../../examples/client.jsonc",
		"../../examples/ktp-suite.jsonc",
		"../../examples/multi-profile.jsonc",
		"../../examples/server.jsonc",
		"../../packaging/openwrt/config.jsonc",
	} {
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		out, err := FormatJSONC(src)
		if err != nil {
			t.Fatalf("format %s failed: %v", path, err)
		}
		if _, err := Parse(out); err != nil {
			t.Fatalf("re-parse %s failed: %v", path, err)
		}
		out2, err := FormatJSONC(out)
		if err != nil {
			t.Fatalf("idempotent re-format %s failed: %v", path, err)
		}
		if string(out) != string(out2) {
			t.Fatalf("FormatJSONC not idempotent on %s", path)
		}
	}
}

func TestValidateJSONCWithDiag(t *testing.T) {
	res := ValidateJSONCWithDiag([]byte("{\n  \"mode\": \"client\",\n  \"bad\": [\n}"))
	if res.Valid {
		t.Fatal("expected invalid JSONC")
	}
	if res.Line < 1 || res.Column < 1 {
		t.Fatalf("expected valid line/col, got %+v", res)
	}
}
