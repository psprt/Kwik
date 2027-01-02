package main

import (
	"testing"
)

func TestComputeDiffJSONC(t *testing.T) {
	a := []byte(`{
		// comment ignored
		"mode": "client",
		"log_level": "info",
		"low_memory": false,
		"route": { "final": "proxy", "rules": [ { "outbound": "direct" } ] }
	}`)
	b := []byte(`{
		"mode": "client",
		"log_level": "debug",
		"extra": true,
		"route": { "final": "proxy", "rules": [ { "outbound": "direct" }, { "outbound": "block" } ] }
	}`)

	va, err := parseJSONCToAny(a)
	if err != nil {
		t.Fatal(err)
	}
	vb, err := parseJSONCToAny(b)
	if err != nil {
		t.Fatal(err)
	}
	var entries []diffEntry
	computeDiff("", va, vb, &entries)
	if len(entries) != 4 {
		t.Fatalf("expected 4 diff entries, got %d: %+v", len(entries), entries)
	}
	want := map[string]string{
		"extra":           "+",
		"log_level":       "~",
		"low_memory":      "-",
		"route.rules[1]":  "+",
	}
	for _, e := range entries {
		if want[e.Path] != e.Op {
			t.Fatalf("unexpected entry: %+v", e)
		}
	}
}
