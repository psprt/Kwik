package config

import (
	"strings"
	"testing"
)

func TestStripAndParseJSONC(t *testing.T) {
	src := `{
  // Client configuration comment
  "mode": "client",
  "log_level": "debug", /* inline block */
  "inbounds": [
    {
      "tag": "local",
      "type": "mixed",
      "listen": "127.0.0.1:1080", // trailing comma below
    },
  ],
  "outbounds": [
    {
      "tag": "proxy",
      "type": "kpp",
      "server": "https://example.com:443", // preserve // inside string!
      "server_name": "example.com",
      "psk": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    },
    { "tag": "direct", "type": "direct" },
  ],
  "route": {
    "rules": [
      {
        "domain_suffix": [".local", ".lan",],
        "ip_cidr": ["127.0.0.0/8", "10.0.0.0/8",],
        "outbound": "direct",
      },
    ],
    "final": "proxy",
  },
}`
	cfg, err := Parse([]byte(src))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if cfg.Mode != "client" || cfg.LogLevel != "debug" {
		t.Fatalf("unexpected header: %+v", cfg)
	}
	if cfg.Outbounds[0].Server != "https://example.com:443" {
		t.Fatalf("string literal corrupted by comment stripper: %q", cfg.Outbounds[0].Server)
	}
	if cfg.Route.Final != "proxy" || len(cfg.Route.Rules) != 1 {
		t.Fatalf("unexpected route: %+v", cfg.Route)
	}
}

func TestStripJSONCErrors(t *testing.T) {
	if _, err := StripJSONC([]byte(`{"a": 1 /* unterminated`)); err == nil {
		t.Fatal("expected error for unterminated block comment")
	}
	if _, err := Parse([]byte(`{"mode": "unknown"}`)); err == nil || !strings.Contains(err.Error(), "mode must be") {
		t.Fatalf("expected mode validation error, got %v", err)
	}
}
