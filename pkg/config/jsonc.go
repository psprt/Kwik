package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// Config represents the top-level JSONC configuration for Kwik.
type Config struct {
	Mode      string     `json:"mode"`      // "client" or "server"
	LogLevel  string     `json:"log_level"` // "debug", "info", "warn", "error"
	Inbounds  []Inbound  `json:"inbounds"`
	Outbounds []Outbound `json:"outbounds"`
	Route     Route      `json:"route"`
}

// Inbound configures a listening socket on client ("mixed") or server ("kpp").
type Inbound struct {
	Tag      string `json:"tag"`
	Type     string `json:"type"` // "mixed" or "kpp"
	Listen   string `json:"listen"`
	PSK      string `json:"psk,omitempty"`
	TLSCert  string `json:"tls_cert,omitempty"`
	TLSKey   string `json:"tls_key,omitempty"`
	AutoTLS  bool   `json:"auto_tls,omitempty"` // dev self-signed cert when cert/key omitted
	Fallback string `json:"fallback,omitempty"`
}

// Outbound configures an upstream dialer ("kpp", "direct", or "block").
type Outbound struct {
	Tag        string `json:"tag"`
	Type       string `json:"type"` // "kpp", "direct", "block"
	Server     string `json:"server,omitempty"`
	ServerName string `json:"server_name,omitempty"`
	PSK        string `json:"psk,omitempty"`
	Insecure   bool   `json:"insecure,omitempty"`
}

// Route configures rule-based traffic dispatch.
type Route struct {
	Rules []Rule `json:"rules"`
	Final string `json:"final"`
}

// Rule matches target addresses/ports and selects an outbound tag.
type Rule struct {
	Domain        []string `json:"domain,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainKeyword []string `json:"domain_keyword,omitempty"`
	IPCIDR        []string `json:"ip_cidr,omitempty"`
	Port          []uint16 `json:"port,omitempty"`
	Outbound      string   `json:"outbound"`
}

// StripJSONC removes // line comments, /* ... */ block comments, and trailing
// commas before '}' or ']' while preserving string literals and escape sequences.
func StripJSONC(src []byte) ([]byte, error) {
	out := make([]byte, 0, len(src))
	n := len(src)
	i := 0
	inStr := false

	for i < n {
		c := src[i]
		if inStr {
			out = append(out, c)
			if c == '\\' && i+1 < n {
				i++
				out = append(out, src[i])
			} else if c == '"' {
				inStr = false
			}
			i++
			continue
		}

		if c == '"' {
			inStr = true
			out = append(out, c)
			i++
			continue
		}

		// Line comment //
		if c == '/' && i+1 < n && src[i+1] == '/' {
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}

		// Block comment /* ... */
		if c == '/' && i+1 < n && src[i+1] == '*' {
			i += 2
			closed := false
			for i+1 < n {
				if src[i] == '*' && src[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				if src[i] == '\n' {
					out = append(out, '\n')
				}
				i++
			}
			if !closed {
				return nil, errors.New("unterminated block comment in JSONC")
			}
			continue
		}

		out = append(out, c)
		i++
	}

	if inStr {
		return nil, errors.New("unterminated string literal in JSONC")
	}

	// Second pass: remove trailing commas before '}' or ']'.
	res := make([]byte, 0, len(out))
	inStr = false
	for j := 0; j < len(out); j++ {
		c := out[j]
		if inStr {
			res = append(res, c)
			if c == '\\' && j+1 < len(out) {
				j++
				res = append(res, out[j])
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			res = append(res, c)
			continue
		}
		if c == ',' {
			k := j + 1
			for k < len(out) && (out[k] == ' ' || out[k] == '\t' || out[k] == '\r' || out[k] == '\n') {
				k++
			}
			if k < len(out) && (out[k] == '}' || out[k] == ']') {
				continue
			}
		}
		res = append(res, c)
	}
	return res, nil
}

// Parse parses JSONC bytes into a validated Config.
func Parse(data []byte) (*Config, error) {
	clean, err := StripJSONC(data)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(clean, &cfg); err != nil {
		return nil, fmt.Errorf("invalid JSONC config: %w", err)
	}
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// LoadFile reads and parses a JSONC config file from disk.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Validate checks schema consistency and required fields.
func (c *Config) Validate() error {
	if c.Mode != "client" && c.Mode != "server" {
		return fmt.Errorf("mode must be \"client\" or \"server\", got %q", c.Mode)
	}
	if len(c.Inbounds) == 0 {
		return errors.New("at least one inbound is required")
	}

	outTags := make(map[string]bool)
	for i, o := range c.Outbounds {
		if o.Tag == "" {
			return fmt.Errorf("outbounds[%d].tag is required", i)
		}
		if outTags[o.Tag] {
			return fmt.Errorf("duplicate outbound tag %q", o.Tag)
		}
		outTags[o.Tag] = true
		switch o.Type {
		case "kpp":
			if o.Server == "" {
				return fmt.Errorf("outbound %q (kpp): server is required", o.Tag)
			}
			if o.PSK == "" {
				return fmt.Errorf("outbound %q (kpp): psk is required", o.Tag)
			}
		case "direct", "block":
		default:
			return fmt.Errorf("outbound %q: unsupported type %q", o.Tag, o.Type)
		}
	}

	inTags := make(map[string]bool)
	for i, in := range c.Inbounds {
		if in.Tag == "" {
			return fmt.Errorf("inbounds[%d].tag is required", i)
		}
		if inTags[in.Tag] {
			return fmt.Errorf("duplicate inbound tag %q", in.Tag)
		}
		inTags[in.Tag] = true
		if in.Listen == "" {
			return fmt.Errorf("inbound %q: listen address is required", in.Tag)
		}
		switch in.Type {
		case "mixed":
		case "kpp":
			if in.PSK == "" {
				return fmt.Errorf("inbound %q (kpp): psk is required", in.Tag)
			}
			if !in.AutoTLS && (in.TLSCert == "" || in.TLSKey == "") {
				return fmt.Errorf("inbound %q (kpp): tls_cert and tls_key are required (or set auto_tls: true for dev)", in.Tag)
			}
		default:
			return fmt.Errorf("inbound %q: unsupported type %q", in.Tag, in.Type)
		}
	}

	for i, r := range c.Route.Rules {
		if r.Outbound == "" {
			return fmt.Errorf("route.rules[%d].outbound is required", i)
		}
		if len(outTags) > 0 && !outTags[r.Outbound] {
			return fmt.Errorf("route.rules[%d].outbound %q not found", i, r.Outbound)
		}
		for _, cidr := range r.IPCIDR {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				return fmt.Errorf("route.rules[%d]: invalid ip_cidr %q: %w", i, cidr, err)
			}
		}
	}
	if c.Route.Final != "" && len(outTags) > 0 && !outTags[c.Route.Final] {
		return fmt.Errorf("route.final outbound %q not found", c.Route.Final)
	}
	return nil
}
