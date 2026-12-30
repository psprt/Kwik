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

// RealityConfig configures REALITY-style raw-TLS authentication and decoy passthrough.
type RealityConfig struct {
	Enabled     bool     `json:"enabled"`
	PrivateKey  string   `json:"private_key,omitempty"`  // server X25519 private key (hex)
	PublicKey   string   `json:"public_key,omitempty"`   // client X25519 server public key (hex)
	ShortIDs    []string `json:"short_ids,omitempty"`    // server allowed 8-byte short IDs (hex)
	ShortID     string   `json:"short_id,omitempty"`     // client 8-byte short ID (hex)
	Dest        string   `json:"dest,omitempty"`         // server decoy TLS host:port
	ServerNames []string `json:"server_names,omitempty"` // server allowed SNIs
	ServerName  string   `json:"server_name,omitempty"`  // client decoy SNI
}

// Inbound configures a listening socket on client ("mixed") or server ("kpp").
type Inbound struct {
	Tag       string        `json:"tag"`
	Type      string        `json:"type"`                // "mixed" or "kpp"
	Transport string        `json:"transport,omitempty"` // "tls", "reality", "quic", "dual"
	Listen    string        `json:"listen"`
	PSK       string        `json:"psk,omitempty"`
	TLSCert   string        `json:"tls_cert,omitempty"`
	TLSKey    string        `json:"tls_key,omitempty"`
	AutoTLS   bool          `json:"auto_tls,omitempty"` // dev self-signed cert when cert/key omitted
	Fallback  string        `json:"fallback,omitempty"`
	Reality   RealityConfig `json:"reality,omitempty"`
}

// Outbound configures an upstream dialer:
// "kpp", "ss"/"shadowsocks", "anytls", "tuic", "hysteria2"/"hy2", "direct", or "block".
type Outbound struct {
	Tag           string        `json:"tag"`
	Type          string        `json:"type"`
	Transport     string        `json:"transport,omitempty"`      // "tcp", "tls", "utls", "reality", "ws", "ws+tls", "ws+utls", "ws+reality", "quic", "auto"
	Fingerprint   string        `json:"fingerprint,omitempty"`    // "chrome", "firefox", "safari", "ios", "random", "go"
	ALPN          []string      `json:"alpn,omitempty"`
	Server        string        `json:"server,omitempty"`
	ServerName    string        `json:"server_name,omitempty"`
	PSK           string        `json:"psk,omitempty"`
	Method        string        `json:"method,omitempty"`         // Shadowsocks cipher
	Password      string        `json:"password,omitempty"`       // SS/AnyTLS/TUIC/Hy2 password
	UUID          string        `json:"uuid,omitempty"`           // TUIC v5 UUID
	UDPRelayMode  string        `json:"udp_relay_mode,omitempty"` // TUIC v5: "native" | "quic"
	PaddingScheme string        `json:"padding_scheme,omitempty"` // AnyTLS padding scheme
	WSPath        string        `json:"ws_path,omitempty"`
	WSHost        string        `json:"ws_host,omitempty"`
	Insecure      bool          `json:"insecure,omitempty"`
	Reality       RealityConfig `json:"reality,omitempty"`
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

		if c == '/' && i+1 < n && src[i+1] == '/' {
			i += 2
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}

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
	for i := range cfg.Inbounds {
		if cfg.Inbounds[i].Type == "kpp" && cfg.Inbounds[i].Transport == "" {
			if cfg.Inbounds[i].Reality.Enabled {
				cfg.Inbounds[i].Transport = "reality"
			} else {
				cfg.Inbounds[i].Transport = "tls"
			}
		}
		cfg.Inbounds[i].Transport = strings.ToLower(cfg.Inbounds[i].Transport)
	}
	for i := range cfg.Outbounds {
		if cfg.Outbounds[i].Type == "kpp" && cfg.Outbounds[i].Transport == "" {
			if cfg.Outbounds[i].Reality.Enabled {
				cfg.Outbounds[i].Transport = "reality"
			} else {
				cfg.Outbounds[i].Transport = "tls"
			}
		}
		cfg.Outbounds[i].Transport = strings.ToLower(cfg.Outbounds[i].Transport)
	}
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
		oType := strings.ToLower(o.Type)
		switch oType {
		case "kpp":
			if o.Server == "" {
				return fmt.Errorf("outbound %q (kpp): server is required", o.Tag)
			}
			if o.PSK == "" {
				return fmt.Errorf("outbound %q (kpp): psk is required", o.Tag)
			}
			switch o.Transport {
			case "", "tcp", "tls", "utls", "reality", "quic", "auto":
			default:
				return fmt.Errorf("outbound %q: unsupported transport %q", o.Tag, o.Transport)
			}
			if o.Reality.Enabled || o.Transport == "reality" {
				if o.Reality.PublicKey == "" {
					return fmt.Errorf("outbound %q (reality): reality.public_key is required", o.Tag)
				}
			}
		case "ss", "shadowsocks":
			if o.Server == "" {
				return fmt.Errorf("outbound %q (ss): server is required", o.Tag)
			}
			if o.Method == "" {
				return fmt.Errorf("outbound %q (ss): method is required", o.Tag)
			}
			if o.Password == "" {
				return fmt.Errorf("outbound %q (ss): password is required", o.Tag)
			}
			switch o.Transport {
			case "", "tcp", "tls", "utls", "reality", "ws", "ws+tls", "ws+utls", "ws+reality":
			default:
				return fmt.Errorf("outbound %q (ss): unsupported transport %q", o.Tag, o.Transport)
			}
		case "anytls":
			if o.Server == "" {
				return fmt.Errorf("outbound %q (anytls): server is required", o.Tag)
			}
			if o.Password == "" {
				return fmt.Errorf("outbound %q (anytls): password is required", o.Tag)
			}
			switch o.Transport {
			case "", "tcp", "tls", "utls", "reality", "ws", "ws+tls", "ws+utls", "ws+reality":
			default:
				return fmt.Errorf("outbound %q (anytls): unsupported transport %q", o.Tag, o.Transport)
			}
		case "tuic":
			if o.Server == "" {
				return fmt.Errorf("outbound %q (tuic): server is required", o.Tag)
			}
			if o.UUID == "" {
				return fmt.Errorf("outbound %q (tuic): uuid is required", o.Tag)
			}
		case "hysteria2", "hy2":
			if o.Server == "" {
				return fmt.Errorf("outbound %q (hysteria2): server is required", o.Tag)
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
			switch in.Transport {
			case "", "tls", "reality", "quic", "dual":
			default:
				return fmt.Errorf("inbound %q: unsupported transport %q", in.Tag, in.Transport)
			}
			if in.Reality.Enabled || in.Transport == "reality" {
				if in.Reality.PrivateKey == "" {
					return fmt.Errorf("inbound %q (reality): reality.private_key is required", in.Tag)
				}
				if in.Reality.Dest == "" && in.Fallback == "" {
					return fmt.Errorf("inbound %q (reality): reality.dest (or fallback) is required", in.Tag)
				}
			}
			if in.Transport != "reality" && !in.AutoTLS && (in.TLSCert == "" || in.TLSKey == "") {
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
