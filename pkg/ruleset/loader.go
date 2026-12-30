package ruleset

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/psprt/kwik/pkg/config"
)

// LoadFile loads a rule-set from disk. If format is empty, it is inferred from the file extension.
func LoadFile(path, format string) (*RuleSet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if format == "" {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".srs":
			format = "binary"
		case ".list", ".txt":
			format = "list"
		case ".json", ".jsonc":
			format = "source"
		default:
			if len(data) >= 3 && data[0] == 'S' && data[1] == 'R' && data[2] == 'S' {
				format = "binary"
			} else {
				format = "source"
			}
		}
	}
	return Parse(data, format)
}

// Parse parses raw rule-set bytes in "binary" (.srs), "list" (Clash/Surge), or "source" (JSON/JSONC).
func Parse(data []byte, format string) (*RuleSet, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "binary", "srs":
		return ReadSRS(bytes.NewReader(data))
	case "list", "text":
		return ParseList(bytes.NewReader(data))
	case "source", "json", "jsonc":
		return ParseSourceJSONC(data)
	default:
		return nil, fmt.Errorf("ruleset: unsupported format %q", format)
	}
}

// LoadRemote downloads a rule-set from rawURL, caches it to cachePath if provided,
// and falls back to the cached file if the network fetch fails.
func LoadRemote(rawURL, format, cachePath string, timeout time.Duration) (*RuleSet, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(rawURL)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			data, rerr := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
			if rerr == nil {
				rs, perr := Parse(data, format)
				if perr == nil {
					if cachePath != "" {
						_ = os.MkdirAll(filepath.Dir(cachePath), 0o755)
						_ = os.WriteFile(cachePath, data, 0o644)
					}
					return rs, nil
				}
				err = perr
			} else {
				err = rerr
			}
		} else {
			err = fmt.Errorf("HTTP %d fetching %s", resp.StatusCode, rawURL)
		}
	}
	if cachePath != "" {
		if rs, cerr := LoadFile(cachePath, format); cerr == nil {
			return rs, nil
		}
	}
	return nil, err
}

// ParseList parses Clash/Surge text rule lists (DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD,
// IP-CIDR, IP-CIDR6, DST-PORT, "+.example.com", bare domains, or bare CIDRs).
func ParseList(r io.Reader) (*RuleSet, error) {
	var (
		domains  []string
		suffixes []string
		keywords []string
		ipSet    IPRangeSet
		ports    map[uint16]bool
		portRs   []PortRange
	)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		if idx := strings.Index(line, " #"); idx > 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if strings.Contains(line, ",") {
			parts := strings.Split(line, ",")
			kind := strings.ToUpper(strings.TrimSpace(parts[0]))
			if len(parts) < 2 {
				continue
			}
			val := strings.TrimSpace(parts[1])
			switch kind {
			case "DOMAIN":
				domains = append(domains, val)
			case "DOMAIN-SUFFIX":
				suffixes = append(suffixes, val)
			case "DOMAIN-KEYWORD":
				keywords = append(keywords, strings.ToLower(val))
			case "IP-CIDR", "IP-CIDR6":
				if p, err := netip.ParsePrefix(val); err == nil {
					ipSet.AddPrefix(p)
				}
			case "DST-PORT":
				if strings.Contains(val, "-") {
					p2 := strings.SplitN(val, "-", 2)
					if pr, err := ParsePortRange(p2[0] + ":" + p2[1]); err == nil {
						portRs = append(portRs, pr)
					}
				} else if v, err := strconv.ParseUint(val, 10, 16); err == nil {
					if ports == nil {
						ports = make(map[uint16]bool)
					}
					ports[uint16(v)] = true
				}
			}
			continue
		}
		// Bare Clash payload entries: "+.example.com", ".example.com", CIDR, or domain
		if strings.HasPrefix(line, "+.") {
			suffixes = append(suffixes, strings.TrimPrefix(line, "+."))
		} else if strings.HasPrefix(line, ".") {
			suffixes = append(suffixes, strings.TrimPrefix(line, "."))
		} else if p, err := netip.ParsePrefix(line); err == nil {
			ipSet.AddPrefix(p)
		} else if addr, err := netip.ParseAddr(line); err == nil {
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			ipSet.AddPrefix(netip.PrefixFrom(addr, bits))
		} else {
			domains = append(domains, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}

	rs := &RuleSet{Version: 1, Format: "list"}
	if len(domains) > 0 || len(suffixes) > 0 {
		rs.Rules = append(rs.Rules, CompiledRule{
			DomainMatcher: NewSuccinctDomainMatcher(domains, suffixes),
		})
	}
	for _, kw := range keywords {
		rs.Rules = append(rs.Rules, CompiledRule{Keywords: []string{kw}})
	}
	if len(ipSet.ranges4) > 0 || len(ipSet.ranges6) > 0 {
		ipSet.Finalize()
		rs.Rules = append(rs.Rules, CompiledRule{IPSet: &ipSet})
	}
	if len(ports) > 0 || len(portRs) > 0 {
		rs.Rules = append(rs.Rules, CompiledRule{Ports: ports, PortRanges: portRs})
	}
	return rs, nil
}

type sourceRuleSet struct {
	Version uint8        `json:"version"`
	Rules   []sourceRule `json:"rules"`
}

type sourceRule struct {
	Type          string       `json:"type,omitempty"`
	Mode          string       `json:"mode,omitempty"`
	Rules         []sourceRule `json:"rules,omitempty"`
	Network       []string     `json:"network,omitempty"`
	Domain        []string     `json:"domain,omitempty"`
	DomainSuffix  []string     `json:"domain_suffix,omitempty"`
	DomainKeyword []string     `json:"domain_keyword,omitempty"`
	DomainRegex   []string     `json:"domain_regex,omitempty"`
	AdGuardDomain []string     `json:"adguard_domain,omitempty"`
	IPCIDR        []string     `json:"ip_cidr,omitempty"`
	Port          []uint16     `json:"port,omitempty"`
	PortRange     []string     `json:"port_range,omitempty"`
	Invert        bool         `json:"invert,omitempty"`
}

// ParseSourceJSONC parses a transparent proxy headless source rule-set JSON/JSONC document.
func ParseSourceJSONC(data []byte) (*RuleSet, error) {
	clean, err := config.StripJSONC(data)
	if err != nil {
		return nil, err
	}
	var doc sourceRuleSet
	if err := json.Unmarshal(clean, &doc); err != nil {
		return nil, fmt.Errorf("ruleset: invalid source JSONC: %w", err)
	}
	if doc.Version == 0 {
		doc.Version = 1
	}
	rs := &RuleSet{
		Version: doc.Version,
		Format:  "source",
		Rules:   make([]CompiledRule, 0, len(doc.Rules)),
	}
	for i := range doc.Rules {
		cr, err := compileSourceRule(&doc.Rules[i])
		if err != nil {
			return nil, fmt.Errorf("ruleset: source rule[%d]: %w", i, err)
		}
		rs.Rules = append(rs.Rules, cr)
	}
	return rs, nil
}

func compileSourceRule(sr *sourceRule) (CompiledRule, error) {
	if strings.EqualFold(sr.Type, "logical") {
		cr := CompiledRule{
			IsLogical: true,
			ModeOr:    strings.EqualFold(sr.Mode, "or"),
			Invert:    sr.Invert,
			Children:  make([]CompiledRule, 0, len(sr.Rules)),
		}
		for i := range sr.Rules {
			child, err := compileSourceRule(&sr.Rules[i])
			if err != nil {
				return CompiledRule{}, err
			}
			cr.Children = append(cr.Children, child)
		}
		return cr, nil
	}

	cr := CompiledRule{Invert: sr.Invert}
	if len(sr.Network) > 0 {
		cr.Networks = make(map[string]bool, len(sr.Network))
		for _, n := range sr.Network {
			cr.Networks[strings.ToLower(n)] = true
		}
	}
	if len(sr.Domain) > 0 || len(sr.DomainSuffix) > 0 {
		cr.DomainMatcher = NewSuccinctDomainMatcher(sr.Domain, sr.DomainSuffix)
	}
	if len(sr.AdGuardDomain) > 0 {
		cr.AdGuard = NewAdGuardMatcher(sr.AdGuardDomain)
	}
	for _, kw := range sr.DomainKeyword {
		cr.Keywords = append(cr.Keywords, strings.ToLower(kw))
	}
	for _, expr := range sr.DomainRegex {
		re, err := regexp.Compile(expr)
		if err != nil {
			return CompiledRule{}, fmt.Errorf("invalid domain_regex %q: %w", expr, err)
		}
		cr.Regexes = append(cr.Regexes, re)
	}
	if len(sr.IPCIDR) > 0 {
		set := &IPRangeSet{}
		for _, c := range sr.IPCIDR {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				return CompiledRule{}, fmt.Errorf("invalid ip_cidr %q: %w", c, err)
			}
			set.AddPrefix(p)
		}
		set.Finalize()
		cr.IPSet = set
	}
	if len(sr.Port) > 0 {
		cr.Ports = make(map[uint16]bool, len(sr.Port))
		for _, p := range sr.Port {
			cr.Ports[p] = true
		}
	}
	for _, s := range sr.PortRange {
		pr, err := ParsePortRange(s)
		if err != nil {
			return CompiledRule{}, err
		}
		cr.PortRanges = append(cr.PortRanges, pr)
	}
	return cr, nil
}
