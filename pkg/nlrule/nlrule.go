package nlrule

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/psprt/kwik/pkg/config"
)

// Preset defines a curated collection of domains and/or IP CIDRs for natural-language rules.
type Preset struct {
	Domains []string
	CIDRs   []string
}

var presets = map[string]Preset{
	"openai": {
		Domains: []string{"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com"},
	},
	"anthropic": {
		Domains: []string{"anthropic.com", "claude.ai", "claude.com"},
	},
	"gemini": {
		Domains: []string{"generativelanguage.googleapis.com", "aistudio.google.com", "gemini.google.com", "deepmind.google"},
	},
	"cursor": {
		Domains: []string{"cursor.sh", "cursor.com", "api2.cursor.sh"},
	},
	"github": {
		Domains: []string{"github.com", "githubusercontent.com", "githubassets.com", "copilot.github.com"},
	},
	"ai": {
		Domains: []string{
			"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
			"anthropic.com", "claude.ai", "claude.com",
			"generativelanguage.googleapis.com", "aistudio.google.com", "gemini.google.com", "deepmind.google",
			"cursor.sh", "cursor.com", "api2.cursor.sh",
			"perplexity.ai", "groq.com", "mistral.ai", "x.ai",
		},
	},
	"cn": {
		Domains: []string{"cn", "baidu.com", "qq.com", "taobao.com", "jd.com", "bilibili.com", "zhihu.com", "aliyun.com"},
	},
	"ads": {
		Domains: []string{"doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com", "analytics.google.com"},
	},
	"lan": {
		CIDRs: []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"},
	},
	"youtube": {
		Domains: []string{"youtube.com", "youtu.be", "ytimg.com", "googlevideo.com"},
	},
	"telegram": {
		Domains: []string{"telegram.org", "t.me", "telegram.me", "tdesktop.com"},
	},
	"bilibili": {
		Domains: []string{"bilibili.com", "hdslb.com", "b23.tv"},
	},
}

var presetAliases = []struct {
	key     string
	pattern *regexp.Regexp
}{
	{"openai", regexp.MustCompile(`(?i)\b(?:openai|chatgpt|gpt)\b`)},
	{"anthropic", regexp.MustCompile(`(?i)\b(?:anthropic|claude)\b`)},
	{"gemini", regexp.MustCompile(`(?i)\b(?:gemini|google[-\s]?ai|aistudio)\b`)},
	{"cursor", regexp.MustCompile(`(?i)\bcursor\b`)},
	{"github", regexp.MustCompile(`(?i)\b(?:github|copilot)\b`)},
	{"youtube", regexp.MustCompile(`(?i)\b(?:youtube|ytb)\b`)},
	{"telegram", regexp.MustCompile(`(?i)\b(?:telegram|tg)\b`)},
	{"bilibili", regexp.MustCompile(`(?i)(?:\bbilibili\b|b站|哔哩哔哩)`)},
	{"ads", regexp.MustCompile(`(?i)(?:\bads?\b|\badvert\w*\b|广告)`)},
	{"lan", regexp.MustCompile(`(?i)(?:\blan\b|局域网|内网|本地网段)`)},
	{"cn", regexp.MustCompile(`(?i)(?:国内|中国|大陆|\bchina\b|\bcn\b)`)},
	{"ai", regexp.MustCompile(`(?i)(?:\bai\b|大模型|人工智能|llm)`)},
}

var (
	reExplicitOutbound = regexp.MustCompile(`(?i)(?:走|用|切换到|指向|via|through|using|route\s+to)\s+([a-zA-Z0-9][a-zA-Z0-9_.-]{1,39})`)
	reCIDR             = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b`)
	reDomain           = regexp.MustCompile(`(?i)(?:^|[\s,，;；"'])(\.?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})+)(?:$|[\s,，;；"'])`)
	rePortExplicit     = regexp.MustCompile(`(?i)(?:端口|port|\b(?:tcp|udp)\s+)[:\s]*(\d{1,5})\b`)
)

// PresetDomains returns the domain suffixes for a named preset (case-insensitive).
func PresetDomains(name string) ([]string, bool) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "claude" {
		key = "anthropic"
	} else if key == "google-ai" {
		key = "gemini"
	}
	p, ok := presets[key]
	if !ok {
		return nil, false
	}
	out := make([]string, len(p.Domains))
	copy(out, p.Domains)
	return out, true
}

// Presets returns all built-in preset keys sorted alphabetically.
func Presets() []string {
	keys := make([]string, 0, len(presets))
	for k := range presets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Result is the structured output of compiling a natural-language routing intent.
type Result struct {
	Intent         string      `json:"intent"`
	Rule           config.Rule `json:"rule"`
	JSONC          string      `json:"jsonc"`
	Summary        string      `json:"summary"`
	MatchedPresets []string    `json:"matched_presets,omitempty"`
}

// Compile turns a Chinese or English routing description into a validated Kwik config.Rule.
func Compile(intent string) (Result, error) {
	raw := strings.TrimSpace(intent)
	if raw == "" {
		return Result{}, errors.New("nlrule: empty intent")
	}
	lower := strings.ToLower(raw)

	outbound := "proxy"
	switch {
	case containsAny(lower, "拦截", "屏蔽", "阻止", "拉黑", "禁止", "block", "reject", "drop"):
		outbound = "block"
	case containsAny(lower, "直连", "不走代理", "绕过", "direct", "bypass"):
		outbound = "direct"
	}
	if m := reExplicitOutbound.FindStringSubmatch(raw); len(m) == 2 {
		cand := strings.TrimRight(m[1], ".,;，。；")
		candLow := strings.ToLower(cand)
		switch candLow {
		case "direct", "block", "proxy":
			outbound = candLow
		case "tcp", "udp", "tls", "http", "quic":
			// Protocol token, not an outbound tag.
		default:
			outbound = cand
		}
	}

	domSet := make(map[string]bool)
	cidrSet := make(map[string]bool)
	var matchedPresets []string

	for _, pa := range presetAliases {
		if pa.pattern.MatchString(raw) {
			p := presets[pa.key]
			// Avoid expanding "cn" when user only meant ".cn" domain handled separately
			if pa.key == "cn" && strings.Contains(lower, ".cn") && !containsAny(lower, "国内", "中国", "大陆", "china") {
				continue
			}
			matchedPresets = append(matchedPresets, pa.key)
			for _, d := range p.Domains {
				domSet[d] = true
			}
			for _, c := range p.CIDRs {
				cidrSet[c] = true
			}
		}
	}

	for _, c := range reCIDR.FindAllString(raw, -1) {
		if p, err := netip.ParsePrefix(c); err == nil {
			cidrSet[p.String()] = true
		}
	}

	// Explicit ".cn" shorthand
	if strings.Contains(lower, ".cn") {
		domSet["cn"] = true
	}

	// Explicit domains (skip if it looks identical to matched outbound tag)
	for _, m := range reDomain.FindAllStringSubmatch(" "+raw+" ", -1) {
		d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(m[1]), "."))
		if d == "" || d == strings.ToLower(outbound) {
			continue
		}
		// Skip bare numbers like 1.1 or CIDR prefixes
		if _, err := netip.ParseAddr(d); err == nil {
			cidrSet[d+"/32"] = true
			continue
		}
		if strings.Contains(d, "/") {
			continue
		}
		domSet[d] = true
	}

	var nets []string
	if containsAny(lower, "udp") {
		nets = append(nets, "udp")
	}
	if containsAny(lower, "tcp") {
		nets = append(nets, "tcp")
	}

	var protos []string
	if containsAny(lower, "quic") {
		protos = append(protos, "quic")
	}
	if containsAny(lower, "tls", "https") {
		protos = append(protos, "tls")
	}
	if regexp.MustCompile(`(?i)\bhttp\b`).MatchString(raw) {
		protos = append(protos, "http")
	}

	portSet := make(map[uint16]bool)
	for _, pm := range rePortExplicit.FindAllStringSubmatch(raw, -1) {
		if p, err := strconv.Atoi(pm[1]); err == nil && p > 0 && p <= 65535 {
			portSet[uint16(p)] = true
		}
	}

	if len(domSet) == 0 && len(cidrSet) == 0 && len(nets) == 0 && len(protos) == 0 && len(portSet) == 0 {
		return Result{}, fmt.Errorf("nlrule: could not recognize any domain, preset, CIDR, protocol, or port in %q (presets: %s)", raw, strings.Join(Presets(), ", "))
	}

	rule := config.Rule{
		Network:  nets,
		Protocol: protos,
		Outbound: outbound,
	}
	if len(domSet) > 0 {
		for d := range domSet {
			rule.DomainSuffix = append(rule.DomainSuffix, d)
		}
		sort.Strings(rule.DomainSuffix)
	}
	if len(cidrSet) > 0 {
		for c := range cidrSet {
			rule.IPCIDR = append(rule.IPCIDR, c)
		}
		sort.Strings(rule.IPCIDR)
	}
	if len(portSet) > 0 {
		for p := range portSet {
			rule.Port = append(rule.Port, p)
		}
		sort.Slice(rule.Port, func(i, j int) bool { return rule.Port[i] < rule.Port[j] })
	}

	b, _ := json.MarshalIndent(rule, "", "  ")
	var parts []string
	if len(matchedPresets) > 0 {
		parts = append(parts, "presets="+strings.Join(matchedPresets, ","))
	}
	if len(rule.DomainSuffix) > 0 {
		parts = append(parts, fmt.Sprintf("%d domain_suffix", len(rule.DomainSuffix)))
	}
	if len(rule.IPCIDR) > 0 {
		parts = append(parts, fmt.Sprintf("%d ip_cidr", len(rule.IPCIDR)))
	}
	if len(rule.Network) > 0 {
		parts = append(parts, "net="+strings.Join(rule.Network, ","))
	}
	if len(rule.Protocol) > 0 {
		parts = append(parts, "proto="+strings.Join(rule.Protocol, ","))
	}
	if len(rule.Port) > 0 {
		parts = append(parts, fmt.Sprintf("port=%v", rule.Port))
	}
	parts = append(parts, "-> "+outbound)

	return Result{
		Intent:         raw,
		Rule:           rule,
		JSONC:          string(b),
		Summary:        strings.Join(parts, " · "),
		MatchedPresets: matchedPresets,
	}, nil
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
