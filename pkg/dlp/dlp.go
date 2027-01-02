package dlp

import (
	"bytes"
	"encoding/json"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Mode controls how the egress DLP scanner reacts to a matched finding.
type Mode string

const (
	ModeOff    Mode = "off"
	ModeAudit  Mode = "audit"
	ModeRedact Mode = "redact"
	ModeBlock  Mode = "block"
)

// Config configures the egress secret and PII scanner.
type Config struct {
	Enabled         bool     `json:"enabled"`
	Mode            Mode     `json:"mode,omitempty"`
	AllowHosts      []string `json:"allow_hosts,omitempty"`
	MaxScanBytes    int      `json:"max_scan_bytes,omitempty"`
	CustomPatterns  []Rule   `json:"custom_patterns,omitempty"`
	DisableBuiltins bool     `json:"disable_builtins,omitempty"`
	MaxEvents       int      `json:"max_events,omitempty"`
}

// Rule describes a DLP detection pattern.
type Rule struct {
	Name        string `json:"name"`
	Category    string `json:"category"` // "secret" | "pii" | "custom"
	Pattern     string `json:"pattern"`
	Severity    string `json:"severity,omitempty"` // "high" | "medium" | "low"
	EntropyMin  float64 `json:"entropy_min,omitempty"`
	LuhnCheck   bool   `json:"luhn_check,omitempty"`
	Placeholder string `json:"placeholder,omitempty"`
}

// Finding represents a single detected sensitive span inside an egress payload.
type Finding struct {
	Rule     string `json:"rule"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	Preview  string `json:"preview"`
	Count    int    `json:"count"`
}

// Event records a scanner trigger on an outbound HTTP request.
type Event struct {
	Timestamp time.Time `json:"timestamp"`
	Host      string    `json:"host"`
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Action    string    `json:"action"` // "audit" | "redact" | "block"
	Findings  []Finding `json:"findings"`
}

// Result is returned by ScanRequest.
type Result struct {
	Matched  bool      `json:"matched"`
	Blocked  bool      `json:"blocked"`
	Redacted bool      `json:"redacted"`
	Action   string    `json:"action"`
	Body     []byte    `json:"-"`
	Findings []Finding `json:"findings"`
}

// Stats summarizes cumulative DLP scanner activity.
type Stats struct {
	Enabled    bool             `json:"enabled"`
	Mode       Mode             `json:"mode"`
	Scanned    uint64           `json:"scanned"`
	Hits       uint64           `json:"hits"`
	Blocked    uint64           `json:"blocked"`
	Redacted   uint64           `json:"redacted"`
	Audited    uint64           `json:"audited"`
	ByRule     map[string]uint64 `json:"by_rule"`
	ByCategory map[string]uint64 `json:"by_category"`
	RuleCount  int              `json:"rule_count"`
}

type compiledRule struct {
	rule Rule
	re   *regexp.Regexp
}

// Scanner inspects outbound HTTP request bodies and sensitive headers for secrets and PII.
type Scanner struct {
	mu           sync.RWMutex
	enabled      bool
	mode         Mode
	allowHosts   []string
	maxScanBytes int
	rules        []compiledRule
	maxEvents    int
	events       []Event

	scanned    uint64
	hits       uint64
	blocked    uint64
	redacted   uint64
	audited    uint64
	byRule     map[string]uint64
	byCategory map[string]uint64
}

func defaultBuiltins() []Rule {
	return []Rule{
		{
			Name:        "openai_api_key",
			Category:    "secret",
			Pattern:     `\bsk-(?:proj-|svcacct-|ant-)?[A-Za-z0-9_-]{20,}\b`,
			Severity:    "high",
			Placeholder: "[REDACTED:OPENAI_KEY]",
		},
		{
			Name:        "anthropic_api_key",
			Category:    "secret",
			Pattern:     `\bsk-ant-api\d{2}-[A-Za-z0-9_-]{20,}\b`,
			Severity:    "high",
			Placeholder: "[REDACTED:ANTHROPIC_KEY]",
		},
		{
			Name:        "aws_access_key",
			Category:    "secret",
			Pattern:     `\b(?:AKIA|ASIA|AROA)[0-9A-Z]{16}\b`,
			Severity:    "high",
			Placeholder: "[REDACTED:AWS_KEY]",
		},
		{
			Name:        "github_token",
			Category:    "secret",
			Pattern:     `\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b`,
			Severity:    "high",
			Placeholder: "[REDACTED:GITHUB_TOKEN]",
		},
		{
			Name:        "google_api_key",
			Category:    "secret",
			Pattern:     `\bAIza[0-9A-Za-z_-]{35}\b`,
			Severity:    "high",
			Placeholder: "[REDACTED:GOOGLE_KEY]",
		},
		{
			Name:        "slack_token",
			Category:    "secret",
			Pattern:     `\bxox(?:b|p|a|r|s)-[0-9]{8,}-[0-9A-Za-z-]{16,}\b`,
			Severity:    "high",
			Placeholder: "[REDACTED:SLACK_TOKEN]",
		},
		{
			Name:        "stripe_secret_key",
			Category:    "secret",
			Pattern:     `\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b`,
			Severity:    "high",
			Placeholder: "[REDACTED:STRIPE_KEY]",
		},
		{
			Name:        "private_key_pem",
			Category:    "secret",
			Pattern:     `-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]{16,}?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----`,
			Severity:    "high",
			Placeholder: "[REDACTED:PRIVATE_KEY]",
		},
		{
			Name:        "jwt_token",
			Category:    "secret",
			Pattern:     `\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`,
			Severity:    "medium",
			Placeholder: "[REDACTED:JWT]",
		},
		{
			Name:        "email_address",
			Category:    "pii",
			Pattern:     `\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`,
			Severity:    "medium",
			Placeholder: "[REDACTED:EMAIL]",
		},
		{
			Name:        "cn_mobile_phone",
			Category:    "pii",
			Pattern:     `\b(?:\+?86[-\s]?)?1[3-9]\d{9}\b`,
			Severity:    "medium",
			Placeholder: "[REDACTED:CN_PHONE]",
		},
		{
			Name:        "cn_id_card",
			Category:    "pii",
			Pattern:     `\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b`,
			Severity:    "high",
			Placeholder: "[REDACTED:CN_ID]",
		},
		{
			Name:        "credit_card",
			Category:    "pii",
			Pattern:     `\b(?:\d[ -]*?){13,19}\b`,
			Severity:    "high",
			LuhnCheck:   true,
			Placeholder: "[REDACTED:CARD]",
		},
	}
}

// NormalizeMode coerces arbitrary strings into a valid Mode.
func NormalizeMode(m Mode) Mode {
	switch strings.ToLower(strings.TrimSpace(string(m))) {
	case "off", "disabled", "none":
		return ModeOff
	case "audit", "log", "warn":
		return ModeAudit
	case "block", "deny":
		return ModeBlock
	case "redact", "mask", "":
		return ModeRedact
	default:
		return ModeRedact
	}
}

// New constructs a Scanner from Config. Invalid custom regexes are skipped safely.
func New(cfg Config) *Scanner {
	s := &Scanner{
		byRule:     make(map[string]uint64),
		byCategory: make(map[string]uint64),
	}
	s.Apply(cfg)
	return s
}

// Apply hot-updates the scanner configuration while preserving stats.
func (s *Scanner) Apply(cfg Config) {
	mode := NormalizeMode(cfg.Mode)
	maxScan := cfg.MaxScanBytes
	if maxScan <= 0 {
		maxScan = 1 << 20 // 1 MiB
	}
	maxEvents := cfg.MaxEvents
	if maxEvents <= 0 {
		maxEvents = 200
	}

	var rules []compiledRule
	addRule := func(r Rule) {
		if strings.TrimSpace(r.Name) == "" || strings.TrimSpace(r.Pattern) == "" {
			return
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return
		}
		if r.Category == "" {
			r.Category = "custom"
		}
		if r.Severity == "" {
			r.Severity = "medium"
		}
		if r.Placeholder == "" {
			r.Placeholder = "[REDACTED:" + strings.ToUpper(r.Name) + "]"
		}
		rules = append(rules, compiledRule{rule: r, re: re})
	}
	if !cfg.DisableBuiltins {
		for _, r := range defaultBuiltins() {
			addRule(r)
		}
	}
	for _, r := range cfg.CustomPatterns {
		addRule(r)
	}

	allow := make([]string, 0, len(cfg.AllowHosts))
	for _, h := range cfg.AllowHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			allow = append(allow, h)
		}
	}

	s.mu.Lock()
	s.enabled = cfg.Enabled && mode != ModeOff
	s.mode = mode
	s.allowHosts = allow
	s.maxScanBytes = maxScan
	s.maxEvents = maxEvents
	s.rules = rules
	if len(s.events) > maxEvents {
		s.events = append([]Event(nil), s.events[len(s.events)-maxEvents:]...)
	}
	s.mu.Unlock()
}

// Enabled reports whether DLP scanning is active.
func (s *Scanner) Enabled() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.enabled && s.mode != ModeOff
}

// SetMode changes the active mode at runtime.
func (s *Scanner) SetMode(m Mode) {
	if s == nil {
		return
	}
	nm := NormalizeMode(m)
	s.mu.Lock()
	s.mode = nm
	s.enabled = nm != ModeOff
	s.mu.Unlock()
}

func (s *Scanner) hostAllowed(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.IndexByte(h, ':'); idx > 0 {
		h = h[:idx]
	}
	for _, p := range s.allowHosts {
		if p == h {
			return true
		}
		if strings.HasPrefix(p, "*.") && (strings.HasSuffix(h, p[1:]) || h == p[2:]) {
			return true
		}
		if strings.HasPrefix(p, ".") && strings.HasSuffix(h, p) {
			return true
		}
	}
	return false
}

// ScanRequest inspects an outbound HTTP request body. Returns Result with potentially redacted Body.
func (s *Scanner) ScanRequest(host, method, path string, body []byte) Result {
	if s == nil || len(body) == 0 {
		return Result{Body: body}
	}
	s.mu.RLock()
	enabled := s.enabled
	mode := s.mode
	maxScan := s.maxScanBytes
	rules := s.rules
	allowed := s.hostAllowed(host)
	s.mu.RUnlock()

	if !enabled || mode == ModeOff || allowed {
		return Result{Body: body}
	}
	if len(body) > maxScan {
		return Result{Body: body}
	}

	// Skip obviously binary payloads.
	if isBinaryPayload(body) {
		return Result{Body: body}
	}

	var findings []Finding
	findingIdx := make(map[string]int)
	out := body
	modified := false

	for _, cr := range rules {
		matches := cr.re.FindAll(out, -1)
		if len(matches) == 0 {
			continue
		}
		validCount := 0
		sample := ""
		for _, m := range matches {
			ms := string(m)
			if cr.rule.LuhnCheck && !luhnValid(ms) {
				continue
			}
			if cr.rule.EntropyMin > 0 && shannonEntropy(ms) < cr.rule.EntropyMin {
				continue
			}
			validCount++
			if sample == "" {
				sample = maskPreview(ms)
			}
		}
		if validCount == 0 {
			continue
		}

		if idx, ok := findingIdx[cr.rule.Name]; ok {
			findings[idx].Count += validCount
		} else {
			findingIdx[cr.rule.Name] = len(findings)
			findings = append(findings, Finding{
				Rule:     cr.rule.Name,
				Category: cr.rule.Category,
				Severity: cr.rule.Severity,
				Preview:  sample,
				Count:    validCount,
			})
		}

		if mode == ModeRedact {
			placeholder := []byte(cr.rule.Placeholder)
			out = cr.re.ReplaceAllFunc(out, func(m []byte) []byte {
				ms := string(m)
				if cr.rule.LuhnCheck && !luhnValid(ms) {
					return m
				}
				if cr.rule.EntropyMin > 0 && shannonEntropy(ms) < cr.rule.EntropyMin {
					return m
				}
				modified = true
				return placeholder
			})
		}
	}

	s.mu.Lock()
	s.scanned++
	if len(findings) == 0 {
		s.mu.Unlock()
		return Result{Body: body}
	}
	s.hits++
	action := string(mode)
	switch mode {
	case ModeBlock:
		s.blocked++
	case ModeRedact:
		if modified {
			s.redacted++
		}
	default:
		s.audited++
	}
	for _, f := range findings {
		s.byRule[f.Rule] += uint64(f.Count)
		s.byCategory[f.Category] += uint64(f.Count)
	}
	ev := Event{
		Timestamp: time.Now().UTC(),
		Host:      host,
		Method:    method,
		Path:      path,
		Action:    action,
		Findings:  findings,
	}
	s.events = append(s.events, ev)
	if len(s.events) > s.maxEvents {
		s.events = append([]Event(nil), s.events[len(s.events)-s.maxEvents:]...)
	}
	s.mu.Unlock()

	return Result{
		Matched:  true,
		Blocked:  mode == ModeBlock,
		Redacted: mode == ModeRedact && modified,
		Action:   action,
		Body:     out,
		Findings: findings,
	}
}

// Stats returns a snapshot of DLP counters.
func (s *Scanner) Stats() Stats {
	if s == nil {
		return Stats{Mode: ModeOff, ByRule: map[string]uint64{}, ByCategory: map[string]uint64{}}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	byRule := make(map[string]uint64, len(s.byRule))
	for k, v := range s.byRule {
		byRule[k] = v
	}
	byCat := make(map[string]uint64, len(s.byCategory))
	for k, v := range s.byCategory {
		byCat[k] = v
	}
	return Stats{
		Enabled:    s.enabled,
		Mode:       s.mode,
		Scanned:    s.scanned,
		Hits:       s.hits,
		Blocked:    s.blocked,
		Redacted:   s.redacted,
		Audited:    s.audited,
		ByRule:     byRule,
		ByCategory: byCat,
		RuleCount:  len(s.rules),
	}
}

// Events returns recent DLP events (newest first), capped at limit (default 50).
func (s *Scanner) Events(limit int) []Event {
	if s == nil {
		return nil
	}
	if limit <= 0 {
		limit = 50
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := len(s.events)
	if n == 0 {
		return []Event{}
	}
	if limit > n {
		limit = n
	}
	out := make([]Event, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, s.events[i])
	}
	return out
}

// TopRules returns the top N matched rules sorted by count descending.
func (s *Scanner) TopRules(limit int) []RuleCount {
	st := s.Stats()
	items := make([]RuleCount, 0, len(st.ByRule))
	for k, v := range st.ByRule {
		items = append(items, RuleCount{Rule: k, Count: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].Rule < items[j].Rule
	})
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	return items
}

// RuleCount pairs a rule name with its match count.
type RuleCount struct {
	Rule  string `json:"rule"`
	Count uint64 `json:"count"`
}

// MarshalBlockJSON formats a structured HTTP 403 body for blocked requests.
func MarshalBlockJSON(res Result) []byte {
	payload := map[string]any{
		"error":    "blocked by kwik egress DLP policy",
		"action":   res.Action,
		"findings": res.Findings,
	}
	b, _ := json.Marshal(payload)
	return b
}

func isBinaryPayload(b []byte) bool {
	sample := b
	if len(sample) > 512 {
		sample = sample[:512]
	}
	return bytes.IndexByte(sample, 0) >= 0
}

func maskPreview(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "****" + s[len(s)-4:]
}

func luhnValid(raw string) bool {
	digits := make([]int, 0, 20)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= '0' && c <= '9' {
			digits = append(digits, int(c-'0'))
		} else if c != ' ' && c != '-' {
			return false
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]int, 32)
	n := 0
	for _, r := range s {
		freq[r]++
		n++
	}
	var h float64
	fn := float64(n)
	for _, c := range freq {
		p := float64(c) / fn
		h -= p * math.Log2(p)
	}
	return h
}

// ParseRuleLine parses a quick "name=regex" expression for CLI usage.
func ParseRuleLine(spec string) (Rule, bool) {
	k, v, ok := strings.Cut(spec, "=")
	if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
		return Rule{}, false
	}
	return Rule{Name: strings.TrimSpace(k), Category: "custom", Pattern: strings.TrimSpace(v), Severity: "medium"}, true
}

// FormatCount renders compact integer strings.
func FormatCount(v uint64) string {
	return strconv.FormatUint(v, 10)
}
