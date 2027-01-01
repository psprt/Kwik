package router

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/ruleset"
)

type compiledRule struct {
	isLogical bool
	modeOr    bool
	children  []compiledRule
	invert    bool

	ruleSets      []*ruleset.RuleSet
	ruleSetTags   []string
	networks      map[string]bool
	protocols     map[string]bool
	outboundModes map[string]bool
	domainMatcher *ruleset.SuccinctDomainMatcher
	keywords      []string
	regexes       []*regexp.Regexp
	ipSet         *ruleset.IPRangeSet
	srcIPSet      *ruleset.IPRangeSet
	ipIsPrivate   bool
	inbounds      map[string]bool
	inInterfaces  map[string]bool
	processNames  map[string]bool
	ports         map[uint16]bool
	portRanges    []ruleset.PortRange
	action        string
	rejectMethod  string
	outbound      string
	summary       string
}

// RuleView is a serialized summary of a compiled routing rule for External Controller API /rules.
type RuleView struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
}

// ExplainResult describes which rule matched a target connection/packet.
type ExplainResult struct {
	Action       string `json:"action,omitempty"`
	RejectMethod string `json:"reject_method,omitempty"`
	Outbound     string `json:"outbound"`
	Matched      bool   `json:"matched"`
	RuleIndex    int    `json:"rule_index"` // -1 when falling through to final
	RuleSummary  string `json:"rule_summary"`
	RuleSet      string `json:"rule_set,omitempty"`
}

// Router dispatches connections and packets to outbound tags using succinct domain tries,
// binary-search IP interval tables, external .srs/.list/source rule-sets, and logical rules.
type Router struct {
	rules []compiledRule
	final string
}

// New compiles routing rules from config.Route without external rule-sets.
func New(rc config.Route) (*Router, error) {
	return NewWithRuleSets(rc, nil)
}

// NewWithRuleSets compiles routing rules with preloaded named rule-sets.
func NewWithRuleSets(rc config.Route, sets map[string]*ruleset.RuleSet) (*Router, error) {
	rules := make([]compiledRule, 0, len(rc.Rules))
	for i, r := range rc.Rules {
		cr, err := compileRule(r, sets)
		if err != nil {
			return nil, fmt.Errorf("route.rules[%d]: %w", i, err)
		}
		cr.action = strings.ToLower(strings.TrimSpace(r.Action))
		cr.rejectMethod = strings.ToLower(strings.TrimSpace(r.RejectMethod))
		cr.outbound = r.Outbound
		if cr.action == "reject" && cr.outbound == "" {
			cr.outbound = "block"
		} else if cr.action == "bypass" && cr.outbound == "" {
			cr.outbound = "direct"
		}
		rules = append(rules, cr)
	}
	final := rc.Final
	if final == "" {
		final = "direct"
	}
	return &Router{rules: rules, final: final}, nil
}

func compileRule(r config.Rule, sets map[string]*ruleset.RuleSet) (compiledRule, error) {
	if strings.EqualFold(r.Type, "logical") {
		cr := compiledRule{
			isLogical: true,
			modeOr:    strings.EqualFold(r.Mode, "or"),
			invert:    r.Invert,
			children:  make([]compiledRule, 0, len(r.Rules)),
		}
		for i, child := range r.Rules {
			cc, err := compileRule(child, sets)
			if err != nil {
				return compiledRule{}, fmt.Errorf("child[%d]: %w", i, err)
			}
			cr.children = append(cr.children, cc)
		}
		return cr, nil
	}

	cr := compiledRule{
		invert:      r.Invert,
		ipIsPrivate: r.IPIsPrivate,
	}
	if len(r.Inbound) > 0 {
		cr.inbounds = make(map[string]bool, len(r.Inbound))
		for _, ib := range r.Inbound {
			ib = strings.ToLower(strings.TrimSpace(ib))
			if ib != "" {
				cr.inbounds[ib] = true
			}
		}
	}
	for _, tag := range r.RuleSet {
		rs, ok := sets[tag]
		if !ok {
			return compiledRule{}, fmt.Errorf("unknown rule_set %q", tag)
		}
		cr.ruleSets = append(cr.ruleSets, rs)
		cr.ruleSetTags = append(cr.ruleSetTags, tag)
	}
	if len(r.Network) > 0 {
		cr.networks = make(map[string]bool, len(r.Network))
		for _, n := range r.Network {
			cr.networks[strings.ToLower(n)] = true
		}
	}
	if len(r.Protocol) > 0 {
		cr.protocols = make(map[string]bool, len(r.Protocol))
		for _, p := range r.Protocol {
			cr.protocols[strings.ToLower(p)] = true
		}
	}
	if len(r.OutboundMode) > 0 {
		cr.outboundModes = make(map[string]bool, len(r.OutboundMode))
		for _, m := range r.OutboundMode {
			m = strings.ToLower(strings.TrimSpace(m))
			if m != "" {
				cr.outboundModes[m] = true
			}
		}
	}
	if len(r.Domain) > 0 || len(r.DomainSuffix) > 0 {
		cr.domainMatcher = ruleset.NewSuccinctDomainMatcher(r.Domain, r.DomainSuffix)
	}
	for _, kw := range r.DomainKeyword {
		cr.keywords = append(cr.keywords, strings.ToLower(kw))
	}
	for _, expr := range r.DomainRegex {
		re, err := regexp.Compile(expr)
		if err != nil {
			return compiledRule{}, fmt.Errorf("invalid domain_regex %q: %w", expr, err)
		}
		cr.regexes = append(cr.regexes, re)
	}
	if len(r.IPCIDR) > 0 {
		s := &ruleset.IPRangeSet{}
		for _, c := range r.IPCIDR {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				return compiledRule{}, err
			}
			s.AddPrefix(p)
		}
		s.Finalize()
		cr.ipSet = s
	}
	if len(r.SrcIPCIDR) > 0 {
		s := &ruleset.IPRangeSet{}
		for _, c := range r.SrcIPCIDR {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				return compiledRule{}, err
			}
			s.AddPrefix(p)
		}
		s.Finalize()
		cr.srcIPSet = s
	}
	if len(r.InInterface) > 0 {
		cr.inInterfaces = make(map[string]bool, len(r.InInterface))
		for _, iface := range r.InInterface {
			iface = strings.ToLower(strings.TrimSpace(iface))
			if iface != "" {
				cr.inInterfaces[iface] = true
			}
		}
	}
	if len(r.ProcessName) > 0 {
		cr.processNames = make(map[string]bool, len(r.ProcessName))
		for _, pn := range r.ProcessName {
			pn = strings.ToLower(strings.TrimSpace(pn))
			if pn != "" {
				cr.processNames[pn] = true
			}
		}
	}
	if len(r.Port) > 0 {
		cr.ports = make(map[uint16]bool, len(r.Port))
		for _, p := range r.Port {
			cr.ports[p] = true
		}
	}
	for _, prStr := range r.PortRange {
		pr, err := ruleset.ParsePortRange(prStr)
		if err != nil {
			return compiledRule{}, err
		}
		cr.portRanges = append(cr.portRanges, pr)
	}
	cr.summary = buildRuleSummary(r)
	return cr, nil
}

func buildRuleSummary(r config.Rule) string {
	var parts []string
	if strings.EqualFold(r.Type, "logical") {
		parts = append(parts, "logical:"+strings.ToLower(r.Mode))
	}
	if len(r.RuleSet) > 0 {
		parts = append(parts, "rule_set="+strings.Join(r.RuleSet, ","))
	}
	if len(r.Domain) > 0 {
		parts = append(parts, fmt.Sprintf("domain(%d)", len(r.Domain)))
	}
	if len(r.DomainSuffix) > 0 {
		parts = append(parts, fmt.Sprintf("domain_suffix(%s)", strings.Join(limitStrings(r.DomainSuffix, 3), ",")))
	}
	if len(r.DomainKeyword) > 0 {
		parts = append(parts, fmt.Sprintf("keyword(%s)", strings.Join(limitStrings(r.DomainKeyword, 3), ",")))
	}
	if len(r.DomainRegex) > 0 {
		parts = append(parts, fmt.Sprintf("regex(%d)", len(r.DomainRegex)))
	}
	if len(r.IPCIDR) > 0 {
		parts = append(parts, fmt.Sprintf("ip_cidr(%d)", len(r.IPCIDR)))
	}
	if r.IPIsPrivate {
		parts = append(parts, "ip_is_private=true")
	}
	if len(r.Inbound) > 0 {
		parts = append(parts, "inbound="+strings.Join(r.Inbound, ","))
	}
	if r.Action != "" {
		parts = append(parts, "action="+r.Action)
	}
	if len(r.SrcIPCIDR) > 0 {
		parts = append(parts, fmt.Sprintf("src_ip_cidr(%d)", len(r.SrcIPCIDR)))
	}
	if len(r.InInterface) > 0 {
		parts = append(parts, "in_iface="+strings.Join(r.InInterface, ","))
	}
	if len(r.ProcessName) > 0 {
		parts = append(parts, "proc="+strings.Join(r.ProcessName, ","))
	}
	if len(r.Network) > 0 {
		parts = append(parts, "net="+strings.Join(r.Network, ","))
	}
	if len(r.Protocol) > 0 {
		parts = append(parts, "proto="+strings.Join(r.Protocol, ","))
	}
	if len(r.OutboundMode) > 0 {
		parts = append(parts, "outbound_mode="+strings.Join(r.OutboundMode, ","))
	}
	if len(r.Port) > 0 {
		parts = append(parts, fmt.Sprintf("port(%d)", len(r.Port)))
	}
	if len(r.PortRange) > 0 {
		parts = append(parts, "port_range="+strings.Join(r.PortRange, ","))
	}
	if r.Invert {
		parts = append(parts, "invert=true")
	}
	if len(parts) == 0 {
		return "rule"
	}
	return strings.Join(parts, " ")
}

func limitStrings(xs []string, max int) []string {
	if len(xs) <= max {
		return xs
	}
	return append(append([]string(nil), xs[:max]...), "...")
}

func (cr *compiledRule) matchWithDetail(meta ruleset.MatchMeta) (bool, string) {
	var ok bool
	var hitRS string
	if cr.isLogical {
		if len(cr.children) == 0 {
			ok = false
		} else if cr.modeOr {
			for i := range cr.children {
				m, rsTag := cr.children[i].matchWithDetail(meta)
				if m {
					ok = true
					hitRS = rsTag
					break
				}
			}
		} else {
			ok = true
			for i := range cr.children {
				m, rsTag := cr.children[i].matchWithDetail(meta)
				if !m {
					ok = false
					hitRS = ""
					break
				}
				if hitRS == "" && rsTag != "" {
					hitRS = rsTag
				}
			}
		}
	} else {
		ok, hitRS = cr.matchDefaultDetail(meta)
	}
	if cr.invert {
		return !ok, hitRS
	}
	return ok, hitRS
}

func (cr *compiledRule) matchDefaultDetail(meta ruleset.MatchMeta) (bool, string) {
	hasAny := false
	var hitRS string

	if len(cr.networks) > 0 {
		hasAny = true
		if meta.Network == "" || !cr.networks[meta.Network] {
			return false, ""
		}
	}
	if len(cr.protocols) > 0 {
		hasAny = true
		if meta.Protocol == "" || !cr.protocols[meta.Protocol] {
			return false, ""
		}
	}
	if len(cr.outboundModes) > 0 {
		hasAny = true
		if meta.OutboundMode == "" || !cr.outboundModes[meta.OutboundMode] {
			return false, ""
		}
	}

	if len(cr.ruleSets) > 0 {
		hasAny = true
		rsOK := false
		for i, rs := range cr.ruleSets {
			if rs.Match(meta) {
				rsOK = true
				if i < len(cr.ruleSetTags) {
					hitRS = cr.ruleSetTags[i]
				}
				break
			}
		}
		if !rsOK {
			return false, ""
		}
	}

	hasDomainCond := cr.domainMatcher != nil || len(cr.keywords) > 0 || len(cr.regexes) > 0
	if hasDomainCond {
		hasAny = true
		domOK := false
		if meta.Host != "" {
			if cr.domainMatcher != nil && cr.domainMatcher.Match(meta.Host) {
				domOK = true
			}
			if !domOK && len(cr.keywords) > 0 {
				for _, kw := range cr.keywords {
					if strings.Contains(meta.Host, kw) {
						domOK = true
						break
					}
				}
			}
			if !domOK && len(cr.regexes) > 0 {
				for _, re := range cr.regexes {
					if re.MatchString(meta.Host) {
						domOK = true
						break
					}
				}
			}
		}
		if !domOK {
			return false, ""
		}
	}

	if cr.ipSet != nil {
		hasAny = true
		if !meta.IP.IsValid() || !cr.ipSet.Contains(meta.IP) {
			return false, ""
		}
	}
	if cr.ipIsPrivate {
		hasAny = true
		if !meta.IP.IsValid() || !isPrivateAddr(meta.IP) {
			return false, ""
		}
	}
	if len(cr.inbounds) > 0 {
		hasAny = true
		if meta.Inbound == "" || !cr.inbounds[strings.ToLower(meta.Inbound)] {
			return false, ""
		}
	}
	if cr.srcIPSet != nil {
		hasAny = true
		if !meta.SrcIP.IsValid() || !cr.srcIPSet.Contains(meta.SrcIP) {
			return false, ""
		}
	}
	if len(cr.inInterfaces) > 0 {
		hasAny = true
		if meta.InInterface == "" || !cr.inInterfaces[strings.ToLower(meta.InInterface)] {
			return false, ""
		}
	}
	if len(cr.processNames) > 0 {
		hasAny = true
		if meta.ProcessName == "" || !cr.processNames[strings.ToLower(meta.ProcessName)] {
			return false, ""
		}
	}

	if len(cr.ports) > 0 || len(cr.portRanges) > 0 {
		hasAny = true
		portOK := false
		if meta.Port > 0 {
			if cr.ports[meta.Port] {
				portOK = true
			}
			if !portOK {
				for _, pr := range cr.portRanges {
					if meta.Port >= pr.Start && meta.Port <= pr.End {
						portOK = true
						break
					}
				}
			}
		}
		if !portOK {
			return false, ""
		}
	}

	return hasAny, hitRS
}

// Match returns the selected outbound tag for target ("host:port").
func (rt *Router) Match(target string) string {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		host = target
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	var port uint16
	if p, err := strconv.Atoi(portStr); err == nil && p >= 0 && p <= 65535 {
		port = uint16(p)
	}
	var ip netip.Addr
	if parsed, perr := netip.ParseAddr(host); perr == nil {
		ip = parsed
	}
	return rt.MatchMeta(ruleset.MatchMeta{
		Host: host,
		IP:   ip,
		Port: port,
	})
}

// MatchMeta evaluates rules against full flow metadata (host, IP, port, network, protocol).
func (rt *Router) MatchMeta(meta ruleset.MatchMeta) string {
	return rt.ExplainMeta(meta).Outbound
}

// ExplainMeta evaluates rules and returns the exact matched rule index, rule-set tag, and summary.
func (rt *Router) ExplainMeta(meta ruleset.MatchMeta) ExplainResult {
	meta.Host = strings.ToLower(strings.TrimSuffix(meta.Host, "."))
	meta.Network = strings.ToLower(meta.Network)
	meta.Protocol = strings.ToLower(meta.Protocol)
	meta.OutboundMode = strings.ToLower(strings.TrimSpace(meta.OutboundMode))
	if !meta.IP.IsValid() && meta.Host != "" {
		if parsed, err := netip.ParseAddr(meta.Host); err == nil {
			meta.IP = parsed
		}
	}
	for i := range rt.rules {
		// Skip pure declarative action markers (sniff/hijack-dns/resolve) during outbound routing match.
		act := rt.rules[i].action
		if act == "sniff" || act == "hijack-dns" || act == "resolve" {
			continue
		}
		ok, rsTag := rt.rules[i].matchWithDetail(meta)
		if ok {
			return ExplainResult{
				Action:       act,
				RejectMethod: rt.rules[i].rejectMethod,
				Outbound:     rt.rules[i].outbound,
				Matched:      true,
				RuleIndex:    i,
				RuleSummary:  rt.rules[i].summary,
				RuleSet:      rsTag,
			}
		}
	}
	return ExplainResult{
		Outbound:    rt.final,
		Matched:     false,
		RuleIndex:   -1,
		RuleSummary: "final fallback",
	}
}

// RulesSummary returns compiled rule views suitable for External Controller API GET /rules.
func (rt *Router) RulesSummary() []RuleView {
	out := make([]RuleView, 0, len(rt.rules)+1)
	for i := range rt.rules {
		r := &rt.rules[i]
		typ := "Rule"
		if r.action != "" {
			typ = strings.ToUpper(r.action)
		} else if r.isLogical {
			typ = "Logical"
		}
		proxy := r.outbound
		if proxy == "" {
			proxy = r.action
		}
		out = append(out, RuleView{
			Type:    typ,
			Payload: r.summary,
			Proxy:   proxy,
		})
	}
	out = append(out, RuleView{
		Type:    "MATCH",
		Payload: "final",
		Proxy:   rt.final,
	})
	return out
}

func isPrivateAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip.Is4() {
		cgnat, _ := netip.ParsePrefix("100.64.0.0/10")
		if cgnat.Contains(ip) {
			return true
		}
	}
	return false
}
