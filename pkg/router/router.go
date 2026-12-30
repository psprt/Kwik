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
	networks      map[string]bool
	protocols     map[string]bool
	domainMatcher *ruleset.SuccinctDomainMatcher
	keywords      []string
	regexes       []*regexp.Regexp
	ipSet         *ruleset.IPRangeSet
	ports         map[uint16]bool
	portRanges    []ruleset.PortRange
	outbound      string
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
		cr.outbound = r.Outbound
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
		invert: r.Invert,
	}
	for _, tag := range r.RuleSet {
		rs, ok := sets[tag]
		if !ok {
			return compiledRule{}, fmt.Errorf("unknown rule_set %q", tag)
		}
		cr.ruleSets = append(cr.ruleSets, rs)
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
	return cr, nil
}

func (cr *compiledRule) match(meta ruleset.MatchMeta) bool {
	var ok bool
	if cr.isLogical {
		if len(cr.children) == 0 {
			ok = false
		} else if cr.modeOr {
			for i := range cr.children {
				if cr.children[i].match(meta) {
					ok = true
					break
				}
			}
		} else {
			ok = true
			for i := range cr.children {
				if !cr.children[i].match(meta) {
					ok = false
					break
				}
			}
		}
	} else {
		ok = cr.matchDefault(meta)
	}
	if cr.invert {
		return !ok
	}
	return ok
}

func (cr *compiledRule) matchDefault(meta ruleset.MatchMeta) bool {
	hasAny := false

	if len(cr.networks) > 0 {
		hasAny = true
		if meta.Network == "" || !cr.networks[meta.Network] {
			return false
		}
	}
	if len(cr.protocols) > 0 {
		hasAny = true
		if meta.Protocol == "" || !cr.protocols[meta.Protocol] {
			return false
		}
	}

	if len(cr.ruleSets) > 0 {
		hasAny = true
		rsOK := false
		for _, rs := range cr.ruleSets {
			if rs.Match(meta) {
				rsOK = true
				break
			}
		}
		if !rsOK {
			return false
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
			return false
		}
	}

	if cr.ipSet != nil {
		hasAny = true
		if !meta.IP.IsValid() || !cr.ipSet.Contains(meta.IP) {
			return false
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
			return false
		}
	}

	return hasAny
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
	meta.Host = strings.ToLower(strings.TrimSuffix(meta.Host, "."))
	meta.Network = strings.ToLower(meta.Network)
	meta.Protocol = strings.ToLower(meta.Protocol)
	if !meta.IP.IsValid() && meta.Host != "" {
		if parsed, err := netip.ParseAddr(meta.Host); err == nil {
			meta.IP = parsed
		}
	}
	for i := range rt.rules {
		if rt.rules[i].match(meta) {
			return rt.rules[i].outbound
		}
	}
	return rt.final
}
