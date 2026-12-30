package router

import (
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/psprt/kwik/pkg/config"
)

type compiledRule struct {
	domains  map[string]bool
	suffixes []string
	keywords []string
	cidrs    []netip.Prefix
	ports    map[uint16]bool
	outbound string
}

// Router dispatches target "host:port" requests to configured outbound tags.
type Router struct {
	rules []compiledRule
	final string
}

// New compiles routing rules from config.Route.
func New(rc config.Route) (*Router, error) {
	rules := make([]compiledRule, 0, len(rc.Rules))
	for _, r := range rc.Rules {
		cr := compiledRule{
			domains:  make(map[string]bool, len(r.Domain)),
			ports:    make(map[uint16]bool, len(r.Port)),
			outbound: r.Outbound,
		}
		for _, d := range r.Domain {
			cr.domains[strings.ToLower(strings.TrimSuffix(d, "."))] = true
		}
		for _, s := range r.DomainSuffix {
			cr.suffixes = append(cr.suffixes, strings.ToLower(strings.TrimSuffix(s, ".")))
		}
		for _, kw := range r.DomainKeyword {
			cr.keywords = append(cr.keywords, strings.ToLower(kw))
		}
		for _, c := range r.IPCIDR {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				return nil, err
			}
			cr.cidrs = append(cr.cidrs, p)
		}
		for _, p := range r.Port {
			cr.ports[p] = true
		}
		rules = append(rules, cr)
	}
	final := rc.Final
	if final == "" {
		final = "direct"
	}
	return &Router{rules: rules, final: final}, nil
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
	ip, ipErr := netip.ParseAddr(host)

	for _, r := range rt.rules {
		if len(r.domains) > 0 && r.domains[host] {
			return r.outbound
		}
		for _, suf := range r.suffixes {
			bare := strings.TrimPrefix(suf, ".")
			if host == bare || strings.HasSuffix(host, "."+bare) {
				return r.outbound
			}
		}
		for _, kw := range r.keywords {
			if strings.Contains(host, kw) {
				return r.outbound
			}
		}
		if ipErr == nil {
			for _, pfx := range r.cidrs {
				if pfx.Contains(ip) {
					return r.outbound
				}
			}
		}
		if len(r.ports) > 0 && port > 0 && r.ports[port] {
			return r.outbound
		}
	}
	return rt.final
}
