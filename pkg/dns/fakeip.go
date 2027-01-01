package dns

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/ruleset"
)

const (
	TypeA    uint16 = 1
	TypeAAAA uint16 = 28
	ClassIN  uint16 = 1
)

// FakeIPPool allocates synthetic IPv4 addresses from a CIDR (default 198.18.0.0/15)
// and maintains bidirectional domain <-> IP mappings with ring eviction.
type FakeIPPool struct {
	mu      sync.RWMutex
	prefix  netip.Prefix
	base    uint32
	size    uint32
	cursor  uint32
	byIP    map[uint32]string
	byDom   map[string]uint32
}

// NewFakeIPPool constructs a Fake-IP pool over cidr (defaults to "198.18.0.0/15").
func NewFakeIPPool(cidr string) (*FakeIPPool, error) {
	if cidr == "" {
		cidr = "198.18.0.0/15"
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, err
	}
	p = p.Masked()
	if !p.Addr().Is4() {
		return nil, errors.New("dns: fakeip_cidr must be IPv4")
	}
	bits := p.Bits()
	if bits > 30 {
		return nil, errors.New("dns: fakeip_cidr prefix too small")
	}
	a4 := p.Addr().As4()
	base := binary.BigEndian.Uint32(a4[:])
	total := uint32(1) << uint(32-bits)
	if total > 65536 {
		total = 65536
	}
	return &FakeIPPool{
		prefix: p,
		base:   base,
		size:   total,
		cursor: 1, // skip network address (.0)
		byIP:   make(map[uint32]string),
		byDom:  make(map[string]uint32),
	}, nil
}

// Contains reports whether ip belongs to the Fake-IP CIDR pool.
func (p *FakeIPPool) Contains(ip netip.Addr) bool {
	if p == nil || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	return ip.Is4() && p.prefix.Contains(ip)
}

// Allocate returns the Fake-IPv4 assigned to domain, allocating a new one if needed.
func (p *FakeIPPool) Allocate(domain string) netip.Addr {
	dom := normalizeDomain(domain)
	p.mu.Lock()
	defer p.mu.Unlock()
	if ipU32, ok := p.byDom[dom]; ok {
		return uint32ToAddr(ipU32)
	}
	// Advance cursor skipping .0 and .255
	for {
		off := p.cursor
		p.cursor++
		if p.cursor >= p.size {
			p.cursor = 1
		}
		cand := p.base + off
		last := cand & 0xFF
		if last == 0 || last == 255 {
			continue
		}
		if oldDom, exists := p.byIP[cand]; exists {
			delete(p.byDom, oldDom)
		}
		p.byIP[cand] = dom
		p.byDom[dom] = cand
		return uint32ToAddr(cand)
	}
}

// Lookup returns the domain mapped to ip if present in the Fake-IP table.
func (p *FakeIPPool) Lookup(ip netip.Addr) (string, bool) {
	if p == nil || !ip.IsValid() {
		return "", false
	}
	ip = ip.Unmap()
	if !ip.Is4() {
		return "", false
	}
	a4 := ip.As4()
	u := binary.BigEndian.Uint32(a4[:])
	p.mu.RLock()
	dom, ok := p.byIP[u]
	p.mu.RUnlock()
	return dom, ok
}

func uint32ToAddr(u uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], u)
	return netip.AddrFrom4(b)
}

func normalizeDomain(d string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
}

// SplitRule maps domain suffixes to a named DNS upstream server tag.
type SplitRule struct {
	DomainSuffix []string
	Server       string
}

// ServerStats exposes DNS cache and query telemetry.
type ServerStats struct {
	Queries     uint64 `json:"queries"`
	CacheHits   uint64 `json:"cache_hits"`
	CacheMisses uint64 `json:"cache_misses"`
	CacheSize   int    `json:"cache_size"`
}

type dnsCacheEntry struct {
	resp    []byte
	expires time.Time
}

// Options configures the pure-Go DNS Fake-IP (IPv4/IPv6), split, optimistic, and encrypted DNS server.
type Options struct {
	FakeIP         *FakeIPPool
	FakeIP6        *FakeIP6Pool
	Upstream       string
	Servers        map[string]string // named upstreams (udp://, tcp://, tls://, https://, quic://)
	ServerDetours  map[string]string // optional server tag -> outbound detour tag
	DialForDetour  func(detour string) DialContextFunc
	RuleSets       map[string]*ruleset.RuleSet
	ModeFunc       func() string
	Rules          []SplitRule
	FullRules      []config.DNSRuleConfig
	ShouldFake     func(domain string) bool
	Hosts          map[string]netip.Addr // exact domain or "*.suffix" -> static IPv4/IPv6
	CacheSize      int                   // defaults to 2048
	Optimistic     bool                  // serve stale cache while refreshing asynchronously
	AutoAAAAReject bool                  // suppress non-private AAAA when host lacks global IPv6
	InsecureTLS    bool                  // for loopback/test DoT/DoH/DoQ certificates
	Timeout        time.Duration
}

// FakeIP6Pool allocates synthetic IPv6 addresses from a prefix (default fc00::/18).
type FakeIP6Pool struct {
	mu     sync.RWMutex
	prefix netip.Prefix
	base   [16]byte
	cursor uint32
	size   uint32
	byIP   map[netip.Addr]string
	byDom  map[string]netip.Addr
}

// NewFakeIP6Pool constructs an IPv6 Fake-IP pool (defaults to "fc00::/18").
func NewFakeIP6Pool(cidr string) (*FakeIP6Pool, error) {
	if cidr == "" {
		cidr = "fc00::/18"
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, err
	}
	p = p.Masked()
	if !p.Addr().Is6() {
		return nil, errors.New("dns: fakeip6_cidr must be IPv6")
	}
	return &FakeIP6Pool{
		prefix: p,
		base:   p.Addr().As16(),
		cursor: 1,
		size:   65536,
		byIP:   make(map[netip.Addr]string),
		byDom:  make(map[string]netip.Addr),
	}, nil
}

// Allocate returns the synthetic IPv6 address assigned to domain.
func (p *FakeIP6Pool) Allocate(domain string) netip.Addr {
	dom := normalizeDomain(domain)
	p.mu.Lock()
	defer p.mu.Unlock()
	if a, ok := p.byDom[dom]; ok {
		return a
	}
	off := p.cursor
	p.cursor++
	if p.cursor >= p.size {
		p.cursor = 1
	}
	b := p.base
	binary.BigEndian.PutUint32(b[12:16], off)
	addr := netip.AddrFrom16(b)
	if old, exists := p.byIP[addr]; exists {
		delete(p.byDom, old)
	}
	p.byIP[addr] = dom
	p.byDom[dom] = addr
	return addr
}

// Lookup returns the domain mapped to an IPv6 Fake-IP address.
func (p *FakeIP6Pool) Lookup(ip netip.Addr) (string, bool) {
	if p == nil || !ip.IsValid() || !ip.Is6() {
		return "", false
	}
	p.mu.RLock()
	dom, ok := p.byIP[ip]
	p.mu.RUnlock()
	return dom, ok
}

// Server handles RFC 1035 UDP DNS packets with static hosts, TTL/optimistic cache, dual-stack Fake-IP, full rule actions, split routing, and DoH/DoT/DoQ upstreams.
type Server struct {
	fakeIP         *FakeIPPool
	fakeIP6        *FakeIP6Pool
	upstream       string
	servers        map[string]string
	serverDetours  map[string]string
	dialForDetour  func(detour string) DialContextFunc
	ruleSets       map[string]*ruleset.RuleSet
	modeFunc       func() string
	rules          []SplitRule
	fullRules      []config.DNSRuleConfig
	shouldFake     func(string) bool
	hosts          map[string]netip.Addr
	optimistic     bool
	autoAAAAReject bool
	insecureTLS    bool
	timeout        time.Duration
	cacheCap       int
	cacheMu        sync.Mutex
	cache          map[string]dnsCacheEntry
	queries        atomic.Uint64
	cacheHits      atomic.Uint64
	cacheMisses    atomic.Uint64
}

// NewServer creates a pure-Go DNS handler.
func NewServer(opts Options) (*Server, error) {
	up := opts.Upstream
	if up == "" {
		up = "223.5.5.5:53"
	}
	to := opts.Timeout
	if to <= 0 {
		to = 3 * time.Second
	}
	var hosts map[string]netip.Addr
	if len(opts.Hosts) > 0 {
		hosts = make(map[string]netip.Addr, len(opts.Hosts))
		for k, v := range opts.Hosts {
			nk := normalizeDomain(k)
			if nk != "" && v.IsValid() {
				hosts[nk] = v.Unmap()
			}
		}
	}
	cacheCap := opts.CacheSize
	if cacheCap == 0 {
		cacheCap = 2048
	}
	return &Server{
		fakeIP:         opts.FakeIP,
		fakeIP6:        opts.FakeIP6,
		upstream:       up,
		servers:        opts.Servers,
		serverDetours:  opts.ServerDetours,
		dialForDetour:  opts.DialForDetour,
		ruleSets:       opts.RuleSets,
		modeFunc:       opts.ModeFunc,
		rules:          opts.Rules,
		fullRules:      opts.FullRules,
		shouldFake:     opts.ShouldFake,
		hosts:          hosts,
		optimistic:     opts.Optimistic,
		autoAAAAReject: opts.AutoAAAAReject,
		insecureTLS:    opts.InsecureTLS,
		timeout:        to,
		cacheCap:       cacheCap,
		cache:          make(map[string]dnsCacheEntry),
	}, nil
}

// Stats returns live query & cache hit/miss counters.
func (s *Server) Stats() ServerStats {
	s.cacheMu.Lock()
	sz := len(s.cache)
	s.cacheMu.Unlock()
	return ServerStats{
		Queries:     s.queries.Load(),
		CacheHits:   s.cacheHits.Load(),
		CacheMisses: s.cacheMisses.Load(),
		CacheSize:   sz,
	}
}

func (s *Server) isPrivateDomain(d string) bool {
	d = normalizeDomain(d)
	return d == "localhost" || strings.HasSuffix(d, ".local") || strings.HasSuffix(d, ".lan") || strings.HasSuffix(d, ".home.arpa")
}

func (s *Server) matchDNSRule(r config.DNSRuleConfig, qname string, qtype uint16, mode string) bool {
	if strings.EqualFold(r.Type, "logical") {
		if len(r.Rules) == 0 {
			return r.Invert
		}
		isOr := strings.EqualFold(r.Mode, "or")
		res := !isOr
		for _, child := range r.Rules {
			m := s.matchDNSRule(child, qname, qtype, mode)
			if isOr && m {
				res = true
				break
			}
			if !isOr && !m {
				res = false
				break
			}
		}
		if r.Invert {
			return !res
		}
		return res
	}
	hasAny := false
	d := normalizeDomain(qname)
	if len(r.QueryType) > 0 {
		hasAny = true
		qtOK := false
		for _, name := range r.QueryType {
			if code, ok := ParseQueryType(name); ok && code == qtype {
				qtOK = true
				break
			}
		}
		if !qtOK {
			return r.Invert
		}
	}
	if len(r.OutboundMode) > 0 {
		hasAny = true
		mOK := false
		for _, m := range r.OutboundMode {
			if strings.EqualFold(strings.TrimSpace(m), mode) {
				mOK = true
				break
			}
		}
		if !mOK {
			return r.Invert
		}
	}
	if len(r.RuleSet) > 0 {
		hasAny = true
		rsOK := false
		meta := ruleset.MatchMeta{Host: d}
		for _, tag := range r.RuleSet {
			if rs := s.ruleSets[tag]; rs != nil && rs.Match(meta) {
				rsOK = true
				break
			}
		}
		if !rsOK {
			return r.Invert
		}
	}
	if len(r.Domain) > 0 || len(r.DomainSuffix) > 0 || len(r.DomainKeyword) > 0 || len(r.DomainRegex) > 0 {
		hasAny = true
		domOK := false
		for _, exact := range r.Domain {
			if d == normalizeDomain(exact) {
				domOK = true
				break
			}
		}
		if !domOK {
			for _, suf := range r.DomainSuffix {
				bare := strings.TrimPrefix(normalizeDomain(suf), ".")
				if bare != "" && (d == bare || strings.HasSuffix(d, "."+bare)) {
					domOK = true
					break
				}
			}
		}
		if !domOK {
			for _, kw := range r.DomainKeyword {
				if kw != "" && strings.Contains(d, strings.ToLower(kw)) {
					domOK = true
					break
				}
			}
		}
		if !domOK {
			for _, expr := range r.DomainRegex {
				if re, err := regexp.Compile(expr); err == nil && re.MatchString(d) {
					domOK = true
					break
				}
			}
		}
		if !domOK {
			return r.Invert
		}
	}
	if r.Invert {
		return !hasAny
	}
	return hasAny
}

func (s *Server) dialForServerTag(tag string) DialContextFunc {
	if s.dialForDetour == nil || tag == "" {
		return nil
	}
	detour := s.serverDetours[tag]
	if detour == "" {
		return nil
	}
	return s.dialForDetour(detour)
}

func (s *Server) pickUpstreamWithTag(domain string) (string, string) {
	d := normalizeDomain(domain)
	for _, r := range s.rules {
		for _, suf := range r.DomainSuffix {
			bare := strings.TrimPrefix(normalizeDomain(suf), ".")
			if bare != "" && (d == bare || strings.HasSuffix(d, "."+bare)) {
				if addr, ok := s.servers[r.Server]; ok && addr != "" {
					return addr, r.Server
				}
			}
		}
	}
	return s.upstream, ""
}

func (s *Server) pickUpstream(domain string) string {
	u, _ := s.pickUpstreamWithTag(domain)
	return u
}

func (s *Server) lookupHost(qname string) (netip.Addr, bool) {
	if len(s.hosts) == 0 {
		return netip.Addr{}, false
	}
	d := normalizeDomain(qname)
	if ip, ok := s.hosts[d]; ok {
		return ip, true
	}
	// Walk parent domains for wildcard "*.suffix" entries.
	cur := d
	for {
		dot := strings.IndexByte(cur, '.')
		if dot < 0 {
			break
		}
		cur = cur[dot+1:]
		if ip, ok := s.hosts["*."+cur]; ok {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// FakeIP returns the pool associated with this DNS server.
func (s *Server) FakeIP() *FakeIPPool { return s.fakeIP }

// ServeUDP binds a UDP listener on listen and serves RFC 1035 DNS queries until pc.Close() is called.
func (s *Server) ServeUDP(listen string) (net.PacketConn, error) {
	pc, err := net.ListenPacket("udp", listen)
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := make([]byte, n)
			copy(q, buf[:n])
			go func(pkt []byte, dst net.Addr) {
				resp, err := s.HandlePacket(pkt)
				if err != nil || len(resp) == 0 {
					return
				}
				_, _ = pc.WriteTo(resp, dst)
			}(q, addr)
		}
	}()
	return pc, nil
}

// HandlePacket processes a single DNS wire query and returns the wire response.
func (s *Server) HandlePacket(query []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("dns: query too short")
	}
	s.queries.Add(1)
	var qname string
	var qtype uint16
	var cacheKey string
	qdCount := binary.BigEndian.Uint16(query[4:6])
	if qdCount >= 1 {
		qn, nextOff, err := decodeDNSName(query, 12)
		if err == nil && nextOff+4 <= len(query) {
			qname = qn
			qtype = binary.BigEndian.Uint16(query[nextOff : nextOff+2])
			qclass := binary.BigEndian.Uint16(query[nextOff+2 : nextOff+4])
			qEnd := nextOff + 4
			if qclass == ClassIN && qname != "" {
				// 1. Static host overrides (exact or "*.suffix") take highest priority.
				if ip, ok := s.lookupHost(qname); ok {
					switch qtype {
					case TypeA:
						if ip.Is4() {
							return buildAResponse(query[:qEnd], ip, 60), nil
						}
						return buildNoDataResponse(query[:qEnd]), nil
					case TypeAAAA:
						if ip.Is6() {
							return buildAAAAResponse(query[:qEnd], ip, 60), nil
						}
						return buildNoDataResponse(query[:qEnd]), nil
					}
				}
				// 1.5. Auto-reject non-private AAAA when host lacks global IPv6.
				if qtype == TypeAAAA && s.autoAAAAReject && !s.isPrivateDomain(qname) && !HostHasGlobalIPv6() {
					return BuildPredefinedResponse(query[:qEnd], RCodeNoError), nil
				}
				// 1.7. Ordered DNS v3 rules (query_type, rule_set, logical, predefined/reject, fakeip, server+detour).
				var chosenServerTag string
				if len(s.fullRules) > 0 {
					mode := "rule"
					if s.modeFunc != nil {
						if m := s.modeFunc(); m != "" {
							mode = m
						}
					}
					for _, r := range s.fullRules {
						if r.MatchResponse {
							continue
						}
						if !s.matchDNSRule(r, qname, qtype, mode) {
							continue
						}
						if r.Action == "predefined" || r.Action == "reject" {
							return BuildPredefinedResponse(query[:qEnd], ParseRCode(r.RCode)), nil
						}
						if strings.EqualFold(r.Server, "fakeip") {
							if qtype == TypeA && s.fakeIP != nil {
								return buildFakeAResponse(query[:qEnd], s.fakeIP.Allocate(qname)), nil
							}
							if qtype == TypeAAAA && s.fakeIP6 != nil {
								return buildAAAAResponse(query[:qEnd], s.fakeIP6.Allocate(qname), 1), nil
							}
						}
						if r.Server != "" {
							chosenServerTag = r.Server
							break
						}
					}
				}
				// 2. Fake-IP synthesis (IPv4 A and optional IPv6 AAAA) for proxied domains.
				if chosenServerTag == "" && (s.fakeIP != nil || s.fakeIP6 != nil) {
					doFake := true
					if s.shouldFake != nil {
						doFake = s.shouldFake(qname)
					}
					if doFake {
						switch qtype {
						case TypeA:
							if s.fakeIP != nil {
								ip := s.fakeIP.Allocate(qname)
								return buildFakeAResponse(query[:qEnd], ip), nil
							}
						case TypeAAAA:
							if s.fakeIP6 != nil {
								ip6 := s.fakeIP6.Allocate(qname)
								return buildAAAAResponse(query[:qEnd], ip6, 1), nil
							}
							return buildNoDataResponse(query[:qEnd]), nil
						}
					}
				}
				// 3. TTL / Optimistic response cache for upstream-resolved records.
				cacheKey = qname + "|" + string(rune(qtype)) + "|" + chosenServerTag
				if cached, stale := s.getCacheOptimistic(cacheKey, query[0:2]); cached != nil {
					s.cacheHits.Add(1)
					if stale && s.optimistic {
						qCopy := append([]byte(nil), query...)
						target := s.upstream
						tag := chosenServerTag
						if tag != "" {
							if addr, ok := s.servers[tag]; ok && addr != "" {
								target = addr
							}
						} else {
							target, tag = s.pickUpstreamWithTag(qname)
						}
						go func(ck, tgt, t string, q []byte) {
							if resp, err := ForwardUpstreamWithDial(tgt, q, s.timeout, s.insecureTLS, s.dialForServerTag(t)); err == nil && len(resp) >= 12 {
								s.putCache(ck, resp, 60*time.Second)
							}
						}(cacheKey, target, tag, qCopy)
					}
					return cached, nil
				}
				s.cacheMisses.Add(1)
				if chosenServerTag != "" {
					if addr, ok := s.servers[chosenServerTag]; ok && addr != "" {
						resp, err := ForwardUpstreamWithDial(addr, query, s.timeout, s.insecureTLS, s.dialForServerTag(chosenServerTag))
						if err != nil {
							return nil, err
						}
						if len(resp) >= 12 {
							s.putCache(cacheKey, resp, 60*time.Second)
						}
						return resp, nil
					}
				}
			}
		}
	}
	target, tag := s.pickUpstreamWithTag(qname)
	resp, err := ForwardUpstreamWithDial(target, query, s.timeout, s.insecureTLS, s.dialForServerTag(tag))
	if err != nil {
		return nil, err
	}
	if cacheKey != "" && len(resp) >= 12 {
		s.putCache(cacheKey, resp, 60*time.Second)
	}
	return resp, nil
}

func (s *Server) getCacheOptimistic(key string, txID []byte) ([]byte, bool) {
	if s.cacheCap <= 0 {
		return nil, false
	}
	now := time.Now()
	s.cacheMu.Lock()
	ent, ok := s.cache[key]
	stale := false
	if ok && now.After(ent.expires) {
		if s.optimistic {
			stale = true
		} else {
			delete(s.cache, key)
			ok = false
		}
	}
	s.cacheMu.Unlock()
	if !ok {
		return nil, false
	}
	cp := make([]byte, len(ent.resp))
	copy(cp, ent.resp)
	if len(cp) >= 2 && len(txID) == 2 {
		cp[0], cp[1] = txID[0], txID[1]
	}
	return cp, stale
}

func (s *Server) getCache(key string, txID []byte) []byte {
	b, _ := s.getCacheOptimistic(key, txID)
	return b
}

func (s *Server) putCache(key string, resp []byte, ttl time.Duration) {
	if s.cacheCap <= 0 {
		return
	}
	cp := make([]byte, len(resp))
	copy(cp, resp)
	s.cacheMu.Lock()
	if len(s.cache) >= s.cacheCap {
		// Simple bounded eviction
		for k := range s.cache {
			delete(s.cache, k)
			break
		}
	}
	s.cache[key] = dnsCacheEntry{resp: cp, expires: time.Now().Add(ttl)}
	s.cacheMu.Unlock()
}

func buildFakeAResponse(headerAndQ []byte, ip netip.Addr) []byte {
	return buildAResponse(headerAndQ, ip, 1)
}

func buildAResponse(headerAndQ []byte, ip netip.Addr, ttl uint32) []byte {
	a4 := ip.As4()
	// Copy header + question, then append pointer answer (16 bytes)
	out := make([]byte, len(headerAndQ)+16)
	copy(out, headerAndQ)
	// Flags: QR=1, preserve RD, set RA=1, RCODE=0
	rd := headerAndQ[2] & 0x01
	out[2] = 0x80 | rd
	out[3] = 0x80
	binary.BigEndian.PutUint16(out[4:6], 1)  // QDCOUNT
	binary.BigEndian.PutUint16(out[6:8], 1)  // ANCOUNT
	binary.BigEndian.PutUint16(out[8:10], 0) // NSCOUNT
	binary.BigEndian.PutUint16(out[10:12], 0)

	off := len(headerAndQ)
	out[off] = 0xC0 // compression pointer to offset 12
	out[off+1] = 0x0C
	binary.BigEndian.PutUint16(out[off+2:off+4], TypeA)
	binary.BigEndian.PutUint16(out[off+4:off+6], ClassIN)
	binary.BigEndian.PutUint32(out[off+6:off+10], ttl)
	binary.BigEndian.PutUint16(out[off+10:off+12], 4)
	copy(out[off+12:off+16], a4[:])
	return out
}

func buildAAAAResponse(headerAndQ []byte, ip netip.Addr, ttl uint32) []byte {
	a16 := ip.As16()
	out := make([]byte, len(headerAndQ)+28)
	copy(out, headerAndQ)
	rd := headerAndQ[2] & 0x01
	out[2] = 0x80 | rd
	out[3] = 0x80
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], 1)
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)

	off := len(headerAndQ)
	out[off] = 0xC0
	out[off+1] = 0x0C
	binary.BigEndian.PutUint16(out[off+2:off+4], TypeAAAA)
	binary.BigEndian.PutUint16(out[off+4:off+6], ClassIN)
	binary.BigEndian.PutUint32(out[off+6:off+10], ttl)
	binary.BigEndian.PutUint16(out[off+10:off+12], 16)
	copy(out[off+12:off+28], a16[:])
	return out
}

func buildNoDataResponse(headerAndQ []byte) []byte {
	out := make([]byte, len(headerAndQ))
	copy(out, headerAndQ)
	rd := headerAndQ[2] & 0x01
	out[2] = 0x80 | rd
	out[3] = 0x80
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], 0)
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)
	return out
}

// EncodeQuery builds a minimal RFC 1035 DNS query packet (useful for tests & probes).
func EncodeQuery(id uint16, name string, qtype uint16) []byte {
	name = strings.TrimSuffix(name, ".")
	out := make([]byte, 12, 12+len(name)+6)
	binary.BigEndian.PutUint16(out[0:2], id)
	out[2] = 0x01 // RD=1
	binary.BigEndian.PutUint16(out[4:6], 1)
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			continue
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	out = binary.BigEndian.AppendUint16(out, qtype)
	out = binary.BigEndian.AppendUint16(out, ClassIN)
	return out
}

// DecodeResponseA extracts the first IPv4 A record from a DNS wire response.
func DecodeResponseA(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 12 {
		return netip.Addr{}, false
	}
	qd := binary.BigEndian.Uint16(pkt[4:6])
	an := binary.BigEndian.Uint16(pkt[6:8])
	off := 12
	for range qd {
		_, next, err := decodeDNSName(pkt, off)
		if err != nil || next+4 > len(pkt) {
			return netip.Addr{}, false
		}
		off = next + 4
	}
	for range an {
		_, next, err := decodeDNSName(pkt, off)
		if err != nil || next+10 > len(pkt) {
			return netip.Addr{}, false
		}
		rtype := binary.BigEndian.Uint16(pkt[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		off = next + 10
		if off+rdLen > len(pkt) {
			return netip.Addr{}, false
		}
		if rtype == TypeA && rdLen == 4 {
			return netip.AddrFrom4([4]byte(pkt[off : off+4])), true
		}
		off += rdLen
	}
	return netip.Addr{}, false
}

// DecodeResponseAAAA extracts the first IPv6 AAAA record from a DNS wire response.
func DecodeResponseAAAA(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 12 {
		return netip.Addr{}, false
	}
	qd := binary.BigEndian.Uint16(pkt[4:6])
	an := binary.BigEndian.Uint16(pkt[6:8])
	off := 12
	for range qd {
		_, next, err := decodeDNSName(pkt, off)
		if err != nil || next+4 > len(pkt) {
			return netip.Addr{}, false
		}
		off = next + 4
	}
	for range an {
		_, next, err := decodeDNSName(pkt, off)
		if err != nil || next+10 > len(pkt) {
			return netip.Addr{}, false
		}
		rtype := binary.BigEndian.Uint16(pkt[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		off = next + 10
		if off+rdLen > len(pkt) {
			return netip.Addr{}, false
		}
		if rtype == TypeAAAA && rdLen == 16 {
			return netip.AddrFrom16([16]byte(pkt[off : off+16])), true
		}
		off += rdLen
	}
	return netip.Addr{}, false
}

func decodeDNSName(msg []byte, offset int) (string, int, error) {
	var labels []string
	cur := offset
	nextAfter := -1
	jumped := 0
	for {
		if cur >= len(msg) {
			return "", 0, errors.New("dns: name out of bounds")
		}
		l := int(msg[cur])
		if l == 0 {
			if nextAfter == -1 {
				nextAfter = cur + 1
			}
			break
		}
		if l&0xC0 == 0xC0 {
			if cur+1 >= len(msg) {
				return "", 0, errors.New("dns: truncated pointer")
			}
			ptr := int(l&0x3F)<<8 | int(msg[cur+1])
			if ptr >= len(msg) {
				return "", 0, errors.New("dns: invalid pointer target")
			}
			if nextAfter == -1 {
				nextAfter = cur + 2
			}
			cur = ptr
			jumped++
			if jumped > 16 {
				return "", 0, errors.New("dns: compression pointer loop")
			}
			continue
		}
		cur++
		if cur+l > len(msg) {
			return "", 0, errors.New("dns: truncated label")
		}
		labels = append(labels, string(msg[cur:cur+l]))
		cur += l
	}
	return normalizeDomain(strings.Join(labels, ".")), nextAfter, nil
}
