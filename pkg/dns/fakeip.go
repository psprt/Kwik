package dns

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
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

// Options configures the pure-Go DNS Fake-IP server.
type Options struct {
	FakeIP     *FakeIPPool
	Upstream   string
	ShouldFake func(domain string) bool
	Timeout    time.Duration
}

// Server handles RFC 1035 UDP DNS packets with Fake-IP synthesis and upstream forwarding.
type Server struct {
	fakeIP     *FakeIPPool
	upstream   string
	shouldFake func(string) bool
	timeout    time.Duration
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
	return &Server{
		fakeIP:     opts.FakeIP,
		upstream:   up,
		shouldFake: opts.ShouldFake,
		timeout:    to,
	}, nil
}

// FakeIP returns the pool associated with this DNS server.
func (s *Server) FakeIP() *FakeIPPool { return s.fakeIP }

// HandlePacket processes a single DNS wire query and returns the wire response.
func (s *Server) HandlePacket(query []byte) ([]byte, error) {
	if len(query) < 12 {
		return nil, errors.New("dns: query too short")
	}
	qdCount := binary.BigEndian.Uint16(query[4:6])
	if qdCount >= 1 {
		qname, nextOff, err := decodeDNSName(query, 12)
		if err == nil && nextOff+4 <= len(query) {
			qtype := binary.BigEndian.Uint16(query[nextOff : nextOff+2])
			qclass := binary.BigEndian.Uint16(query[nextOff+2 : nextOff+4])
			qEnd := nextOff + 4
			if qclass == ClassIN && s.fakeIP != nil && qname != "" {
				doFake := true
				if s.shouldFake != nil {
					doFake = s.shouldFake(qname)
				}
				if doFake {
					switch qtype {
					case TypeA:
						ip := s.fakeIP.Allocate(qname)
						return buildFakeAResponse(query[:qEnd], ip), nil
					case TypeAAAA:
						return buildNoDataResponse(query[:qEnd]), nil
					}
				}
			}
		}
	}
	return s.forwardUpstream(query)
}

func (s *Server) forwardUpstream(query []byte) ([]byte, error) {
	conn, err := net.DialTimeout("udp", s.upstream, s.timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.timeout))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func buildFakeAResponse(headerAndQ []byte, ip netip.Addr) []byte {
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
	binary.BigEndian.PutUint32(out[off+6:off+10], 1) // TTL = 1s
	binary.BigEndian.PutUint16(out[off+10:off+12], 4)
	copy(out[off+12:off+16], a4[:])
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
