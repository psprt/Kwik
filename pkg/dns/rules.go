package dns

import (
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
)

// Query type constants matching RFC 1035 / RFC 9460.
const (
	TypePTR   uint16 = 12
	TypeTXT   uint16 = 16
	TypeMX    uint16 = 15
	TypeNS    uint16 = 2
	TypeSOA   uint16 = 6
	TypeSRV   uint16 = 33
	TypeSVCB  uint16 = 64
	TypeHTTPS uint16 = 65

	RCodeNoError  uint8 = 0
	RCodeNXDomain uint8 = 3
	RCodeRefused  uint8 = 5
)

// ParseQueryType converts a DNS record type name to its wire code.
func ParseQueryType(name string) (uint16, bool) {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "A":
		return TypeA, true
	case "AAAA":
		return TypeAAAA, true
	case "NS":
		return TypeNS, true
	case "SOA":
		return TypeSOA, true
	case "PTR":
		return TypePTR, true
	case "MX":
		return TypeMX, true
	case "TXT":
		return TypeTXT, true
	case "SRV":
		return TypeSRV, true
	case "SVCB":
		return TypeSVCB, true
	case "HTTPS":
		return TypeHTTPS, true
	default:
		return 0, false
	}
}

// ParseRCode converts NOERROR/NXDOMAIN/REFUSED to RFC 1035 rcode values.
func ParseRCode(name string) uint8 {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "NXDOMAIN":
		return RCodeNXDomain
	case "REFUSED":
		return RCodeRefused
	default:
		return RCodeNoError
	}
}

// BuildPredefinedResponse creates an empty DNS response with the specified RFC 1035 rcode.
func BuildPredefinedResponse(question []byte, rcode uint8) []byte {
	out := make([]byte, len(question))
	copy(out, question)
	if len(out) >= 12 {
		flags := uint16(0x8180) | uint16(rcode&0x0F)
		binary.BigEndian.PutUint16(out[2:4], flags)
		binary.BigEndian.PutUint16(out[6:8], 0)   // ANCOUNT
		binary.BigEndian.PutUint16(out[8:10], 0)  // NSCOUNT
		binary.BigEndian.PutUint16(out[10:12], 0) // ARCOUNT
	}
	return out
}

// HostHasGlobalIPv6 reports whether any active non-loopback interface owns a global unicast IPv6 (2000::/3).
func HostHasGlobalIPv6() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	globalV6, _ := netip.ParsePrefix("2000::/3")
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.To4() != nil {
				continue
			}
			if addr, ok := netip.AddrFromSlice(ip.To16()); ok && globalV6.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// Flush clears all allocated Fake-IPv4 entries.
func (p *FakeIPPool) Flush() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.byIP = make(map[uint32]string)
	p.byDom = make(map[string]uint32)
	p.cursor = 1
	p.mu.Unlock()
}

// Export returns a domain -> IP string snapshot for persistence.
func (p *FakeIPPool) Export() map[string]string {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make(map[string]string, len(p.byDom))
	for dom, u := range p.byDom {
		out[dom] = uint32ToAddr(u).String()
	}
	return out
}

// Import restores previously persisted domain -> IPv4 Fake-IP mappings.
func (p *FakeIPPool) Import(entries map[string]string) {
	if p == nil || len(entries) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for dom, ipStr := range entries {
		addr, err := netip.ParseAddr(ipStr)
		if err != nil || !addr.Is4() || !p.prefix.Contains(addr) {
			continue
		}
		a4 := addr.As4()
		u := binary.BigEndian.Uint32(a4[:])
		nd := normalizeDomain(dom)
		p.byDom[nd] = u
		p.byIP[u] = nd
	}
}

// Flush clears all allocated Fake-IPv6 entries.
func (p *FakeIP6Pool) Flush() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.byIP = make(map[netip.Addr]string)
	p.byDom = make(map[string]netip.Addr)
	p.cursor = 1
	p.mu.Unlock()
}

// Export returns a domain -> IPv6 string snapshot for persistence.
func (p *FakeIP6Pool) Export() map[string]string {
	if p == nil {
		return nil
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make(map[string]string, len(p.byDom))
	for dom, addr := range p.byDom {
		out[dom] = addr.String()
	}
	return out
}

// Import restores previously persisted domain -> IPv6 Fake-IP mappings.
func (p *FakeIP6Pool) Import(entries map[string]string) {
	if p == nil || len(entries) == 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for dom, ipStr := range entries {
		addr, err := netip.ParseAddr(ipStr)
		if err != nil || !addr.Is6() || !p.prefix.Contains(addr) {
			continue
		}
		nd := normalizeDomain(dom)
		p.byDom[nd] = addr
		p.byIP[addr] = nd
	}
}

// FlushFakeIP clears both IPv4 and IPv6 Fake-IP pools attached to the DNS server.
func (s *Server) FlushFakeIP() {
	if s.fakeIP != nil {
		s.fakeIP.Flush()
	}
	if s.fakeIP6 != nil {
		s.fakeIP6.Flush()
	}
}
