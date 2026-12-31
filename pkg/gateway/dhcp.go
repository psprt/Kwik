package gateway

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	dhcpOpBootRequest = 1
	dhcpOpBootReply   = 2

	dhcpMsgDiscover = 1
	dhcpMsgOffer    = 2
	dhcpMsgRequest  = 3
	dhcpMsgAck      = 5
	dhcpMsgNak      = 6
	dhcpMsgRelease  = 7

	dhcpOptSubnetMask  = 1
	dhcpOptRouter      = 3
	dhcpOptDNS         = 6
	dhcpOptRequestedIP = 50
	dhcpOptLeaseTime   = 51
	dhcpOptMsgType     = 53
	dhcpOptServerID    = 54
	dhcpOptEnd         = 255
)

var dhcpMagicCookie = [4]byte{0x63, 0x82, 0x53, 0x63}

// DHCPOptions configures Kwik's pure-Go RFC 2131 DHCPv4 server for Desktop Gateway Mode.
type DHCPOptions struct {
	Listen     string
	RangeStart netip.Addr
	RangeEnd   netip.Addr
	SubnetMask netip.Addr
	GatewayIP  netip.Addr
	DNSIP      netip.Addr
	LeaseSec   uint32
}

type dhcpLease struct {
	ip      netip.Addr
	expires time.Time
}

// DHCPServer implements a minimal, pure-Go RFC 2131 DHCPv4 server (DISCOVER/OFFER/REQUEST/ACK/NAK/RELEASE).
type DHCPServer struct {
	opts   DHCPOptions
	mu     sync.Mutex
	leases map[string]dhcpLease // MAC string -> lease
	used   map[netip.Addr]string
	conn   net.PacketConn
	closed bool
}

// NewDHCPServer validates options and creates a DHCPv4 server instance.
func NewDHCPServer(opts DHCPOptions) (*DHCPServer, error) {
	if opts.Listen == "" {
		opts.Listen = ":67"
	}
	if !opts.RangeStart.IsValid() || !opts.RangeStart.Is4() {
		opts.RangeStart = netip.MustParseAddr("192.168.100.100")
	}
	if !opts.RangeEnd.IsValid() || !opts.RangeEnd.Is4() {
		opts.RangeEnd = netip.MustParseAddr("192.168.100.200")
	}
	if ipToU32(opts.RangeEnd) < ipToU32(opts.RangeStart) {
		return nil, errors.New("dhcp range_end must be >= range_start")
	}
	if !opts.SubnetMask.IsValid() || !opts.SubnetMask.Is4() {
		opts.SubnetMask = netip.MustParseAddr("255.255.255.0")
	}
	if !opts.GatewayIP.IsValid() || !opts.GatewayIP.Is4() {
		opts.GatewayIP = opts.RangeStart.Prev()
	}
	if !opts.DNSIP.IsValid() || !opts.DNSIP.Is4() {
		opts.DNSIP = opts.GatewayIP
	}
	if opts.LeaseSec == 0 {
		opts.LeaseSec = 3600
	}
	return &DHCPServer{
		opts:   opts,
		leases: make(map[string]dhcpLease),
		used:   make(map[netip.Addr]string),
	}, nil
}

// Start binds the UDP socket and begins serving DHCPv4 requests.
func (s *DHCPServer) Start() (string, error) {
	pc, err := net.ListenPacket("udp4", s.opts.Listen)
	if err != nil {
		return "", fmt.Errorf("dhcp listen %s: %w", s.opts.Listen, err)
	}
	s.mu.Lock()
	s.conn = pc
	s.mu.Unlock()
	go s.serveLoop(pc)
	return pc.LocalAddr().String(), nil
}

func (s *DHCPServer) serveLoop(pc net.PacketConn) {
	buf := make([]byte, 1500)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		reply := s.HandlePacket(buf[:n])
		if len(reply) > 0 {
			dst := addr
			if ua, ok := addr.(*net.UDPAddr); ok && ua.IP.IsUnspecified() {
				dst = &net.UDPAddr{IP: net.IPv4bcast, Port: 68}
			}
			_, _ = pc.WriteTo(reply, dst)
		}
	}
}

// HandlePacket parses a raw DHCPv4 request packet and returns a serialized DHCPv4 response (if any).
func (s *DHCPServer) HandlePacket(pkt []byte) []byte {
	if len(pkt) < 240 || pkt[0] != dhcpOpBootRequest {
		return nil
	}
	if !bytes.Equal(pkt[236:240], dhcpMagicCookie[:]) {
		return nil
	}
	xid := pkt[4:8]
	flags := pkt[10:12]
	macLen := int(pkt[2])
	if macLen == 0 || macLen > 16 {
		macLen = 6
	}
	mac := net.HardwareAddr(pkt[28 : 28+macLen]).String()

	opts := parseDHCPOptions(pkt[240:])
	mtBytes := opts[dhcpOptMsgType]
	if len(mtBytes) != 1 {
		return nil
	}
	msgType := mtBytes[0]

	switch msgType {
	case dhcpMsgDiscover:
		ip, ok := s.allocate(mac, netip.Addr{})
		if !ok {
			return nil
		}
		return s.buildReply(dhcpMsgOffer, xid, flags, pkt[28:44], ip)
	case dhcpMsgRequest:
		var reqIP netip.Addr
		if raw := opts[dhcpOptRequestedIP]; len(raw) == 4 {
			reqIP = netip.AddrFrom4([4]byte{raw[0], raw[1], raw[2], raw[3]})
		} else if !bytes.Equal(pkt[12:16], []byte{0, 0, 0, 0}) {
			reqIP = netip.AddrFrom4([4]byte{pkt[12], pkt[13], pkt[14], pkt[15]})
		}
		if reqIP.IsValid() && (!reqIP.Is4() || ipToU32(reqIP) < ipToU32(s.opts.RangeStart) || ipToU32(reqIP) > ipToU32(s.opts.RangeEnd)) {
			return s.buildReply(dhcpMsgNak, xid, flags, pkt[28:44], netip.Addr{})
		}
		ip, ok := s.allocate(mac, reqIP)
		if !ok || (reqIP.IsValid() && ip != reqIP) {
			return s.buildReply(dhcpMsgNak, xid, flags, pkt[28:44], netip.Addr{})
		}
		return s.buildReply(dhcpMsgAck, xid, flags, pkt[28:44], ip)
	case dhcpMsgRelease:
		s.release(mac)
		return nil
	default:
		return nil
	}
}

func (s *DHCPServer) allocate(mac string, requested netip.Addr) (netip.Addr, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.reapExpiredLocked(now)

	if l, ok := s.leases[mac]; ok {
		if !requested.IsValid() || requested == l.ip {
			l.expires = now.Add(time.Duration(s.opts.LeaseSec) * time.Second)
			s.leases[mac] = l
			return l.ip, true
		}
	}

	if requested.IsValid() && requested.Is4() &&
		ipToU32(requested) >= ipToU32(s.opts.RangeStart) &&
		ipToU32(requested) <= ipToU32(s.opts.RangeEnd) {
		if owner, taken := s.used[requested]; !taken || owner == mac {
			s.assignLocked(mac, requested, now)
			return requested, true
		}
	}

	start := ipToU32(s.opts.RangeStart)
	end := ipToU32(s.opts.RangeEnd)
	for v := start; v <= end; v++ {
		cand := u32ToIP(v)
		if _, taken := s.used[cand]; !taken {
			s.assignLocked(mac, cand, now)
			return cand, true
		}
	}
	return netip.Addr{}, false
}

func (s *DHCPServer) assignLocked(mac string, ip netip.Addr, now time.Time) {
	if old, ok := s.leases[mac]; ok {
		delete(s.used, old.ip)
	}
	s.leases[mac] = dhcpLease{ip: ip, expires: now.Add(time.Duration(s.opts.LeaseSec) * time.Second)}
	s.used[ip] = mac
}

func (s *DHCPServer) release(mac string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.leases[mac]; ok {
		delete(s.used, old.ip)
		delete(s.leases, mac)
	}
}

func (s *DHCPServer) reapExpiredLocked(now time.Time) {
	for mac, l := range s.leases {
		if now.After(l.expires) {
			delete(s.used, l.ip)
			delete(s.leases, mac)
		}
	}
}

// ActiveLeases returns the count of non-expired leases.
func (s *DHCPServer) ActiveLeases() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reapExpiredLocked(time.Now())
	return len(s.leases)
}

// Close shuts down the DHCPv4 listener.
func (s *DHCPServer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.conn != nil {
		return s.conn.Close()
	}
	return nil
}

func (s *DHCPServer) buildReply(msgType byte, xid, flags, chaddr []byte, yiaddr netip.Addr) []byte {
	var buf bytes.Buffer
	pkt := make([]byte, 240)
	pkt[0] = dhcpOpBootReply
	pkt[1] = 1 // Ethernet
	pkt[2] = 6 // MAC length
	copy(pkt[4:8], xid)
	copy(pkt[10:12], flags)
	if yiaddr.IsValid() {
		a4 := yiaddr.As4()
		copy(pkt[16:20], a4[:])
	}
	gw4 := s.opts.GatewayIP.As4()
	copy(pkt[20:24], gw4[:]) // siaddr
	copy(pkt[28:44], chaddr)
	copy(pkt[236:240], dhcpMagicCookie[:])
	buf.Write(pkt)

	buf.Write([]byte{dhcpOptMsgType, 1, msgType})
	buf.Write([]byte{dhcpOptServerID, 4})
	buf.Write(gw4[:])
	if msgType != dhcpMsgNak {
		mask4 := s.opts.SubnetMask.As4()
		buf.Write([]byte{dhcpOptSubnetMask, 4})
		buf.Write(mask4[:])
		buf.Write([]byte{dhcpOptRouter, 4})
		buf.Write(gw4[:])
		dns4 := s.opts.DNSIP.As4()
		buf.Write([]byte{dhcpOptDNS, 4})
		buf.Write(dns4[:])
		var lt [4]byte
		binary.BigEndian.PutUint32(lt[:], s.opts.LeaseSec)
		buf.Write([]byte{dhcpOptLeaseTime, 4})
		buf.Write(lt[:])
	}
	buf.WriteByte(dhcpOptEnd)
	return buf.Bytes()
}

func parseDHCPOptions(raw []byte) map[byte][]byte {
	out := make(map[byte][]byte)
	for i := 0; i < len(raw); {
		code := raw[i]
		if code == dhcpOptEnd {
			break
		}
		if code == 0 {
			i++
			continue
		}
		if i+1 >= len(raw) {
			break
		}
		l := int(raw[i+1])
		if i+2+l > len(raw) {
			break
		}
		out[code] = raw[i+2 : i+2+l]
		i += 2 + l
	}
	return out
}

func ipToU32(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func u32ToIP(v uint32) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b)
}
