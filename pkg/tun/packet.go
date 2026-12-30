package tun

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	ProtoTCP = 6
	ProtoUDP = 17

	TCPFIN = 0x01
	TCPSYN = 0x02
	TCPRST = 0x04
	TCPPSH = 0x08
	TCPACK = 0x10
)

// IPv4Packet holds parsed fields and payload slice of an IPv4 packet.
type IPv4Packet struct {
	Src     [4]byte
	Dst     [4]byte
	Proto   uint8
	TTL     uint8
	Payload []byte
}

func (p IPv4Packet) SrcAddr() netip.Addr { return netip.AddrFrom4(p.Src) }
func (p IPv4Packet) DstAddr() netip.Addr { return netip.AddrFrom4(p.Dst) }

// TCPHeader holds parsed fields and payload slice of a TCP segment.
type TCPHeader struct {
	SrcPort uint16
	DstPort uint16
	Seq     uint32
	Ack     uint32
	Flags   uint8
	Window  uint16
	MSS     uint16
	Payload []byte
}

// UDPHeader holds parsed fields and payload slice of a UDP datagram.
type UDPHeader struct {
	SrcPort uint16
	DstPort uint16
	Payload []byte
}

// ParseIPv4 parses an L3 IPv4 packet (returning version=6 error for IPv6 cleanly).
func ParseIPv4(pkt []byte) (IPv4Packet, uint8, error) {
	if len(pkt) == 0 {
		return IPv4Packet{}, 0, errors.New("empty packet")
	}
	ver := pkt[0] >> 4
	if ver == 6 {
		return IPv4Packet{}, 6, errors.New("ipv6 packet")
	}
	if ver != 4 || len(pkt) < 20 {
		return IPv4Packet{}, ver, errors.New("invalid ipv4 packet")
	}
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || ihl > len(pkt) {
		return IPv4Packet{}, 4, errors.New("invalid ipv4 header length")
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl || totalLen > len(pkt) {
		return IPv4Packet{}, 4, errors.New("truncated ipv4 packet")
	}
	var out IPv4Packet
	out.TTL = pkt[8]
	out.Proto = pkt[9]
	copy(out.Src[:], pkt[12:16])
	copy(out.Dst[:], pkt[16:20])
	out.Payload = pkt[ihl:totalLen]
	return out, 4, nil
}

// ParseTCP parses a TCP segment including optional MSS option (kind=2, len=4).
func ParseTCP(seg []byte) (TCPHeader, error) {
	if len(seg) < 20 {
		return TCPHeader{}, errors.New("tcp segment too short")
	}
	dataOff := int(seg[12]>>4) * 4
	if dataOff < 20 || dataOff > len(seg) {
		return TCPHeader{}, errors.New("invalid tcp data offset")
	}
	h := TCPHeader{
		SrcPort: binary.BigEndian.Uint16(seg[0:2]),
		DstPort: binary.BigEndian.Uint16(seg[2:4]),
		Seq:     binary.BigEndian.Uint32(seg[4:8]),
		Ack:     binary.BigEndian.Uint32(seg[8:12]),
		Flags:   seg[13],
		Window:  binary.BigEndian.Uint16(seg[14:16]),
		Payload: seg[dataOff:],
	}
	// Parse TCP options for MSS (kind=2)
	for i := 20; i < dataOff; {
		kind := seg[i]
		if kind == 0 { // End of option list
			break
		}
		if kind == 1 { // NOP
			i++
			continue
		}
		if i+1 >= dataOff {
			break
		}
		optLen := int(seg[i+1])
		if optLen < 2 || i+optLen > dataOff {
			break
		}
		if kind == 2 && optLen == 4 {
			h.MSS = binary.BigEndian.Uint16(seg[i+2 : i+4])
		}
		i += optLen
	}
	return h, nil
}

// ParseUDP parses a UDP datagram.
func ParseUDP(dgram []byte) (UDPHeader, error) {
	if len(dgram) < 8 {
		return UDPHeader{}, errors.New("udp datagram too short")
	}
	uLen := int(binary.BigEndian.Uint16(dgram[4:6]))
	if uLen < 8 || uLen > len(dgram) {
		return UDPHeader{}, errors.New("invalid udp length")
	}
	return UDPHeader{
		SrcPort: binary.BigEndian.Uint16(dgram[0:2]),
		DstPort: binary.BigEndian.Uint16(dgram[2:4]),
		Payload: dgram[8:uLen],
	}, nil
}

// Checksum computes the RFC 1071 Internet Checksum over data.
func Checksum(data []byte) uint16 {
	var sum uint32
	n := len(data)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(data[n-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// TransportChecksum computes the IPv4 pseudo-header + transport checksum.
func TransportChecksum(src, dst [4]byte, proto uint8, transport []byte) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(src[0:2]))
	sum += uint32(binary.BigEndian.Uint16(src[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dst[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dst[2:4]))
	sum += uint32(proto)
	sum += uint32(len(transport))
	n := len(transport)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(transport[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(transport[n-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// BuildIPv4TCP constructs a complete IPv4+TCP packet with valid checksums.
func BuildIPv4TCP(src, dst [4]byte, srcPort, dstPort uint16, seq, ack uint32, flags uint8, window, mss uint16, payload []byte) []byte {
	optLen := 0
	if mss > 0 {
		optLen = 4
	}
	tcpLen := 20 + optLen + len(payload)
	totalLen := 20 + tcpLen
	pkt := make([]byte, totalLen)

	// IPv4 header
	pkt[0] = 0x45 // v4, IHL=5 (20B)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[6] = 0x40 // Don't Fragment
	pkt[8] = 64   // TTL
	pkt[9] = ProtoTCP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], Checksum(pkt[0:20]))

	// TCP header
	tcp := pkt[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = byte((20 + optLen) / 4 << 4)
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], window)
	if mss > 0 {
		tcp[20] = 2 // MSS option kind
		tcp[21] = 4 // length
		binary.BigEndian.PutUint16(tcp[22:24], mss)
	}
	copy(tcp[20+optLen:], payload)
	binary.BigEndian.PutUint16(tcp[16:18], TransportChecksum(src, dst, ProtoTCP, tcp))
	return pkt
}

// BuildIPv4UDP constructs a complete IPv4+UDP packet with valid checksums.
func BuildIPv4UDP(src, dst [4]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)

	// IPv4 header
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[6] = 0x40
	pkt[8] = 64
	pkt[9] = ProtoUDP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[10:12], Checksum(pkt[0:20]))

	// UDP header
	udp := pkt[20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], payload)
	cs := TransportChecksum(src, dst, ProtoUDP, udp)
	if cs == 0 {
		cs = 0xFFFF
	}
	binary.BigEndian.PutUint16(udp[6:8], cs)
	return pkt
}
