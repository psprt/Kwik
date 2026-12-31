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
	SrcPort       uint16
	DstPort       uint16
	Seq           uint32
	Ack           uint32
	Flags         uint8
	Window        uint16
	MSS           uint16
	WScale        int  // RFC 7323 Window Scale shift (0..14), or -1 if absent
	SACKPermitted bool // RFC 2018 SACK-Permitted option present
	Payload       []byte
}

// TCPOptions encodes TCP handshake options for BuildIPv4TCPOpts / BuildIPv6TCPOpts.
type TCPOptions struct {
	MSS           uint16
	WScale        int  // >= 0 emits RFC 7323 Window Scale option (capped at 14)
	SACKPermitted bool // emits SACK-Permitted option
}

func encodeTCPOptions(opts TCPOptions) []byte {
	var raw [16]byte
	n := 0
	if opts.MSS > 0 {
		raw[n] = 2 // MSS
		raw[n+1] = 4
		binary.BigEndian.PutUint16(raw[n+2:n+4], opts.MSS)
		n += 4
	}
	if opts.SACKPermitted {
		raw[n] = 4 // SACK Permitted
		raw[n+1] = 2
		n += 2
	}
	if opts.WScale >= 0 {
		ws := opts.WScale
		if ws > 14 {
			ws = 14
		}
		raw[n] = 3 // Window Scale
		raw[n+1] = 3
		raw[n+2] = byte(ws)
		n += 3
	}
	for n%4 != 0 {
		raw[n] = 1 // NOP padding
		n++
	}
	out := make([]byte, n)
	copy(out, raw[:n])
	return out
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
		WScale:  -1,
		Payload: seg[dataOff:],
	}
	// Parse TCP options: MSS (kind=2), Window Scale (kind=3), SACK Permitted (kind=4)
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
		switch kind {
		case 2:
			if optLen == 4 {
				h.MSS = binary.BigEndian.Uint16(seg[i+2 : i+4])
			}
		case 3:
			if optLen == 3 {
				ws := int(seg[i+2])
				if ws > 14 {
					ws = 14
				}
				h.WScale = ws
			}
		case 4:
			if optLen == 2 {
				h.SACKPermitted = true
			}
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
	return BuildIPv4TCPOpts(src, dst, srcPort, dstPort, seq, ack, flags, window, TCPOptions{MSS: mss, WScale: -1}, payload)
}

// BuildIPv4TCPOpts constructs an IPv4+TCP packet including RFC 7323 Window Scale and SACK options.
func BuildIPv4TCPOpts(src, dst [4]byte, srcPort, dstPort uint16, seq, ack uint32, flags uint8, window uint16, opts TCPOptions, payload []byte) []byte {
	optBytes := encodeTCPOptions(opts)
	optLen := len(optBytes)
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
	if optLen > 0 {
		copy(tcp[20:20+optLen], optBytes)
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

// IPv6Packet holds parsed fields and payload slice of an IPv6 packet.
type IPv6Packet struct {
	Src        [16]byte
	Dst        [16]byte
	NextHeader uint8
	HopLimit   uint8
	Payload    []byte
}

func (p IPv6Packet) SrcAddr() netip.Addr { return netip.AddrFrom16(p.Src) }
func (p IPv6Packet) DstAddr() netip.Addr { return netip.AddrFrom16(p.Dst) }

// ParseIPv6 parses an L3 IPv6 packet and safely skips Hop-by-Hop (0), Routing (43),
// and Destination Options (60) extension headers.
func ParseIPv6(pkt []byte) (IPv6Packet, error) {
	if len(pkt) < 40 {
		return IPv6Packet{}, errors.New("ipv6 packet too short")
	}
	if pkt[0]>>4 != 6 {
		return IPv6Packet{}, errors.New("not an ipv6 packet")
	}
	payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
	if 40+payloadLen > len(pkt) {
		return IPv6Packet{}, errors.New("truncated ipv6 payload")
	}
	var out IPv6Packet
	next := pkt[6]
	out.HopLimit = pkt[7]
	copy(out.Src[:], pkt[8:24])
	copy(out.Dst[:], pkt[24:40])
	payload := pkt[40 : 40+payloadLen]

	for range 8 {
		switch next {
		case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
			if len(payload) < 2 {
				return IPv6Packet{}, errors.New("truncated ipv6 extension header")
			}
			extLen := (int(payload[1]) + 1) * 8
			if extLen > len(payload) {
				return IPv6Packet{}, errors.New("invalid ipv6 extension header length")
			}
			next = payload[0]
			payload = payload[extLen:]
		default:
			out.NextHeader = next
			out.Payload = payload
			return out, nil
		}
	}
	return IPv6Packet{}, errors.New("too many ipv6 extension headers")
}

// TransportChecksum6 computes the IPv6 pseudo-header + transport checksum (RFC 8200).
func TransportChecksum6(src, dst [16]byte, proto uint8, transport []byte) uint16 {
	var sum uint32
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
	}
	tLen := uint32(len(transport))
	sum += (tLen >> 16) + (tLen & 0xFFFF)
	sum += uint32(proto)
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

// BuildIPv6TCP constructs a complete IPv6+TCP packet with a valid RFC 8200 checksum.
func BuildIPv6TCP(src, dst [16]byte, srcPort, dstPort uint16, seq, ack uint32, flags uint8, window, mss uint16, payload []byte) []byte {
	return BuildIPv6TCPOpts(src, dst, srcPort, dstPort, seq, ack, flags, window, TCPOptions{MSS: mss, WScale: -1}, payload)
}

// BuildIPv6TCPOpts constructs an IPv6+TCP packet including RFC 7323 Window Scale and SACK options.
func BuildIPv6TCPOpts(src, dst [16]byte, srcPort, dstPort uint16, seq, ack uint32, flags uint8, window uint16, opts TCPOptions, payload []byte) []byte {
	optBytes := encodeTCPOptions(opts)
	optLen := len(optBytes)
	tcpLen := 20 + optLen + len(payload)
	pkt := make([]byte, 40+tcpLen)

	pkt[0] = 0x60 // IPv6 version 6
	binary.BigEndian.PutUint16(pkt[4:6], uint16(tcpLen))
	pkt[6] = ProtoTCP
	pkt[7] = 64
	copy(pkt[8:24], src[:])
	copy(pkt[24:40], dst[:])

	tcp := pkt[40:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = byte((20 + optLen) / 4 << 4)
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], window)
	if optLen > 0 {
		copy(tcp[20:20+optLen], optBytes)
	}
	copy(tcp[20+optLen:], payload)
	binary.BigEndian.PutUint16(tcp[16:18], TransportChecksum6(src, dst, ProtoTCP, tcp))
	return pkt
}

// BuildIPv6UDP constructs a complete IPv6+UDP packet with a valid RFC 8200 checksum.
func BuildIPv6UDP(src, dst [16]byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	pkt := make([]byte, 40+udpLen)

	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(udpLen))
	pkt[6] = ProtoUDP
	pkt[7] = 64
	copy(pkt[8:24], src[:])
	copy(pkt[24:40], dst[:])

	udp := pkt[40:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], payload)
	cs := TransportChecksum6(src, dst, ProtoUDP, udp)
	if cs == 0 {
		cs = 0xFFFF
	}
	binary.BigEndian.PutUint16(udp[6:8], cs)
	return pkt
}
