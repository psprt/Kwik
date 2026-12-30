package kpp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
)

const (
	FrameOpenTCP   uint8 = 0x01
	FrameDataTCP   uint8 = 0x02
	FrameCloseTCP  uint8 = 0x03
	FrameUDPPacket uint8 = 0x04
	FramePing      uint8 = 0x05
	FramePong      uint8 = 0x06
	FrameGoAway    uint8 = 0x07

	QoSRealtime    uint8 = 0
	QoSInteractive uint8 = 1
	QoSBulk        uint8 = 2

	AddrIPv4   uint8 = 1
	AddrDomain uint8 = 3
	AddrIPv6   uint8 = 4

	MaxPayloadSize = 32768
	MaxPadLen      = 127
)

var ErrFrameTooLarge = errors.New("kpp frame exceeds maximum size")

// Frame is a decrypted KPP/1 multiplexed frame.
type Frame struct {
	Type     uint8
	QoS      uint8
	StreamID uint32
	Payload  []byte
}

func randomByte(max int) uint8 {
	if max <= 0 {
		return 0
	}
	var b [1]byte
	_, _ = rand.Read(b[:])
	return uint8(int(b[0]) % (max + 1))
}

func writeRecord(w io.Writer, dc *directionCipher, f *Frame) error {
	if len(f.Payload) > MaxPayloadSize {
		return ErrFrameTooLarge
	}
	padLen := uint8(0)
	if len(f.Payload) < 1024 {
		padLen = randomByte(48)
	} else if f.Type == FrameOpenTCP || f.Type == FramePing || f.Type == FramePong {
		padLen = randomByte(64)
	}
	plain := make([]byte, 9+len(f.Payload)+int(padLen))
	plain[0] = f.Type
	plain[1] = f.QoS
	binary.BigEndian.PutUint32(plain[2:6], f.StreamID)
	binary.BigEndian.PutUint16(plain[6:8], uint16(len(f.Payload)))
	plain[8] = padLen
	copy(plain[9:], f.Payload)
	if padLen > 0 {
		_, _ = rand.Read(plain[9+len(f.Payload):])
	}
	ct := dc.seal(plain)
	if len(ct) > 65535 {
		return ErrFrameTooLarge
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(ct)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(ct)
	return err
}

func readRecord(r io.Reader, dc *directionCipher) (*Frame, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	ctLen := int(binary.BigEndian.Uint16(hdr[:]))
	if ctLen < 9+16 {
		return nil, errors.New("kpp record too short")
	}
	ct := make([]byte, ctLen)
	if _, err := io.ReadFull(r, ct); err != nil {
		return nil, err
	}
	plain, err := dc.open(ct)
	if err != nil {
		return nil, fmt.Errorf("kpp decrypt failed: %w", err)
	}
	if len(plain) < 9 {
		return nil, errors.New("kpp plaintext truncated")
	}
	fType := plain[0]
	qos := plain[1]
	streamID := binary.BigEndian.Uint32(plain[2:6])
	pLen := int(binary.BigEndian.Uint16(plain[6:8]))
	padLen := int(plain[8])
	if 9+pLen+padLen != len(plain) {
		return nil, errors.New("kpp frame length mismatch")
	}
	payload := make([]byte, pLen)
	copy(payload, plain[9:9+pLen])
	return &Frame{
		Type:     fType,
		QoS:      qos,
		StreamID: streamID,
		Payload:  payload,
	}, nil
}

// EncodeAddr encodes "host:port" into KPP/1 binary address format.
func EncodeAddr(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port in %q", addr)
	}
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = make([]byte, 1+4+2)
			out[0] = AddrIPv4
			copy(out[1:5], ip4)
			binary.BigEndian.PutUint16(out[5:7], uint16(port))
			return out, nil
		}
		ip16 := ip.To16()
		out = make([]byte, 1+16+2)
		out[0] = AddrIPv6
		copy(out[1:17], ip16)
		binary.BigEndian.PutUint16(out[17:19], uint16(port))
		return out, nil
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("invalid domain length for %q", host)
	}
	out = make([]byte, 1+1+len(host)+2)
	out[0] = AddrDomain
	out[1] = byte(len(host))
	copy(out[2:2+len(host)], host)
	binary.BigEndian.PutUint16(out[2+len(host):], uint16(port))
	return out, nil
}

// DecodeAddr decodes a KPP/1 binary address, returning host:port and remaining bytes.
func DecodeAddr(b []byte) (string, []byte, error) {
	if len(b) < 4 {
		return "", nil, errors.New("kpp address truncated")
	}
	var host string
	var pos int
	switch b[0] {
	case AddrIPv4:
		if len(b) < 1+4+2 {
			return "", nil, errors.New("kpp ipv4 truncated")
		}
		host = net.IP(b[1:5]).String()
		pos = 5
	case AddrIPv6:
		if len(b) < 1+16+2 {
			return "", nil, errors.New("kpp ipv6 truncated")
		}
		host = net.IP(b[1:17]).String()
		pos = 17
	case AddrDomain:
		dLen := int(b[1])
		if len(b) < 2+dLen+2 {
			return "", nil, errors.New("kpp domain truncated")
		}
		host = string(b[2 : 2+dLen])
		pos = 2 + dLen
	default:
		return "", nil, fmt.Errorf("unknown kpp address type: %d", b[0])
	}
	port := binary.BigEndian.Uint16(b[pos : pos+2])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), b[pos+2:], nil
}
