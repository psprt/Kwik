package outbound

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"strconv"

	"github.com/psprt/kwik/pkg/inbound"
)

// Outbound is the unified interface implemented by all Route A-Lite proxy outbounds
// (Shadowsocks / 2022, AnyTLS v2, TUIC v5, Hysteria2).
type Outbound interface {
	Tag() string
	DialTCP(ctx context.Context, target string) (io.ReadWriteCloser, error)
	OpenUDP(ctx context.Context) (inbound.UDPHandler, error)
	Close() error
}

// EncodeSocksAddr encodes host:port into SOCKS5 address format:
// [0x01][ipv4(4B)][port(2B BE)] | [0x03][len(1B)][domain][port(2B BE)] | [0x04][ipv6(16B)][port(2B BE)].
func EncodeSocksAddr(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out := make([]byte, 1+4+2)
			out[0] = 0x01
			copy(out[1:5], ip4)
			binary.BigEndian.PutUint16(out[5:7], uint16(port))
			return out, nil
		}
		ip16 := ip.To16()
		out := make([]byte, 1+16+2)
		out[0] = 0x04
		copy(out[1:17], ip16)
		binary.BigEndian.PutUint16(out[17:19], uint16(port))
		return out, nil
	}
	if len(host) > 255 {
		return nil, errors.New("domain name exceeds 255 bytes")
	}
	out := make([]byte, 1+1+len(host)+2)
	out[0] = 0x03
	out[1] = byte(len(host))
	copy(out[2:2+len(host)], host)
	binary.BigEndian.PutUint16(out[2+len(host):], uint16(port))
	return out, nil
}

// DecodeSocksAddr decodes a SOCKS5 address from the start of b and returns (host:port, rest, err).
func DecodeSocksAddr(b []byte) (string, []byte, error) {
	if len(b) < 1 {
		return "", nil, io.ErrUnexpectedEOF
	}
	switch b[0] {
	case 0x01: // IPv4
		if len(b) < 1+4+2 {
			return "", nil, io.ErrUnexpectedEOF
		}
		ip := net.IP(b[1:5]).String()
		port := binary.BigEndian.Uint16(b[5:7])
		return net.JoinHostPort(ip, strconv.Itoa(int(port))), b[7:], nil
	case 0x03: // Domain
		if len(b) < 2 {
			return "", nil, io.ErrUnexpectedEOF
		}
		dLen := int(b[1])
		if len(b) < 2+dLen+2 {
			return "", nil, io.ErrUnexpectedEOF
		}
		host := string(b[2 : 2+dLen])
		port := binary.BigEndian.Uint16(b[2+dLen : 4+dLen])
		return net.JoinHostPort(host, strconv.Itoa(int(port))), b[4+dLen:], nil
	case 0x04: // IPv6
		if len(b) < 1+16+2 {
			return "", nil, io.ErrUnexpectedEOF
		}
		ip := net.IP(b[1:17]).String()
		port := binary.BigEndian.Uint16(b[17:19])
		return net.JoinHostPort(ip, strconv.Itoa(int(port))), b[19:], nil
	default:
		return "", nil, fmt.Errorf("unknown SOCKS5 ATYP 0x%02x", b[0])
	}
}

// ReadSocksAddr reads a SOCKS5 address directly from an io.Reader.
func ReadSocksAddr(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", err
	}
	switch atyp[0] {
	case 0x01:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", err
		}
		return net.JoinHostPort(net.IP(buf[:4]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(buf[4:6])))), nil
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(r, lb[:]); err != nil {
			return "", err
		}
		buf := make([]byte, int(lb[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return net.JoinHostPort(string(buf[:lb[0]]), strconv.Itoa(int(binary.BigEndian.Uint16(buf[lb[0]:])))), nil
	case 0x04:
		var buf [18]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", err
		}
		return net.JoinHostPort(net.IP(buf[:16]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(buf[16:18])))), nil
	default:
		return "", fmt.Errorf("unknown SOCKS5 ATYP 0x%02x", atyp[0])
	}
}

// ==================== Pure-Go BLAKE3-256 (zero external deps) ====================

const (
	b3ChunkStart        = 1 << 0
	b3ChunkEnd          = 1 << 1
	b3Parent            = 1 << 2
	b3Root              = 1 << 3
	b3DeriveKeyContext  = 1 << 5
	b3DeriveKeyMaterial = 1 << 6
	b3BlockLen          = 64
	b3ChunkLen          = 1024
)

var b3IV = [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

var b3MsgPerm = [16]int{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}

func b3G(state *[16]uint32, a, b, c, d int, mx, my uint32) {
	state[a] = state[a] + state[b] + mx
	state[d] = bits.RotateLeft32(state[d]^state[a], -16)
	state[c] = state[c] + state[d]
	state[b] = bits.RotateLeft32(state[b]^state[c], -12)
	state[a] = state[a] + state[b] + my
	state[d] = bits.RotateLeft32(state[d]^state[a], -8)
	state[c] = state[c] + state[d]
	state[b] = bits.RotateLeft32(state[b]^state[c], -7)
}

func b3Round(state *[16]uint32, m *[16]uint32) {
	b3G(state, 0, 4, 8, 12, m[0], m[1])
	b3G(state, 1, 5, 9, 13, m[2], m[3])
	b3G(state, 2, 6, 10, 14, m[4], m[5])
	b3G(state, 3, 7, 11, 15, m[6], m[7])
	b3G(state, 0, 5, 10, 15, m[8], m[9])
	b3G(state, 1, 6, 11, 12, m[10], m[11])
	b3G(state, 2, 7, 8, 13, m[12], m[13])
	b3G(state, 3, 4, 9, 14, m[14], m[15])
}

func b3Compress(cv [8]uint32, block [64]byte, counter uint64, blockLen uint32, flags uint32) [16]uint32 {
	var m [16]uint32
	for i := 0; i < 16; i++ {
		m[i] = binary.LittleEndian.Uint32(block[i*4 : i*4+4])
	}
	state := [16]uint32{
		cv[0], cv[1], cv[2], cv[3],
		cv[4], cv[5], cv[6], cv[7],
		b3IV[0], b3IV[1], b3IV[2], b3IV[3],
		uint32(counter), uint32(counter >> 32), blockLen, flags,
	}
	for r := 0; r < 7; r++ {
		b3Round(&state, &m)
		if r < 6 {
			var pm [16]uint32
			for i := 0; i < 16; i++ {
				pm[i] = m[b3MsgPerm[i]]
			}
			m = pm
		}
	}
	for i := 0; i < 8; i++ {
		state[i] ^= state[i+8]
		state[i+8] ^= cv[i]
	}
	return state
}

func b3WordsToCV(st [16]uint32) [8]uint32 {
	var cv [8]uint32
	copy(cv[:], st[:8])
	return cv
}

func b3CVToBytes(cv [8]uint32) [32]byte {
	var out [32]byte
	for i := 0; i < 8; i++ {
		binary.LittleEndian.PutUint32(out[i*4:i*4+4], cv[i])
	}
	return out
}

func b3BytesToCV(b [32]byte) [8]uint32 {
	var cv [8]uint32
	for i := 0; i < 8; i++ {
		cv[i] = binary.LittleEndian.Uint32(b[i*4 : i*4+4])
	}
	return cv
}

func b3Compute(key [8]uint32, data []byte, flags uint32) [32]byte {
	var stack [][8]uint32
	var chunkIdx uint64

	parentCV := func(left, right [8]uint32, root bool) [8]uint32 {
		var blk [64]byte
		lb := b3CVToBytes(left)
		rb := b3CVToBytes(right)
		copy(blk[:32], lb[:])
		copy(blk[32:], rb[:])
		f := flags | b3Parent
		if root {
			f |= b3Root
		}
		return b3WordsToCV(b3Compress(key, blk, 0, 64, f))
	}

	hashChunk := func(chunk []byte, counter uint64, isOnly bool) [8]uint32 {
		cv := key
		if len(chunk) == 0 {
			var blk [64]byte
			f := flags | b3ChunkStart | b3ChunkEnd
			if isOnly {
				f |= b3Root
			}
			return b3WordsToCV(b3Compress(cv, blk, counter, 0, f))
		}
		off := 0
		for off < len(chunk) {
			var blk [64]byte
			n := copy(blk[:], chunk[off:])
			f := flags
			if off == 0 {
				f |= b3ChunkStart
			}
			off += n
			if off >= len(chunk) {
				f |= b3ChunkEnd
				if isOnly {
					f |= b3Root
				}
			}
			cv = b3WordsToCV(b3Compress(cv, blk, counter, uint32(n), f))
		}
		return cv
	}

	if len(data) <= b3ChunkLen {
		return b3CVToBytes(hashChunk(data, 0, true))
	}

	for len(data) > 0 {
		n := b3ChunkLen
		if n > len(data) {
			n = len(data)
		}
		cv := hashChunk(data[:n], chunkIdx, false)
		data = data[n:]
		chunkIdx++
		if len(data) > 0 {
			tc := chunkIdx
			for tc&1 == 0 {
				right := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				cv = parentCV(right, cv, false)
				tc >>= 1
			}
		}
		stack = append(stack, cv)
	}

	out := stack[len(stack)-1]
	stack = stack[:len(stack)-1]
	for len(stack) > 0 {
		left := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		out = parentCV(left, out, len(stack) == 0)
	}
	return b3CVToBytes(out)
}

// blake3Hash computes the standard BLAKE3-256 digest of data.
func blake3Hash(data []byte) [32]byte {
	return b3Compute(b3IV, data, 0)
}

// blake3DeriveKey implements BLAKE3 key derivation mode used by Shadowsocks 2022 (SIP022).
func blake3DeriveKey(context string, keyMaterial []byte) [32]byte {
	ctxKey := b3BytesToCV(b3Compute(b3IV, []byte(context), b3DeriveKeyContext))
	return b3Compute(ctxKey, keyMaterial, b3DeriveKeyMaterial)
}
