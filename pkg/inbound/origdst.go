package inbound

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"
	"unsafe"

	"github.com/psprt/kwik/pkg/sniff"
)

// sniffTransparentTCP peeks initial HTTP/TLS bytes from a transparent inbound
// connection (when target host is an IP literal) so domain-based rule-sets
// (e.g. geosite-ads / geosite-cn) match accurately in redirect and tproxy modes.
func sniffTransparentTCP(c net.Conn, target string, enabled bool) (io.ReadWriteCloser, string) {
	if !enabled {
		return c, target
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || net.ParseIP(host) == nil {
		return c, target
	}
	peek, err := sniff.ReadPeekTLS(func(rem time.Duration) ([]byte, error) {
		_ = c.SetReadDeadline(time.Now().Add(rem))
		buf := make([]byte, 4096)
		n, rerr := c.Read(buf)
		_ = c.SetReadDeadline(time.Time{})
		if n > 0 {
			return buf[:n], nil
		}
		return nil, rerr
	}, 400*time.Millisecond, 16*1024)
	_ = c.SetReadDeadline(time.Time{})
	if len(peek) == 0 {
		return c, target
	}
	if sr := sniff.SniffTCP(peek); sr.Host != "" {
		target = net.JoinHostPort(sr.Host, port)
	}
	return sniff.NewPeekConn(c, peek), target
}

// ParseOrigDstSockaddr parses a raw Linux sockaddr_in (16B) or sockaddr_in6 (28B)
// returned by SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST into a netip.AddrPort.
func ParseOrigDstSockaddr(raw []byte) (netip.AddrPort, error) {
	if len(raw) < 16 {
		return netip.AddrPort{}, fmt.Errorf("orig dst sockaddr too short: %d", len(raw))
	}
	family := binary.NativeEndian.Uint16(raw[0:2])
	port := binary.BigEndian.Uint16(raw[2:4])
	switch family {
	case 2: // AF_INET
		ip := netip.AddrFrom4([4]byte{raw[4], raw[5], raw[6], raw[7]})
		return netip.AddrPortFrom(ip, port), nil
	case 10: // AF_INET6
		if len(raw) < 28 {
			return netip.AddrPort{}, fmt.Errorf("orig dst sockaddr_in6 too short: %d", len(raw))
		}
		var b [16]byte
		copy(b[:], raw[8:24])
		ip := netip.AddrFrom16(b).Unmap()
		return netip.AddrPortFrom(ip, port), nil
	default:
		return netip.AddrPort{}, fmt.Errorf("unsupported orig dst family %d", family)
	}
}

// ParseOrigDstIPv4Port returns host:port string from a 16-byte sockaddr_in or 28-byte sockaddr_in6.
func ParseOrigDstTarget(raw []byte) (string, error) {
	ap, err := ParseOrigDstSockaddr(raw)
	if err != nil {
		return "", err
	}
	return ap.String(), nil
}

// rawBytes helper to view a fixed-size struct as a byte slice without copying.
func structBytes[T any](p *T) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(p)), unsafe.Sizeof(*p))
}

func dialTCPDirectCompat(target string) (net.Conn, error) {
	return net.Dial("tcp", target)
}
