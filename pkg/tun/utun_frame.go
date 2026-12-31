package tun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// UTUNHeaderSize is the 4-byte address-family prefix used by macOS utun and iOS NetworkExtension.
	UTUNHeaderSize = 4
	// DefaultDarwinAFInet matches AF_INET (2) on macOS/BSD.
	DefaultDarwinAFInet uint32 = 2
	// DefaultDarwinAFInet6 matches AF_INET6 (30) on macOS/BSD.
	DefaultDarwinAFInet6 uint32 = 30
)

var (
	socketProtectorMu sync.RWMutex
	socketProtectorFn func(fd int) error
)

// SetSocketProtector registers a platform callback (e.g. Android VpnService.protect(fd))
// invoked for outbound sockets to prevent TUN routing loops. Pass nil to clear.
func SetSocketProtector(fn func(fd int) error) {
	socketProtectorMu.Lock()
	socketProtectorFn = fn
	socketProtectorMu.Unlock()
}

// ProtectSocketFD invokes the registered socket protector callback, if any.
func ProtectSocketFD(fd int) error {
	socketProtectorMu.RLock()
	fn := socketProtectorFn
	socketProtectorMu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(fd)
}

// NewProtectedDialer returns a net.Dialer whose Control hook invokes the registered
// socket protector callback (e.g. Android VpnService.protect) before connect().
func NewProtectedDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(_, _ string, c syscall.RawConn) error {
			socketProtectorMu.RLock()
			hasProtector := socketProtectorFn != nil
			socketProtectorMu.RUnlock()
			if !hasProtector {
				return nil
			}
			return protectRawConn(c)
		},
	}
}

// PrependUTUNHeader encodes a 4-byte big-endian AF prefix (AF_INET / AF_INET6) before pkt.
// If dst has sufficient capacity it is reused without allocating.
func PrependUTUNHeader(dst, pkt []byte, afInet, afInet6 uint32) ([]byte, error) {
	if len(pkt) == 0 {
		return nil, errors.New("tun: empty IP packet")
	}
	ver := pkt[0] >> 4
	var af uint32
	switch ver {
	case 4:
		af = afInet
	case 6:
		af = afInet6
	default:
		return nil, fmt.Errorf("tun: unsupported IP version %d", ver)
	}
	total := UTUNHeaderSize + len(pkt)
	if cap(dst) < total {
		dst = make([]byte, total)
	} else {
		dst = dst[:total]
	}
	binary.BigEndian.PutUint32(dst[:UTUNHeaderSize], af)
	copy(dst[UTUNHeaderSize:], pkt)
	return dst, nil
}

// StripUTUNHeader removes the leading 4-byte big-endian AF prefix from a raw utun packet.
func StripUTUNHeader(raw []byte) (payload []byte, af uint32, err error) {
	if len(raw) <= UTUNHeaderSize {
		return nil, 0, fmt.Errorf("tun: short utun frame (%d bytes)", len(raw))
	}
	af = binary.BigEndian.Uint32(raw[:UTUNHeaderSize])
	return raw[UTUNHeaderSize:], af, nil
}

type fdTUN struct {
	file        *os.File
	name        string
	mtu         int
	hasAFHeader bool
	afInet      uint32
	afInet6     uint32
	closed      atomic.Bool
	readMu      sync.Mutex
	readScratch []byte
	writeMu     sync.Mutex
	writeBuf    []byte
}

// OpenFromFD wraps an existing OS file descriptor (e.g. Android VpnService tunFd or macOS utun fd)
// as a PacketDevice. Set hasAFHeader=true when the kernel prefixes each packet with a 4-byte
// big-endian address family (AF_INET/AF_INET6), as macOS utun and iOS NEPacketTunnelProvider do.
func OpenFromFD(fd int, name string, mtu int, hasAFHeader bool) (PacketDevice, error) {
	if fd < 0 {
		return nil, fmt.Errorf("tun: invalid fd %d", fd)
	}
	if name == "" {
		name = fmt.Sprintf("tun-fd-%d", fd)
	}
	if mtu <= 0 {
		mtu = 1500
	}
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		return nil, fmt.Errorf("tun: failed to wrap fd %d", fd)
	}
	return &fdTUN{
		file:        f,
		name:        name,
		mtu:         mtu,
		hasAFHeader: hasAFHeader,
		afInet:      DefaultDarwinAFInet,
		afInet6:     DefaultDarwinAFInet6,
	}, nil
}

func (d *fdTUN) Name() string { return d.name }
func (d *fdTUN) MTU() int     { return d.mtu }

func (d *fdTUN) ReadPacket(buf []byte) (int, error) {
	if d.closed.Load() {
		return 0, io.EOF
	}
	if !d.hasAFHeader {
		return d.file.Read(buf)
	}
	d.readMu.Lock()
	defer d.readMu.Unlock()
	need := len(buf) + UTUNHeaderSize
	if cap(d.readScratch) < need {
		d.readScratch = make([]byte, need)
	}
	raw := d.readScratch[:need]
	n, err := d.file.Read(raw)
	if err != nil {
		return 0, err
	}
	payload, _, herr := StripUTUNHeader(raw[:n])
	if herr != nil {
		return 0, herr
	}
	return copy(buf, payload), nil
}

func (d *fdTUN) WritePacket(pkt []byte) (int, error) {
	if d.closed.Load() {
		return 0, errors.New("tun fd closed")
	}
	if !d.hasAFHeader {
		return d.file.Write(pkt)
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	framed, err := PrependUTUNHeader(d.writeBuf, pkt, d.afInet, d.afInet6)
	if err != nil {
		return 0, err
	}
	d.writeBuf = framed
	n, err := d.file.Write(framed)
	if err != nil {
		return 0, err
	}
	if n > UTUNHeaderSize {
		return n - UTUNHeaderSize, nil
	}
	return 0, nil
}

func (d *fdTUN) Close() error {
	if d.closed.Swap(true) {
		return nil
	}
	return d.file.Close()
}
