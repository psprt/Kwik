//go:build linux

package outbound

import (
	"net"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/psprt/kwik/pkg/tun"
	"golang.org/x/sys/unix"
)

var defaultRoutingMark atomic.Uint32

// SetDefaultRoutingMark configures the Linux SO_MARK applied to outbound sockets
// so transparent proxy / policy-routing rules can exempt Kwik's own upstream traffic.
func SetDefaultRoutingMark(mark uint32) {
	defaultRoutingMark.Store(mark)
}

// DefaultRoutingMark returns the active Linux SO_MARK (0 if unset).
func DefaultRoutingMark() uint32 {
	return defaultRoutingMark.Load()
}

func applySocketOptions(network, address string, c syscall.RawConn) error {
	mark := defaultRoutingMark.Load()
	var optErr error
	err := c.Control(func(fd uintptr) {
		if mark > 0 {
			if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark)); e != nil {
				optErr = e
				return
			}
		}
		if e := tun.ProtectSocketFD(int(fd)); e != nil {
			optErr = e
		}
	})
	if err != nil {
		return err
	}
	return optErr
}

// NewDialer returns a net.Dialer applying SO_MARK and Android VpnService socket protection.
func NewDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control:   applySocketOptions,
	}
}

// ListenConfig returns a net.ListenConfig applying SO_MARK and socket protection.
func ListenConfig() *net.ListenConfig {
	return &net.ListenConfig{
		Control: applySocketOptions,
	}
}
