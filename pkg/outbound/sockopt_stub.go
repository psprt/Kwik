//go:build !linux

package outbound

import (
	"net"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/psprt/kwik/pkg/tun"
)

var defaultRoutingMark atomic.Uint32

// SetDefaultRoutingMark stores the routing mark (no-op on non-Linux kernels).
func SetDefaultRoutingMark(mark uint32) {
	defaultRoutingMark.Store(mark)
}

// DefaultRoutingMark returns the stored routing mark.
func DefaultRoutingMark() uint32 {
	return defaultRoutingMark.Load()
}

func applySocketOptions(network, address string, c syscall.RawConn) error {
	var optErr error
	err := c.Control(func(fd uintptr) {
		if e := tun.ProtectSocketFD(int(fd)); e != nil {
			optErr = e
		}
	})
	if err != nil {
		return err
	}
	return optErr
}

// NewResolver returns the platform default DNS resolver on non-Linux systems.
func NewResolver() *net.Resolver {
	return net.DefaultResolver
}

// NewDialer returns a net.Dialer applying platform socket protection.
func NewDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control:   applySocketOptions,
	}
}

// ListenConfig returns a net.ListenConfig applying platform socket protection.
func ListenConfig() *net.ListenConfig {
	return &net.ListenConfig{
		Control: applySocketOptions,
	}
}
