//go:build !linux

package inbound

import (
	"errors"
	"io"
)

// TProxyServer is only supported on Linux kernels with IP_TRANSPARENT.
type TProxyServer struct{}

// NewTProxyServer constructs a stub TProxyServer on non-Linux platforms.
func NewTProxyServer(_, _ string, _ func(target string) (io.ReadWriteCloser, error), _ func() (UDPHandler, error)) *TProxyServer {
	return &TProxyServer{}
}

// SetSniff is a no-op on non-Linux systems.
func (s *TProxyServer) SetSniff(_ bool) {}

// Listen always returns an unsupported-platform error on non-Linux systems.
func (s *TProxyServer) Listen() (string, error) {
	return "", errors.New("tproxy inbound is only supported on Linux")
}

// Close is a no-op on non-Linux systems.
func (s *TProxyServer) Close() error { return nil }
