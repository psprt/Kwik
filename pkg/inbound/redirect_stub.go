//go:build !linux

package inbound

import (
	"errors"
	"io"
)

// RedirectServer is only supported on Linux kernels with netfilter REDIRECT.
type RedirectServer struct{}

// NewRedirectServer constructs a stub RedirectServer on non-Linux platforms.
func NewRedirectServer(_ string, _ func(target string) (io.ReadWriteCloser, error)) *RedirectServer {
	return &RedirectServer{}
}

// SetSniff is a no-op on non-Linux systems.
func (s *RedirectServer) SetSniff(_ bool) {}

// Listen always returns an unsupported-platform error on non-Linux systems.
func (s *RedirectServer) Listen() (string, error) {
	return "", errors.New("redirect inbound is only supported on Linux")
}

// Close is a no-op on non-Linux systems.
func (s *RedirectServer) Close() error { return nil }
