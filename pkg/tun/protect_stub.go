//go:build !unix && !windows

package tun

import "syscall"

func protectRawConn(_ syscall.RawConn) error {
	return nil
}
