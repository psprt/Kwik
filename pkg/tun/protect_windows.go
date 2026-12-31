//go:build windows

package tun

import "syscall"

func protectRawConn(c syscall.RawConn) error {
	var protectErr error
	err := c.Control(func(fd uintptr) {
		protectErr = ProtectSocketFD(int(fd))
	})
	if err != nil {
		return err
	}
	return protectErr
}
