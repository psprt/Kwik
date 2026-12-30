//go:build !linux

package tun

import "errors"

// OpenLinuxTUN returns an error on non-Linux platforms.
func OpenLinuxTUN(name string, mtu int) (PacketDevice, error) {
	return nil, errors.New("tun: native /dev/net/tun is only implemented on Linux")
}

// ConfigureLinuxInterface returns an error on non-Linux platforms.
func ConfigureLinuxInterface(name, cidr string, mtu int, autoRoute bool) error {
	return errors.New("tun: ConfigureLinuxInterface is only implemented on Linux")
}
