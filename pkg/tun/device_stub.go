//go:build !linux && !darwin && !windows

package tun

import "errors"

// OpenTUN returns an error on platforms without a native TUN backend.
func OpenTUN(name string, mtu int) (PacketDevice, error) {
	return nil, errors.New("tun: native TUN is only implemented on Linux (/dev/net/tun), macOS (utun), and Windows (wintun.dll)")
}

// ConfigureInterface returns an error on platforms without a native TUN backend.
func ConfigureInterface(name, cidr string, mtu int, autoRoute bool) error {
	return errors.New("tun: ConfigureInterface is only implemented on Linux, macOS, and Windows")
}

// OpenLinuxTUN delegates to OpenTUN for backward compatibility.
func OpenLinuxTUN(name string, mtu int) (PacketDevice, error) {
	return OpenTUN(name, mtu)
}

// ConfigureLinuxInterface delegates to ConfigureInterface for backward compatibility.
func ConfigureLinuxInterface(name, cidr string, mtu int, autoRoute bool) error {
	return ConfigureInterface(name, cidr, mtu, autoRoute)
}
