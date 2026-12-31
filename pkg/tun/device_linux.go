//go:build linux

package tun

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

const iffNoPI = 0x1000
const iffTUN = 0x0001

type linuxIfreq struct {
	name  [unix.IFNAMSIZ]byte
	flags uint16
	pad   [22]byte
}

type linuxTUN struct {
	file *os.File
	name string
	mtu  int
}

// OpenTUN creates or attaches a Layer-3 TUN interface on Linux via /dev/net/tun.
func OpenTUN(name string, mtu int) (PacketDevice, error) {
	return OpenLinuxTUN(name, mtu)
}

// ConfigureInterface configures address, MTU, link state, and optional routes on Linux.
func ConfigureInterface(name, cidr string, mtu int, autoRoute bool) error {
	return ConfigureLinuxInterface(name, cidr, mtu, autoRoute)
}

// OpenLinuxTUN creates or attaches a Layer-3 Linux TUN device via /dev/net/tun (IFF_TUN|IFF_NO_PI).
// Requires CAP_NET_ADMIN (or root) on Linux.
func OpenLinuxTUN(name string, mtu int) (PacketDevice, error) {
	if name == "" {
		name = "kwik0"
	}
	if mtu <= 0 {
		mtu = 1500
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	var ifr linuxIfreq
	copy(ifr.name[:], name)
	ifr.flags = iffTUN | iffNoPI

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("ioctl TUNSETIFF %q: %w", name, errno)
	}
	actualName := unix.ByteSliceToString(ifr.name[:])
	f := os.NewFile(uintptr(fd), "/dev/net/tun")
	return &linuxTUN{file: f, name: actualName, mtu: mtu}, nil
}

func (t *linuxTUN) Name() string                      { return t.name }
func (t *linuxTUN) MTU() int                          { return t.mtu }
func (t *linuxTUN) ReadPacket(buf []byte) (int, error) { return t.file.Read(buf) }
func (t *linuxTUN) WritePacket(pkt []byte) (int, error) { return t.file.Write(pkt) }
func (t *linuxTUN) Close() error                      { return t.file.Close() }

// ConfigureLinuxInterface configures IPv4 address, MTU, link state, and optional routes via `ip`.
// Requires CAP_NET_ADMIN.
func ConfigureLinuxInterface(name, cidr string, mtu int, autoRoute bool) error {
	if mtu <= 0 {
		mtu = 1500
	}
	cmds := [][]string{
		{"ip", "addr", "replace", cidr, "dev", name},
		{"ip", "link", "set", "dev", name, "mtu", strconv.Itoa(mtu), "up"},
	}
	if autoRoute {
		// Split default route into two /1 routes to avoid overwriting the host's default route.
		cmds = append(cmds,
			[]string{"ip", "route", "replace", "0.0.0.0/1", "dev", name},
			[]string{"ip", "route", "replace", "128.0.0.0/1", "dev", name},
		)
	}
	for _, args := range cmds {
		cmd := exec.Command(args[0], args[1:]...)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%v failed: %w (%s)", args, err, string(out))
		}
	}
	return nil
}
