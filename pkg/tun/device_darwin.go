//go:build darwin

package tun

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	utunControlName = "com.apple.net.utun_control"
	utunOptIfname   = 2
	// macOS sys/sys_domain.h: SYSPROTO_CONTROL = 2
	sysProtoControl = 2
	// macOS sys/kern_control.h: CTLIOCGINFO = _IOWR('N', 3, struct ctl_info)
	// sizeof(struct ctl_info) = 4 (uint32 ctl_id) + 96 (char ctl_name[MAX_KCTL_NAME]) = 100
	ctlIOCGInfo = 0xc0644e03
)

type darwinCtlInfo struct {
	id   uint32
	name [96]byte
}

func parseUTUNUnit(name string) (uint32, error) {
	name = strings.TrimSpace(name)
	if name == "" || name == "utun" || name == "kwik0" {
		// 0 lets the kernel auto-assign the next free utunN interface.
		return 0, nil
	}
	if !strings.HasPrefix(name, "utun") {
		return 0, nil
	}
	idxStr := strings.TrimPrefix(name, "utun")
	idx, err := strconv.ParseUint(idxStr, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("tun: invalid macOS utun name %q: %w", name, err)
	}
	// utun unit numbers are 1-based (unit N+1 creates utunN).
	return uint32(idx) + 1, nil
}

// OpenTUN creates a native macOS utun interface using PF_SYSTEM/SYSPROTO_CONTROL.
// Requires root privileges on macOS.
func OpenTUN(name string, mtu int) (PacketDevice, error) {
	if mtu <= 0 {
		mtu = 1500
	}
	unit, err := parseUTUNUnit(name)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysProtoControl)
	if err != nil {
		return nil, fmt.Errorf("tun: socket(AF_SYSTEM): %w", err)
	}
	unix.CloseOnExec(fd)

	var info darwinCtlInfo
	copy(info.name[:], utunControlName)
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(ctlIOCGInfo), uintptr(unsafe.Pointer(&info)))
	if errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun: ioctl CTLIOCGINFO(%s): %w", utunControlName, errno)
	}

	sc := &unix.SockaddrCtl{
		ID:   info.id,
		Unit: unit,
	}
	if err := unix.Connect(fd, sc); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun: connect utun control (id=%d unit=%d): %w", info.id, unit, err)
	}

	ifName, err := unix.GetsockoptString(fd, sysProtoControl, utunOptIfname)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun: getsockopt UTUN_OPT_IFNAME: %w", err)
	}
	ifName = strings.TrimRight(ifName, "\x00")
	// Set non-blocking mode before os.NewFile so Go registers the utun fd with kqueue
	// and Close() cleanly unblocks concurrent ReadPacket() calls.
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("tun: set nonblock on %s: %w", ifName, err)
	}
	return OpenFromFD(fd, ifName, mtu, true)
}

func ipv4MaskFromBitsDarwin(bits int) string {
	var mask uint32
	if bits > 0 {
		if bits >= 32 {
			mask = 0xffffffff
		} else {
			mask = ^uint32(0) << (32 - bits)
		}
	}
	return fmt.Sprintf("%d.%d.%d.%d", byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask))
}

// ConfigureInterface configures the IPv4 point-to-point address, MTU, and optional split-default routes on macOS.
// Requires root privileges.
func ConfigureInterface(name, cidr string, mtu int, autoRoute bool) error {
	if mtu <= 0 {
		mtu = 1500
	}
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		return fmt.Errorf("tun: invalid inet4_address %q: %w", cidr, err)
	}
	addr := pfx.Addr()
	if !addr.Is4() {
		return fmt.Errorf("tun: macOS ConfigureInterface currently supports IPv4 CIDR, got %q", cidr)
	}
	peer := addr.Next()
	if !peer.IsValid() || !pfx.Contains(peer) {
		peer = addr
	}

	mask := ipv4MaskFromBitsDarwin(pfx.Bits())
	cmds := [][]string{
		{"ifconfig", name, "inet", addr.String(), peer.String(), "netmask", mask, "mtu", strconv.Itoa(mtu), "up"},
	}
	if autoRoute {
		// Split default route into two /1 routes to avoid overwriting the host's default route.
		cmds = append(cmds,
			[]string{"route", "-n", "add", "-net", "0.0.0.0/1", "-interface", name},
			[]string{"route", "-n", "add", "-net", "128.0.0.0/1", "-interface", name},
		)
	}
	for _, args := range cmds {
		cmd := exec.Command(args[0], args[1:]...)
		if out, err := cmd.CombinedOutput(); err != nil {
			// If route already exists on reconnect, replace it cleanly.
			if args[0] == "route" && strings.Contains(string(out), "File exists") {
				delArgs := append([]string{"route", "-n", "delete"}, args[3:]...)
				_ = exec.Command(delArgs[0], delArgs[1:]...).Run()
				if out2, err2 := exec.Command(args[0], args[1:]...).CombinedOutput(); err2 != nil {
					return fmt.Errorf("%v failed: %w (%s)", args, err2, string(out2))
				}
				continue
			}
			return fmt.Errorf("%v failed: %w (%s)", args, err, string(out))
		}
	}
	return nil
}

// OpenTUNWithOptions opens a macOS utun device (Linux-only options ignored).
func OpenTUNWithOptions(opts TUNOptions) (PacketDevice, error) {
	return OpenTUN(opts.Name, opts.MTU)
}

// ConfigureInterfaceWithOptions configures a macOS utun interface (Linux-only options ignored).
func ConfigureInterfaceWithOptions(opts RouteOptions) error {
	return ConfigureInterface(opts.Name, opts.CIDR, opts.MTU, opts.AutoRoute)
}

// OpenLinuxTUN returns an error on macOS (kept for callers referencing the legacy name).
func OpenLinuxTUN(name string, mtu int) (PacketDevice, error) {
	return OpenTUN(name, mtu)
}

// ConfigureLinuxInterface delegates to ConfigureInterface on macOS.
func ConfigureLinuxInterface(name, cidr string, mtu int, autoRoute bool) error {
	return ConfigureInterface(name, cidr, mtu, autoRoute)
}
