//go:build darwin

package tun

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

var activeDarwinRouteCleanups sync.Map // map[string][][]string

type darwinTUN struct {
	PacketDevice
}

func (d *darwinTUN) Close() error {
	TeardownDarwinRoutes(d.Name())
	return d.PacketDevice.Close()
}

// TeardownDarwinRoutes removes any split-default IPv4/IPv6 routes recorded by
// ConfigureInterfaceWithOptions for the given utun interface.
func TeardownDarwinRoutes(name string) {
	v, ok := activeDarwinRouteCleanups.LoadAndDelete(name)
	if !ok {
		return
	}
	cmds, _ := v.([][]string)
	for i := len(cmds) - 1; i >= 0; i-- {
		_ = exec.Command(cmds[i][0], cmds[i][1:]...).Run()
	}
}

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
	dev, err := OpenFromFD(fd, ifName, mtu, true)
	if err != nil {
		return nil, err
	}
	return &darwinTUN{PacketDevice: dev}, nil
}

// ConfigureInterface configures the IPv4 point-to-point address, MTU, and optional split-default routes on macOS.
// Requires root privileges.
func ConfigureInterface(name, cidr string, mtu int, autoRoute bool) error {
	return ConfigureInterfaceWithOptions(RouteOptions{
		Name:      name,
		CIDR:      cidr,
		MTU:       mtu,
		AutoRoute: autoRoute,
	})
}

// OpenTUNWithOptions opens a macOS utun device (Linux-only options ignored).
func OpenTUNWithOptions(opts TUNOptions) (PacketDevice, error) {
	return OpenTUN(opts.Name, opts.MTU)
}

// ConfigureInterfaceWithOptions configures a macOS utun interface with optional
// dual-stack IPv4/IPv6 addressing and split-default routes, tracking cleanups.
func ConfigureInterfaceWithOptions(opts RouteOptions) error {
	cmds, cleanups, err := buildDarwinRouteCommands(opts)
	if err != nil {
		return err
	}
	TeardownDarwinRoutes(opts.Name)
	for _, args := range cmds {
		cmd := exec.Command(args[0], args[1:]...)
		if out, cerr := cmd.CombinedOutput(); cerr != nil {
			if args[0] == "route" && strings.Contains(string(out), "File exists") {
				delArgs := append([]string{"route", "-n", "delete"}, args[3:]...)
				_ = exec.Command(delArgs[0], delArgs[1:]...).Run()
				if out2, err2 := exec.Command(args[0], args[1:]...).CombinedOutput(); err2 != nil {
					for i := len(cleanups) - 1; i >= 0; i-- {
						_ = exec.Command(cleanups[i][0], cleanups[i][1:]...).Run()
					}
					return fmt.Errorf("%v failed: %w (%s)", args, err2, string(out2))
				}
				continue
			}
			for i := len(cleanups) - 1; i >= 0; i-- {
				_ = exec.Command(cleanups[i][0], cleanups[i][1:]...).Run()
			}
			return fmt.Errorf("%v failed: %w (%s)", args, cerr, string(out))
		}
	}
	if len(cleanups) > 0 {
		activeDarwinRouteCleanups.Store(opts.Name, cleanups)
	}
	return nil
}

// OpenLinuxTUN returns an error on macOS (kept for callers referencing the legacy name).
func OpenLinuxTUN(name string, mtu int) (PacketDevice, error) {
	return OpenTUN(name, mtu)
}

// ConfigureLinuxInterface delegates to ConfigureInterface on macOS.
func ConfigureLinuxInterface(name, cidr string, mtu int, autoRoute bool) error {
	return ConfigureInterface(name, cidr, mtu, autoRoute)
}
