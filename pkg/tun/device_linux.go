//go:build linux

package tun

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

var activeLinuxRouteCleanups sync.Map // map[string][][]string

const (
	iffNoPI    = 0x1000
	iffTUN     = 0x0001
	iffVNetHdr = 0x4000
	vnetHdrLen = 10
)

type linuxIfreq struct {
	name  [unix.IFNAMSIZ]byte
	flags uint16
	pad   [22]byte
}

// LinuxTUNOptions configures Linux /dev/net/tun creation.
type LinuxTUNOptions struct {
	Name    string
	MTU     int
	VNetHdr bool // Enable virtio_net_hdr framing (GSO/GRO fast path); falls back automatically if unsupported
}

// LinuxRouteOptions configures interface addressing and policy-routing table exclusion.
type LinuxRouteOptions struct {
	Name         string
	CIDR         string
	CIDR6        string
	MTU          int
	AutoRoute    bool
	RoutingMark  uint32
	RouteTable   int
	ExcludeCIDRs []string
}

type linuxTUN struct {
	file    *os.File
	name    string
	mtu     int
	vnetHdr bool
}

// OpenTUN creates or attaches a Layer-3 TUN interface on Linux via /dev/net/tun.
func OpenTUN(name string, mtu int) (PacketDevice, error) {
	return OpenLinuxTUN(name, mtu)
}

// OpenTUNWithOptions opens a Linux TUN device honoring VNetHdr when supported.
func OpenTUNWithOptions(opts TUNOptions) (PacketDevice, error) {
	return OpenLinuxTUNWithOptions(LinuxTUNOptions{
		Name:    opts.Name,
		MTU:     opts.MTU,
		VNetHdr: opts.VNetHdr,
	})
}

// ConfigureInterface configures address, MTU, link state, and optional routes on Linux.
func ConfigureInterface(name, cidr string, mtu int, autoRoute bool) error {
	return ConfigureLinuxInterface(name, cidr, mtu, autoRoute)
}

// ConfigureInterfaceWithOptions configures Linux addressing and policy-routing table exclusion.
func ConfigureInterfaceWithOptions(opts RouteOptions) error {
	return ConfigureLinuxRoutes(LinuxRouteOptions{
		Name:         opts.Name,
		CIDR:         opts.CIDR,
		CIDR6:        opts.CIDR6,
		MTU:          opts.MTU,
		AutoRoute:    opts.AutoRoute,
		RoutingMark:  opts.RoutingMark,
		RouteTable:   opts.RouteTable,
		ExcludeCIDRs: opts.ExcludeCIDRs,
	})
}

// OpenLinuxTUN creates or attaches a Layer-3 Linux TUN device via /dev/net/tun (IFF_TUN|IFF_NO_PI).
func OpenLinuxTUN(name string, mtu int) (PacketDevice, error) {
	return OpenLinuxTUNWithOptions(LinuxTUNOptions{Name: name, MTU: mtu})
}

// OpenLinuxTUNWithOptions opens a Linux TUN device with optional IFF_VNET_HDR framing.
func OpenLinuxTUNWithOptions(opts LinuxTUNOptions) (PacketDevice, error) {
	name := opts.Name
	if name == "" {
		name = "kwik0"
	}
	mtu := opts.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	useVNet := false
	flags := uint16(iffTUN | iffNoPI)
	var ifr linuxIfreq
	copy(ifr.name[:], name)
	if opts.VNetHdr {
		ifr.flags = flags | iffVNetHdr
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&ifr))); errno == 0 {
			useVNet = true
		} else {
			// Fall back cleanly to standard L3 TUN framing if kernel lacks vnet_hdr support.
			ifr = linuxIfreq{}
			copy(ifr.name[:], name)
			ifr.flags = flags
			if _, _, errno2 := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&ifr))); errno2 != 0 {
				_ = unix.Close(fd)
				return nil, fmt.Errorf("ioctl TUNSETIFF %q: %w", name, errno2)
			}
		}
	} else {
		ifr.flags = flags
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&ifr))); errno != 0 {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("ioctl TUNSETIFF %q: %w", name, errno)
		}
	}
	actualName := unix.ByteSliceToString(ifr.name[:])
	f := os.NewFile(uintptr(fd), "/dev/net/tun")
	return &linuxTUN{file: f, name: actualName, mtu: mtu, vnetHdr: useVNet}, nil
}

func (t *linuxTUN) Name() string { return t.name }
func (t *linuxTUN) MTU() int     { return t.mtu }
func (t *linuxTUN) ReadPacket(buf []byte) (int, error) {
	if !t.vnetHdr {
		return t.file.Read(buf)
	}
	tmp := make([]byte, len(buf)+vnetHdrLen)
	n, err := t.file.Read(tmp)
	if err != nil {
		return 0, err
	}
	if n <= vnetHdrLen {
		return 0, nil
	}
	return copy(buf, tmp[vnetHdrLen:n]), nil
}
func (t *linuxTUN) WritePacket(pkt []byte) (int, error) {
	if !t.vnetHdr {
		return t.file.Write(pkt)
	}
	tmp := make([]byte, vnetHdrLen+len(pkt))
	copy(tmp[vnetHdrLen:], pkt)
	n, err := t.file.Write(tmp)
	if err != nil {
		return 0, err
	}
	if n <= vnetHdrLen {
		return 0, nil
	}
	return n - vnetHdrLen, nil
}
func (t *linuxTUN) Close() error {
	TeardownLinuxRoutes(t.name)
	return t.file.Close()
}

// TeardownLinuxRoutes removes any policy-routing rules and table entries recorded
// by ConfigureLinuxRoutes for the given interface name.
func TeardownLinuxRoutes(name string) {
	v, ok := activeLinuxRouteCleanups.LoadAndDelete(name)
	if !ok {
		return
	}
	cmds, _ := v.([][]string)
	for i := len(cmds) - 1; i >= 0; i-- {
		_ = exec.Command(cmds[i][0], cmds[i][1:]...).Run()
	}
}

// ConfigureLinuxInterface configures IPv4 address, MTU, link state, and optional split /1 routes.
func ConfigureLinuxInterface(name, cidr string, mtu int, autoRoute bool) error {
	return ConfigureLinuxRoutes(LinuxRouteOptions{
		Name:      name,
		CIDR:      cidr,
		MTU:       mtu,
		AutoRoute: autoRoute,
	})
}

func buildLinuxRouteCommands(opts LinuxRouteOptions) (cmds, cleanups [][]string) {
	mtu := opts.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	if opts.CIDR != "" {
		cmds = append(cmds, []string{"ip", "addr", "replace", opts.CIDR, "dev", opts.Name})
	}
	if opts.CIDR6 != "" {
		cmds = append(cmds, []string{"ip", "-6", "addr", "replace", opts.CIDR6, "dev", opts.Name})
	}
	cmds = append(cmds, []string{"ip", "link", "set", "dev", opts.Name, "mtu", strconv.Itoa(mtu), "up"})

	if !opts.AutoRoute {
		return cmds, cleanups
	}
	var exclV4, exclV6 []string
	seenFe80 := false
	for _, raw := range opts.ExcludeCIDRs {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		if strings.Contains(c, ":") {
			if strings.EqualFold(c, "fe80::/10") {
				seenFe80 = true
			}
			exclV6 = append(exclV6, c)
		} else {
			exclV4 = append(exclV4, c)
		}
	}

	if opts.RouteTable > 0 || opts.RoutingMark > 0 {
		table := opts.RouteTable
		if table == 0 {
			table = 200
		}
		tableStr := strconv.Itoa(table)
		mark := fmt.Sprintf("0x%x", opts.RoutingMark)

		if opts.CIDR != "" {
			cmds = append(cmds, []string{"ip", "route", "replace", "default", "dev", opts.Name, "table", tableStr})
			cleanups = append(cleanups, []string{"ip", "route", "flush", "table", tableStr})
			for _, c := range exclV4 {
				cmds = append(cmds, []string{"ip", "rule", "add", "to", c, "lookup", "main", "priority", "9000"})
				cleanups = append(cleanups, []string{"ip", "rule", "del", "to", c, "lookup", "main", "priority", "9000"})
			}
			if opts.RoutingMark > 0 {
				cmds = append(cmds, []string{"ip", "rule", "add", "not", "fwmark", mark, "lookup", tableStr, "priority", "10000"})
				cleanups = append(cleanups, []string{"ip", "rule", "del", "not", "fwmark", mark, "lookup", tableStr, "priority", "10000"})
			} else {
				cmds = append(cmds, []string{"ip", "rule", "add", "lookup", tableStr, "priority", "10000"})
				cleanups = append(cleanups, []string{"ip", "rule", "del", "lookup", tableStr, "priority", "10000"})
			}
		}

		if opts.CIDR6 != "" {
			cmds = append(cmds, []string{"ip", "-6", "route", "replace", "default", "dev", opts.Name, "table", tableStr})
			cleanups = append(cleanups, []string{"ip", "-6", "route", "flush", "table", tableStr})
			// Always exclude IPv6 link-local (fe80::/10) so ND/RA/DHCPv6 keep working.
			if !seenFe80 {
				exclV6 = append([]string{"fe80::/10"}, exclV6...)
			}
			for _, c := range exclV6 {
				cmds = append(cmds, []string{"ip", "-6", "rule", "add", "to", c, "lookup", "main", "priority", "9000"})
				cleanups = append(cleanups, []string{"ip", "-6", "rule", "del", "to", c, "lookup", "main", "priority", "9000"})
			}
			if opts.RoutingMark > 0 {
				cmds = append(cmds, []string{"ip", "-6", "rule", "add", "not", "fwmark", mark, "lookup", tableStr, "priority", "10000"})
				cleanups = append(cleanups, []string{"ip", "-6", "rule", "del", "not", "fwmark", mark, "lookup", tableStr, "priority", "10000"})
			} else {
				cmds = append(cmds, []string{"ip", "-6", "rule", "add", "lookup", tableStr, "priority", "10000"})
				cleanups = append(cleanups, []string{"ip", "-6", "rule", "del", "lookup", tableStr, "priority", "10000"})
			}
		}
		return cmds, cleanups
	}

	if opts.CIDR != "" {
		cmds = append(cmds,
			[]string{"ip", "route", "replace", "0.0.0.0/1", "dev", opts.Name},
			[]string{"ip", "route", "replace", "128.0.0.0/1", "dev", opts.Name},
		)
		cleanups = append(cleanups,
			[]string{"ip", "route", "del", "0.0.0.0/1", "dev", opts.Name},
			[]string{"ip", "route", "del", "128.0.0.0/1", "dev", opts.Name},
		)
	}
	if opts.CIDR6 != "" {
		cmds = append(cmds,
			[]string{"ip", "-6", "route", "replace", "::/1", "dev", opts.Name},
			[]string{"ip", "-6", "route", "replace", "8000::/1", "dev", opts.Name},
		)
		cleanups = append(cleanups,
			[]string{"ip", "-6", "route", "del", "::/1", "dev", opts.Name},
			[]string{"ip", "-6", "route", "del", "8000::/1", "dev", opts.Name},
		)
	}
	return cmds, cleanups
}

// ConfigureLinuxRoutes configures IPv4/IPv6 addressing and either policy-routing table exclusion
// (when RoutingMark or RouteTable is specified) or legacy split /1 default routes.
func ConfigureLinuxRoutes(opts LinuxRouteOptions) error {
	cmds, cleanups := buildLinuxRouteCommands(opts)
	// Best-effort cleanup of any prior rules registered for this interface.
	TeardownLinuxRoutes(opts.Name)
	for i := len(cleanups) - 1; i >= 0; i-- {
		_ = exec.Command(cleanups[i][0], cleanups[i][1:]...).Run()
	}
	for _, args := range cmds {
		cmd := exec.Command(args[0], args[1:]...)
		if out, err := cmd.CombinedOutput(); err != nil {
			for i := len(cleanups) - 1; i >= 0; i-- {
				_ = exec.Command(cleanups[i][0], cleanups[i][1:]...).Run()
			}
			return fmt.Errorf("%v failed: %w (%s)", args, err, string(out))
		}
	}
	if len(cleanups) > 0 {
		activeLinuxRouteCleanups.Store(opts.Name, cleanups)
	}
	return nil
}
