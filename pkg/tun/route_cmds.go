package tun

import (
	"fmt"
	"net/netip"
	"strconv"
)

func ipv4MaskFromPrefixBits(bits int) string {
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

func buildDarwinRouteCommands(opts RouteOptions) (setup, cleanups [][]string, err error) {
	mtu := opts.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	if opts.CIDR != "" {
		pfx, perr := netip.ParsePrefix(opts.CIDR)
		if perr != nil {
			return nil, nil, fmt.Errorf("tun: invalid inet4_address %q: %w", opts.CIDR, perr)
		}
		addr := pfx.Addr()
		if !addr.Is4() {
			return nil, nil, fmt.Errorf("tun: expected IPv4 CIDR for inet4_address, got %q", opts.CIDR)
		}
		peer := addr.Next()
		if !peer.IsValid() || !pfx.Contains(peer) {
			peer = addr
		}
		mask := ipv4MaskFromPrefixBits(pfx.Bits())
		setup = append(setup, []string{"ifconfig", opts.Name, "inet", addr.String(), peer.String(), "netmask", mask, "mtu", strconv.Itoa(mtu), "up"})
		if opts.AutoRoute {
			setup = append(setup,
				[]string{"route", "-n", "add", "-net", "0.0.0.0/1", "-interface", opts.Name},
				[]string{"route", "-n", "add", "-net", "128.0.0.0/1", "-interface", opts.Name},
			)
			cleanups = append(cleanups,
				[]string{"route", "-n", "delete", "-net", "0.0.0.0/1", "-interface", opts.Name},
				[]string{"route", "-n", "delete", "-net", "128.0.0.0/1", "-interface", opts.Name},
			)
		}
	}
	if opts.CIDR6 != "" {
		pfx6, perr := netip.ParsePrefix(opts.CIDR6)
		if perr != nil || !pfx6.Addr().Is6() {
			return nil, nil, fmt.Errorf("tun: invalid inet6_address %q", opts.CIDR6)
		}
		addr6 := pfx6.Addr()
		setup = append(setup, []string{"ifconfig", opts.Name, "inet6", addr6.String(), "prefixlen", strconv.Itoa(pfx6.Bits()), "up"})
		if opts.CIDR == "" {
			setup = append(setup, []string{"ifconfig", opts.Name, "mtu", strconv.Itoa(mtu), "up"})
		}
		if opts.AutoRoute {
			setup = append(setup,
				[]string{"route", "-n", "add", "-inet6", "::/1", "-interface", opts.Name},
				[]string{"route", "-n", "add", "-inet6", "8000::/1", "-interface", opts.Name},
			)
			cleanups = append(cleanups,
				[]string{"route", "-n", "delete", "-inet6", "::/1", "-interface", opts.Name},
				[]string{"route", "-n", "delete", "-inet6", "8000::/1", "-interface", opts.Name},
			)
		}
	}
	if len(setup) == 0 {
		return nil, nil, fmt.Errorf("tun: at least one of inet4_address or inet6_address is required")
	}
	return setup, cleanups, nil
}

func buildWindowsRouteCommands(opts RouteOptions) (setup, cleanups [][]string, err error) {
	mtu := opts.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	mtuStr := strconv.Itoa(mtu)
	if opts.CIDR != "" {
		pfx, perr := netip.ParsePrefix(opts.CIDR)
		if perr != nil {
			return nil, nil, fmt.Errorf("tun: invalid inet4_address %q: %w", opts.CIDR, perr)
		}
		addr := pfx.Addr()
		if !addr.Is4() {
			return nil, nil, fmt.Errorf("tun: expected IPv4 CIDR for inet4_address, got %q", opts.CIDR)
		}
		mask := ipv4MaskFromPrefixBits(pfx.Bits())
		setup = append(setup,
			[]string{"netsh", "interface", "ipv4", "set", "address", "name=" + opts.Name, "source=static", "address=" + addr.String(), "mask=" + mask},
			[]string{"netsh", "interface", "ipv4", "set", "subinterface", opts.Name, "mtu=" + mtuStr, "store=active"},
		)
		if opts.AutoRoute {
			setup = append(setup,
				[]string{"netsh", "interface", "ipv4", "add", "route", "0.0.0.0/1", opts.Name, "metric=5", "store=active"},
				[]string{"netsh", "interface", "ipv4", "add", "route", "128.0.0.0/1", opts.Name, "metric=5", "store=active"},
			)
			cleanups = append(cleanups,
				[]string{"netsh", "interface", "ipv4", "delete", "route", "0.0.0.0/1", opts.Name, "store=active"},
				[]string{"netsh", "interface", "ipv4", "delete", "route", "128.0.0.0/1", opts.Name, "store=active"},
			)
		}
	}
	if opts.CIDR6 != "" {
		pfx6, perr := netip.ParsePrefix(opts.CIDR6)
		if perr != nil || !pfx6.Addr().Is6() {
			return nil, nil, fmt.Errorf("tun: invalid inet6_address %q", opts.CIDR6)
		}
		cidr6 := fmt.Sprintf("%s/%d", pfx6.Addr().String(), pfx6.Bits())
		setup = append(setup,
			[]string{"netsh", "interface", "ipv6", "set", "address", "interface=" + opts.Name, "address=" + cidr6, "store=active"},
			[]string{"netsh", "interface", "ipv6", "set", "subinterface", opts.Name, "mtu=" + mtuStr, "store=active"},
		)
		if opts.AutoRoute {
			setup = append(setup,
				[]string{"netsh", "interface", "ipv6", "add", "route", "::/1", opts.Name, "metric=5", "store=active"},
				[]string{"netsh", "interface", "ipv6", "add", "route", "8000::/1", opts.Name, "metric=5", "store=active"},
			)
			cleanups = append(cleanups,
				[]string{"netsh", "interface", "ipv6", "delete", "route", "::/1", opts.Name, "store=active"},
				[]string{"netsh", "interface", "ipv6", "delete", "route", "8000::/1", opts.Name, "store=active"},
			)
		}
	}
	if len(setup) == 0 {
		return nil, nil, fmt.Errorf("tun: at least one of inet4_address or inet6_address is required")
	}
	return setup, cleanups, nil
}
