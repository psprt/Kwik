//go:build windows

package tun

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

var activeWindowsRouteCleanups sync.Map // map[string][][]string

// TeardownWindowsRoutes removes any split-default IPv4/IPv6 routes recorded by
// ConfigureInterfaceWithOptions for the given Wintun adapter.
func TeardownWindowsRoutes(name string) {
	v, ok := activeWindowsRouteCleanups.LoadAndDelete(name)
	if !ok {
		return
	}
	cmds, _ := v.([][]string)
	for i := len(cmds) - 1; i >= 0; i-- {
		_ = exec.Command(cmds[i][0], cmds[i][1:]...).Run()
	}
}

const (
	wintunRingCapacity = 0x400000 // 4 MiB ring buffer
	waitObject0        = 0
	waitTimeout        = 0x102
	errorNoMoreItems   = 259
)

var (
	wintunOnce        sync.Once
	wintunLoadErr     error
	wintunDLL         *syscall.LazyDLL
	procCreateAdapter *syscall.LazyProc
	procOpenAdapter   *syscall.LazyProc
	procCloseAdapter  *syscall.LazyProc
	procStartSession  *syscall.LazyProc
	procEndSession    *syscall.LazyProc
	procGetReadEvent  *syscall.LazyProc
	procReceivePacket *syscall.LazyProc
	procReleasePacket *syscall.LazyProc
	procAllocSendPkt  *syscall.LazyProc
	procSendPacket    *syscall.LazyProc
)

func loadWintun() error {
	wintunOnce.Do(func() {
		wintunDLL = syscall.NewLazyDLL("wintun.dll")
		if err := wintunDLL.Load(); err != nil {
			wintunLoadErr = fmt.Errorf("tun: wintun.dll not found next to binary or in System32 (%w); install Wintun or place wintun.dll alongside kwik.exe", err)
			return
		}
		procCreateAdapter = wintunDLL.NewProc("WintunCreateAdapter")
		procOpenAdapter = wintunDLL.NewProc("WintunOpenAdapter")
		procCloseAdapter = wintunDLL.NewProc("WintunCloseAdapter")
		procStartSession = wintunDLL.NewProc("WintunStartSession")
		procEndSession = wintunDLL.NewProc("WintunEndSession")
		procGetReadEvent = wintunDLL.NewProc("WintunGetReadWaitEvent")
		procReceivePacket = wintunDLL.NewProc("WintunReceivePacket")
		procReleasePacket = wintunDLL.NewProc("WintunReleaseReceivePacket")
		procAllocSendPkt = wintunDLL.NewProc("WintunAllocateSendPacket")
		procSendPacket = wintunDLL.NewProc("WintunSendPacket")
		for _, p := range []*syscall.LazyProc{
			procCreateAdapter, procOpenAdapter, procCloseAdapter,
			procStartSession, procEndSession, procGetReadEvent,
			procReceivePacket, procReleasePacket, procAllocSendPkt, procSendPacket,
		} {
			if err := p.Find(); err != nil {
				wintunLoadErr = fmt.Errorf("tun: invalid wintun.dll (missing %s): %w", p.Name, err)
				return
			}
		}
	})
	return wintunLoadErr
}

type windowsTUN struct {
	sessionMu sync.RWMutex
	adapter   uintptr
	session   uintptr
	readEvent syscall.Handle
	name      string
	mtu       int
	closed    atomic.Bool
	closeOnce sync.Once
	writeMu   sync.Mutex
}

// OpenTUN opens or creates a Wintun Layer-3 adapter on Windows via dynamic wintun.dll loading (zero CGo).
// Requires Administrator privileges and wintun.dll placed alongside kwik.exe or in System32.
func OpenTUN(name string, mtu int) (PacketDevice, error) {
	if err := loadWintun(); err != nil {
		return nil, err
	}
	if name == "" {
		name = "kwik0"
	}
	if mtu <= 0 {
		mtu = 1500
	}
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	tunnelTypePtr, err := syscall.UTF16PtrFromString("Kwik")
	if err != nil {
		return nil, err
	}
	adapter, _, err := procOpenAdapter.Call(uintptr(unsafe.Pointer(namePtr)))
	if adapter == 0 {
		adapter, _, err = procCreateAdapter.Call(
			uintptr(unsafe.Pointer(namePtr)),
			uintptr(unsafe.Pointer(tunnelTypePtr)),
			0,
		)
	}
	if adapter == 0 {
		return nil, fmt.Errorf("tun: WintunCreateAdapter(%q) failed: %w", name, err)
	}
	session, _, err := procStartSession.Call(adapter, uintptr(wintunRingCapacity))
	if session == 0 {
		_, _, _ = procCloseAdapter.Call(adapter)
		return nil, fmt.Errorf("tun: WintunStartSession(%q) failed: %w", name, err)
	}
	ev, _, _ := procGetReadEvent.Call(session)
	return &windowsTUN{
		adapter:   adapter,
		session:   session,
		readEvent: syscall.Handle(ev),
		name:      name,
		mtu:       mtu,
	}, nil
}

func (w *windowsTUN) Name() string { return w.name }
func (w *windowsTUN) MTU() int     { return w.mtu }

func (w *windowsTUN) ReadPacket(buf []byte) (int, error) {
	for {
		if w.closed.Load() {
			return 0, io.EOF
		}
		w.sessionMu.RLock()
		if w.closed.Load() || w.session == 0 {
			w.sessionMu.RUnlock()
			return 0, io.EOF
		}
		var size uint32
		pktPtr, _, err := procReceivePacket.Call(w.session, uintptr(unsafe.Pointer(&size)))
		if pktPtr != 0 {
			src := unsafe.Slice((*byte)(unsafe.Pointer(pktPtr)), int(size))
			n := copy(buf, src)
			_, _, _ = procReleasePacket.Call(w.session, pktPtr)
			w.sessionMu.RUnlock()
			return n, nil
		}
		ev := w.readEvent
		w.sessionMu.RUnlock()
		var errno syscall.Errno
		if errors.As(err, &errno) && errno == errorNoMoreItems {
			// Wait outside sessionMu up to 250ms so Close() acquires sessionMu promptly.
			res, _ := syscall.WaitForSingleObject(ev, 250)
			if res == waitObject0 || res == waitTimeout {
				continue
			}
			return 0, io.EOF
		}
		return 0, fmt.Errorf("tun: WintunReceivePacket: %w", err)
	}
}

func (w *windowsTUN) WritePacket(pkt []byte) (int, error) {
	if len(pkt) == 0 {
		return 0, nil
	}
	w.sessionMu.RLock()
	defer w.sessionMu.RUnlock()
	if w.closed.Load() || w.session == 0 {
		return 0, errors.New("tun windows adapter closed")
	}
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	dstPtr, _, err := procAllocSendPkt.Call(w.session, uintptr(len(pkt)))
	if dstPtr == 0 {
		return 0, fmt.Errorf("tun: WintunAllocateSendPacket(%d): %w", len(pkt), err)
	}
	dst := unsafe.Slice((*byte)(unsafe.Pointer(dstPtr)), len(pkt))
	copy(dst, pkt)
	_, _, _ = procSendPacket.Call(w.session, dstPtr)
	return len(pkt), nil
}

func (w *windowsTUN) Close() error {
	w.closeOnce.Do(func() {
		TeardownWindowsRoutes(w.name)
		w.closed.Store(true)
		// Acquire exclusive lock so all in-flight Receive/Send calls finish before EndSession.
		w.sessionMu.Lock()
		defer w.sessionMu.Unlock()
		if w.session != 0 {
			_, _, _ = procEndSession.Call(w.session)
			w.session = 0
		}
		if w.adapter != 0 {
			_, _, _ = procCloseAdapter.Call(w.adapter)
			w.adapter = 0
		}
	})
	return nil
}

// ConfigureInterface configures IPv4 address, MTU, and optional split-default routes via netsh.
// Requires Administrator privileges on Windows.
func ConfigureInterface(name, cidr string, mtu int, autoRoute bool) error {
	return ConfigureInterfaceWithOptions(RouteOptions{
		Name:      name,
		CIDR:      cidr,
		MTU:       mtu,
		AutoRoute: autoRoute,
	})
}

// OpenTUNWithOptions opens a Windows Wintun adapter (Linux-only options ignored).
func OpenTUNWithOptions(opts TUNOptions) (PacketDevice, error) {
	return OpenTUN(opts.Name, opts.MTU)
}

// ConfigureInterfaceWithOptions configures a Windows Wintun adapter with optional
// dual-stack IPv4/IPv6 addressing and split-default routes, tracking cleanups.
func ConfigureInterfaceWithOptions(opts RouteOptions) error {
	cmds, cleanups, err := buildWindowsRouteCommands(opts)
	if err != nil {
		return err
	}
	TeardownWindowsRoutes(opts.Name)
	for _, args := range cmds {
		cmd := exec.Command(args[0], args[1:]...)
		if out, cerr := cmd.CombinedOutput(); cerr != nil {
			// Make route configuration idempotent across reconnects (IPv4 & IPv6).
			if len(args) >= 5 && args[0] == "netsh" && args[3] == "add" && args[4] == "route" {
				setArgs := append([]string(nil), args...)
				setArgs[3] = "set"
				if out2, err2 := exec.Command(setArgs[0], setArgs[1:]...).CombinedOutput(); err2 == nil {
					continue
				} else {
					for i := len(cleanups) - 1; i >= 0; i-- {
						_ = exec.Command(cleanups[i][0], cleanups[i][1:]...).Run()
					}
					return fmt.Errorf("%v failed: %w (%s); fallback %v failed: %v (%s)", args, cerr, string(out), setArgs, err2, string(out2))
				}
			}
			for i := len(cleanups) - 1; i >= 0; i-- {
				_ = exec.Command(cleanups[i][0], cleanups[i][1:]...).Run()
			}
			return fmt.Errorf("%v failed: %w (%s)", args, cerr, string(out))
		}
	}
	if len(cleanups) > 0 {
		activeWindowsRouteCleanups.Store(opts.Name, cleanups)
	}
	return nil
}

// OpenLinuxTUN delegates to OpenTUN on Windows.
func OpenLinuxTUN(name string, mtu int) (PacketDevice, error) {
	return OpenTUN(name, mtu)
}

// ConfigureLinuxInterface delegates to ConfigureInterface on Windows.
func ConfigureLinuxInterface(name, cidr string, mtu int, autoRoute bool) error {
	return ConfigureInterface(name, cidr, mtu, autoRoute)
}
