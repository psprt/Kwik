package tun

import (
	"errors"
	"io"
	"sync"
)

// PacketDevice abstracts an L3 TUN interface (real /dev/net/tun or in-memory PipeDevice).
type PacketDevice interface {
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) (int, error)
	MTU() int
	Name() string
	Close() error
}

// TUNOptions configures cross-platform TUN creation.
type TUNOptions struct {
	Name    string
	MTU     int
	VNetHdr bool // Linux opt-in IFF_VNET_HDR (GSO/GRO framing); ignored elsewhere
}

// RouteOptions configures cross-platform TUN addressing and policy routing.
type RouteOptions struct {
	Name         string
	CIDR         string
	CIDR6        string   // Optional IPv6 TUN address CIDR (e.g. "fdfe:dcba:9876::1/126")
	MTU          int
	AutoRoute    bool
	RoutingMark  uint32   // Linux SO_MARK bypass mark
	RouteTable   int      // Linux policy-routing table ID
	ExcludeCIDRs []string // CIDRs excluded from auto_route
}

// PipeDevice is an in-memory bidirectional L3 packet device for unprivileged testing.
type PipeDevice struct {
	name   string
	mtu    int
	inCh   chan []byte
	outCh  chan []byte
	done   chan struct{}
	once   sync.Once
	peer   *PipeDevice
}

// NewPipePair creates a connected pair of in-memory L3 packet devices.
func NewPipePair(mtu int) (*PipeDevice, *PipeDevice) {
	if mtu <= 0 {
		mtu = 1500
	}
	ab := make(chan []byte, 256)
	ba := make(chan []byte, 256)
	doneA := make(chan struct{})
	doneB := make(chan struct{})
	a := &PipeDevice{name: "pipeA", mtu: mtu, inCh: ba, outCh: ab, done: doneA}
	b := &PipeDevice{name: "pipeB", mtu: mtu, inCh: ab, outCh: ba, done: doneB}
	a.peer = b
	b.peer = a
	return a, b
}

func (d *PipeDevice) Name() string { return d.name }
func (d *PipeDevice) MTU() int     { return d.mtu }

func (d *PipeDevice) ReadPacket(buf []byte) (int, error) {
	select {
	case <-d.done:
		return 0, io.EOF
	case pkt, ok := <-d.inCh:
		if !ok {
			return 0, io.EOF
		}
		if len(pkt) > len(buf) {
			return copy(buf, pkt), nil
		}
		return copy(buf, pkt), nil
	}
}

func (d *PipeDevice) WritePacket(pkt []byte) (int, error) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case <-d.done:
		return 0, errors.New("tun pipe closed")
	case <-d.peer.done:
		return 0, io.EOF
	case d.outCh <- cp:
		return len(pkt), nil
	}
}

func (d *PipeDevice) Close() error {
	d.once.Do(func() {
		close(d.done)
	})
	return nil
}
