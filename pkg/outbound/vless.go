package outbound

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/transport"
)

const (
	vlessVersion = 0x00
	vlessCmdTCP  = 0x01
	vlessCmdUDP  = 0x02

	vlessAddrIPv4   = 0x01
	vlessAddrDomain = 0x02
	vlessAddrIPv6   = 0x03
)

// VLESSOptions configures a VLESS v0 outbound (TCP/UDP, optional xtls-rprx-vision flow).
type VLESSOptions struct {
	Tag            string
	Server         string
	UUID           string
	Flow           string
	PacketEncoding string
	Outer          transport.OuterOptions
}

// VLESSOutbound implements pure-Go VLESS v0 over composable outer transports
// (TLS, uTLS, XTLS-REALITY, WS, ShadowTLS, TLS fragment, and detour chaining).
type VLESSOutbound struct {
	opts VLESSOptions
	uuid [16]byte
}

func NewVLESSOutbound(opts VLESSOptions) (*VLESSOutbound, error) {
	if opts.Server == "" {
		return nil, errors.New("vless: server is required")
	}
	u, err := ParseUUID(opts.UUID)
	if err != nil {
		return nil, fmt.Errorf("vless: %w", err)
	}
	if opts.Outer.Transport == "" {
		if opts.Outer.RealityPub != "" {
			opts.Outer.Transport = "reality"
		} else {
			opts.Outer.Transport = "tls"
		}
	}
	return &VLESSOutbound{opts: opts, uuid: u}, nil
}

func (v *VLESSOutbound) Tag() string  { return v.opts.Tag }
func (v *VLESSOutbound) Close() error { return nil }

func encodeVLESSAddr(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, uint16(port))
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			b.WriteByte(vlessAddrIPv4)
			b.Write(ip4)
			return b.Bytes(), nil
		}
		b.WriteByte(vlessAddrIPv6)
		b.Write(ip.To16())
		return b.Bytes(), nil
	}
	if len(host) > 255 {
		return nil, errors.New("vless: domain too long")
	}
	b.WriteByte(vlessAddrDomain)
	b.WriteByte(byte(len(host)))
	b.WriteString(host)
	return b.Bytes(), nil
}

func (v *VLESSOutbound) buildHeader(cmd byte, target string) ([]byte, error) {
	addrBytes, err := encodeVLESSAddr(target)
	if err != nil {
		return nil, err
	}
	var addons []byte
	flow := strings.TrimSpace(v.opts.Flow)
	if cmd == vlessCmdTCP && flow != "" {
		// Minimal protobuf encoding for Addons { string Flow = 1; }
		addons = make([]byte, 2+len(flow))
		addons[0] = 0x0a // field 1, wire type 2 (length-delimited)
		addons[1] = byte(len(flow))
		copy(addons[2:], flow)
	}
	var hdr bytes.Buffer
	hdr.WriteByte(vlessVersion)
	hdr.Write(v.uuid[:])
	hdr.WriteByte(byte(len(addons)))
	hdr.Write(addons)
	hdr.WriteByte(cmd)
	hdr.Write(addrBytes)
	return hdr.Bytes(), nil
}

type vlessConn struct {
	net.Conn
	rmu       sync.Mutex
	hdrRead   bool
	vision    bool
	uuid      [16]byte
	visionBuf []byte
}

func (c *vlessConn) ensureRespHeader() error {
	if c.hdrRead {
		return nil
	}
	var h [2]byte
	if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
		return err
	}
	if h[0] != vlessVersion {
		return fmt.Errorf("vless: unexpected response version %d", h[0])
	}
	if h[1] > 0 {
		if _, err := io.CopyN(io.Discard, c.Conn, int64(h[1])); err != nil {
			return err
		}
	}
	c.hdrRead = true
	return nil
}

func (c *vlessConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if err := c.ensureRespHeader(); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

func (v *VLESSOutbound) DialTCP(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	conn, err := transport.DialOuterStream(ctx, v.opts.Server, v.opts.Outer)
	if err != nil {
		return nil, err
	}
	hdr, err := v.buildHeader(vlessCmdTCP, target)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(hdr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &vlessConn{
		Conn:   conn,
		vision: strings.EqualFold(v.opts.Flow, "xtls-rprx-vision"),
		uuid:   v.uuid,
	}, nil
}

type vlessUDP struct {
	mu     sync.Mutex
	conn   net.Conn
	target string
	v      *VLESSOutbound
}

func (v *VLESSOutbound) OpenUDP(ctx context.Context) (inbound.UDPHandler, error) {
	return &vlessUDP{v: v}, nil
}

func (u *vlessUDP) SendTo(addr string, data []byte) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.conn == nil {
		c, err := transport.DialOuterStream(context.Background(), u.v.opts.Server, u.v.opts.Outer)
		if err != nil {
			return err
		}
		hdr, err := u.v.buildHeader(vlessCmdUDP, addr)
		if err != nil {
			_ = c.Close()
			return err
		}
		if _, err := c.Write(hdr); err != nil {
			_ = c.Close()
			return err
		}
		u.conn = &vlessConn{Conn: c, uuid: u.v.uuid}
		u.target = addr
	}
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(data)))
	pkt := make([]byte, 2+len(data))
	copy(pkt[:2], lb[:])
	copy(pkt[2:], data)
	_, err := u.conn.Write(pkt)
	return err
}

func (u *vlessUDP) RecvFrom() (string, []byte, error) {
	u.mu.Lock()
	c := u.conn
	tgt := u.target
	u.mu.Unlock()
	if c == nil {
		return "", nil, io.EOF
	}
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return "", nil, err
	}
	buf := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, buf); err != nil {
		return "", nil, err
	}
	return tgt, buf, nil
}

func (u *vlessUDP) Close() error {
	u.mu.Lock()
	c := u.conn
	u.conn = nil
	u.mu.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}
