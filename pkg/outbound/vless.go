package outbound

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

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

	visionCmdPaddingContinue byte = 0x00
	visionCmdPaddingEnd      byte = 0x01
	visionCmdPaddingDirect   byte = 0x02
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
	rmu              sync.Mutex
	wmu              sync.Mutex
	hdrRead          bool
	vision           bool
	uuid             [16]byte
	visionWFirstSent bool
	visionWDirect    bool
	visionRChecked   bool
	visionRDirect    bool
	visionRHasUUID   bool
	visionBuf        []byte
	visionPadLeft    int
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

func (c *vlessConn) Write(p []byte) (int, error) {
	if !c.vision || len(p) == 0 {
		return c.Conn.Write(p)
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.visionWDirect {
		return c.Conn.Write(p)
	}

	// Determine Vision command byte:
	// - Inner TLS Application Data (record type 0x17) switches to direct copy (0x02).
	// - Initial TLS handshake/alert records stay padded (0x00), else end padding (0x01).
	cmd := visionCmdPaddingEnd
	if len(p) >= 3 && p[0] == 0x17 && p[1] == 0x03 {
		cmd = visionCmdPaddingDirect
	} else if len(p) >= 3 && p[0] == 0x16 && p[1] == 0x03 {
		cmd = visionCmdPaddingContinue
	}

	total := 0
	for off := 0; off < len(p); off += 8192 {
		end := off + 8192
		if end > len(p) {
			end = len(p)
		}
		chunk := p[off:end]
		cCmd := cmd
		if end < len(p) {
			cCmd = visionCmdPaddingContinue
		}
		padLen := 0
		if cCmd != visionCmdPaddingDirect && len(chunk) < 900 {
			var rb [2]byte
			_, _ = rand.Read(rb[:])
			padLen = 32 + int(binary.BigEndian.Uint16(rb[:])%256)
		}
		var frame bytes.Buffer
		if !c.visionWFirstSent {
			frame.Write(c.uuid[:])
			c.visionWFirstSent = true
		}
		frame.WriteByte(cCmd)
		_ = binary.Write(&frame, binary.BigEndian, uint16(len(chunk)))
		_ = binary.Write(&frame, binary.BigEndian, uint16(padLen))
		frame.Write(chunk)
		if padLen > 0 {
			pad := make([]byte, padLen)
			_, _ = rand.Read(pad)
			frame.Write(pad)
		}
		if _, err := c.Conn.Write(frame.Bytes()); err != nil {
			return total, err
		}
		total += len(chunk)
		if cCmd == visionCmdPaddingDirect {
			c.visionWDirect = true
			if end < len(p) {
				n, err := c.Conn.Write(p[end:])
				return total + n, err
			}
		}
	}
	return total, nil
}

func (c *vlessConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if err := c.ensureRespHeader(); err != nil {
		return 0, err
	}
	if !c.vision || c.visionRDirect {
		if len(c.visionBuf) > 0 {
			n := copy(p, c.visionBuf)
			c.visionBuf = c.visionBuf[n:]
			return n, nil
		}
		return c.Conn.Read(p)
	}
	if len(c.visionBuf) > 0 {
		n := copy(p, c.visionBuf)
		c.visionBuf = c.visionBuf[n:]
		return n, nil
	}
	if !c.visionRChecked {
		c.visionRChecked = true
		var prefix [21]byte
		n, err := io.ReadAtLeast(c.Conn, prefix[:], 16)
		if err != nil {
			if n > 0 {
				c.visionRDirect = true
				c.visionBuf = append(c.visionBuf[:0], prefix[:n]...)
				cn := copy(p, c.visionBuf)
				c.visionBuf = c.visionBuf[cn:]
				return cn, nil
			}
			return 0, err
		}
		if bytes.Equal(prefix[:16], c.uuid[:]) {
			if n < 21 {
				if _, err := io.ReadFull(c.Conn, prefix[n:21]); err != nil {
					return 0, err
				}
			}
			c.visionRHasUUID = true
			return c.readVisionBlock(p, prefix[16], binary.BigEndian.Uint16(prefix[17:19]), binary.BigEndian.Uint16(prefix[19:21]))
		}
		// Non-Vision server reply: gracefully fall back to direct pass-through.
		c.visionRDirect = true
		c.visionBuf = append(c.visionBuf[:0], prefix[:n]...)
		cn := copy(p, c.visionBuf)
		c.visionBuf = c.visionBuf[cn:]
		return cn, nil
	}
	// Subsequent Vision block: [cmd(1), contentLen(2), paddingLen(2)]
	var hdr [5]byte
	if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
		return 0, err
	}
	if hdr[0] > visionCmdPaddingDirect {
		return 0, fmt.Errorf("vless vision: invalid command byte 0x%02x", hdr[0])
	}
	return c.readVisionBlock(p, hdr[0], binary.BigEndian.Uint16(hdr[1:3]), binary.BigEndian.Uint16(hdr[3:5]))
}

func (c *vlessConn) readVisionBlock(p []byte, cmd byte, contentLen, padLen uint16) (int, error) {
	if contentLen > 0 {
		buf := make([]byte, contentLen)
		if _, err := io.ReadFull(c.Conn, buf); err != nil {
			return 0, err
		}
		if padLen > 0 {
			if _, err := io.CopyN(io.Discard, c.Conn, int64(padLen)); err != nil {
				return 0, err
			}
		}
		if cmd == visionCmdPaddingDirect || cmd == visionCmdPaddingEnd {
			c.visionRDirect = true
		}
		n := copy(p, buf)
		if n < len(buf) {
			c.visionBuf = buf[n:]
		}
		return n, nil
	}
	if padLen > 0 {
		if _, err := io.CopyN(io.Discard, c.Conn, int64(padLen)); err != nil {
			return 0, err
		}
	}
	if cmd == visionCmdPaddingDirect || cmd == visionCmdPaddingEnd {
		c.visionRDirect = true
		return c.Conn.Read(p)
	}
	return 0, nil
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
	if len(data) > 65535 {
		return fmt.Errorf("vless udp: payload too large (%d > 65535)", len(data))
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.conn == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c, err := transport.DialOuterStream(ctx, u.v.opts.Server, u.v.opts.Outer)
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
