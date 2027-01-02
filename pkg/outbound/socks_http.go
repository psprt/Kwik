package outbound

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"

	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/transport"
)

// SOCKS5Options configures a SOCKS5 outbound (RFC 1928 + RFC 1929 auth + UDP ASSOCIATE).
type SOCKS5Options struct {
	Tag      string
	Server   string
	Username string
	Password string
	Outer    transport.OuterOptions
}

type SOCKS5Outbound struct {
	opts SOCKS5Options
}

func NewSOCKS5Outbound(opts SOCKS5Options) (*SOCKS5Outbound, error) {
	if opts.Server == "" {
		return nil, errors.New("socks5: server is required")
	}
	if opts.Outer.Transport == "" {
		opts.Outer.Transport = "tcp"
	}
	return &SOCKS5Outbound{opts: opts}, nil
}

func (s *SOCKS5Outbound) Tag() string  { return s.opts.Tag }
func (s *SOCKS5Outbound) Close() error { return nil }

func (s *SOCKS5Outbound) handshake(ctx context.Context) (net.Conn, error) {
	c, err := transport.DialOuterStream(ctx, s.opts.Server, s.opts.Outer)
	if err != nil {
		return nil, err
	}
	if s.opts.Username != "" {
		if _, err := c.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
			_ = c.Close()
			return nil, err
		}
	} else {
		if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	var sel [2]byte
	if _, err := io.ReadFull(c, sel[:]); err != nil {
		_ = c.Close()
		return nil, err
	}
	if sel[0] != 0x05 {
		_ = c.Close()
		return nil, fmt.Errorf("socks5: bad version %d", sel[0])
	}
	if sel[1] == 0x02 {
		msg := make([]byte, 0, 3+len(s.opts.Username)+len(s.opts.Password))
		msg = append(msg, 0x01, byte(len(s.opts.Username)))
		msg = append(msg, s.opts.Username...)
		msg = append(msg, byte(len(s.opts.Password)))
		msg = append(msg, s.opts.Password...)
		if _, err := c.Write(msg); err != nil {
			_ = c.Close()
			return nil, err
		}
		var ar [2]byte
		if _, err := io.ReadFull(c, ar[:]); err != nil {
			_ = c.Close()
			return nil, err
		}
		if ar[1] != 0x00 {
			_ = c.Close()
			return nil, errors.New("socks5: auth rejected")
		}
	} else if sel[1] != 0x00 {
		_ = c.Close()
		return nil, fmt.Errorf("socks5: unsupported auth method %d", sel[1])
	}
	return c, nil
}

func (s *SOCKS5Outbound) DialTCP(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	c, err := s.handshake(ctx)
	if err != nil {
		return nil, err
	}
	addrBytes, err := EncodeSocksAddr(target)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	req := append([]byte{0x05, 0x01, 0x00}, addrBytes...)
	if _, err := c.Write(req); err != nil {
		_ = c.Close()
		return nil, err
	}
	var hdr [3]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		_ = c.Close()
		return nil, err
	}
	if hdr[1] != 0x00 {
		_ = c.Close()
		return nil, fmt.Errorf("socks5: connect rejected code=%d", hdr[1])
	}
	if _, err := ReadSocksAddr(c); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

type socks5UDP struct {
	ctrl  net.Conn
	udp   net.PacketConn
	relay *net.UDPAddr
	mu    sync.Mutex
}

func (s *SOCKS5Outbound) OpenUDP(ctx context.Context) (inbound.UDPHandler, error) {
	ctrl, err := s.handshake(ctx)
	if err != nil {
		return nil, err
	}
	req := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if _, err := ctrl.Write(req); err != nil {
		_ = ctrl.Close()
		return nil, err
	}
	var hdr [3]byte
	if _, err := io.ReadFull(ctrl, hdr[:]); err != nil {
		_ = ctrl.Close()
		return nil, err
	}
	if hdr[1] != 0x00 {
		_ = ctrl.Close()
		return nil, fmt.Errorf("socks5: udp associate failed code=%d", hdr[1])
	}
	relayStr, err := ReadSocksAddr(ctrl)
	if err != nil {
		_ = ctrl.Close()
		return nil, err
	}
	relayAddr, err := net.ResolveUDPAddr("udp", relayStr)
	if err != nil {
		_ = ctrl.Close()
		return nil, err
	}
	pc, err := ListenConfig().ListenPacket(ctx, "udp", ":0")
	if err != nil {
		_ = ctrl.Close()
		return nil, err
	}
	return &socks5UDP{ctrl: ctrl, udp: pc, relay: relayAddr}, nil
}

func (u *socks5UDP) SendTo(addr string, data []byte) error {
	ab, err := EncodeSocksAddr(addr)
	if err != nil {
		return err
	}
	pkt := make([]byte, 3+len(ab)+len(data))
	copy(pkt[3:], ab)
	copy(pkt[3+len(ab):], data)
	_, err = u.udp.WriteTo(pkt, u.relay)
	return err
}

func (u *socks5UDP) RecvFrom() (string, []byte, error) {
	buf := make([]byte, 65535)
	n, _, err := u.udp.ReadFrom(buf)
	if err != nil {
		return "", nil, err
	}
	if n < 4 {
		return "", nil, errors.New("socks5: short udp packet")
	}
	addr, rest, err := DecodeSocksAddr(buf[3:n])
	if err != nil {
		return "", nil, err
	}
	out := make([]byte, len(rest))
	copy(out, rest)
	return addr, out, nil
}

func (u *socks5UDP) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	_ = u.udp.Close()
	return u.ctrl.Close()
}

// HTTPOptions configures an HTTP/HTTPS CONNECT proxy outbound.
type HTTPOptions struct {
	Tag      string
	Server   string
	Username string
	Password string
	Outer    transport.OuterOptions
}

type HTTPOutbound struct {
	opts HTTPOptions
}

func NewHTTPOutbound(opts HTTPOptions) (*HTTPOutbound, error) {
	if opts.Server == "" {
		return nil, errors.New("http outbound: server is required")
	}
	if opts.Outer.Transport == "" {
		opts.Outer.Transport = "tcp"
	}
	return &HTTPOutbound{opts: opts}, nil
}

func (h *HTTPOutbound) Tag() string  { return h.opts.Tag }
func (h *HTTPOutbound) Close() error { return nil }

func (h *HTTPOutbound) DialTCP(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	c, err := transport.DialOuterStream(ctx, h.opts.Server, h.opts.Outer)
	if err != nil {
		return nil, err
	}
	reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if h.opts.Username != "" || h.opts.Password != "" {
		tok := base64.StdEncoding.EncodeToString([]byte(h.opts.Username + ":" + h.opts.Password))
		reqStr += "Proxy-Authorization: Basic " + tok + "\r\n"
	}
	reqStr += "\r\n"
	if _, err := io.WriteString(c, reqStr); err != nil {
		_ = c.Close()
		return nil, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = c.Close()
		return nil, fmt.Errorf("http outbound CONNECT failed: %s", resp.Status)
	}
	if br.Buffered() > 0 {
		return &bufferedNetConn{Conn: c, br: br}, nil
	}
	return c, nil
}

func (h *HTTPOutbound) OpenUDP(context.Context) (inbound.UDPHandler, error) {
	return nil, errors.New("http outbound does not support UDP")
}

type bufferedNetConn struct {
	net.Conn
	br *bufio.Reader
}

func (b *bufferedNetConn) Read(p []byte) (int, error) { return b.br.Read(p) }

// ensure binary is referenced consistently across outbound package helpers
var _ = binary.BigEndian
