package outbound

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"sync"

	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/transport"
)

const (
	trojanCmdConnect = 0x01
	trojanCmdUDP     = 0x03
)

// TrojanOptions configures a Trojan outbound (TCP + UDP over TLS/uTLS/REALITY/WS/ShadowTLS).
type TrojanOptions struct {
	Tag      string
	Server   string
	Password string
	Outer    transport.OuterOptions
}

// TrojanOutbound implements the Trojan wire protocol (SHA224 hex password + CRLF + cmd + SOCKS5 addr + CRLF).
type TrojanOutbound struct {
	opts    TrojanOptions
	passHex [56]byte
}

func NewTrojanOutbound(opts TrojanOptions) (*TrojanOutbound, error) {
	if opts.Server == "" {
		return nil, errors.New("trojan: server is required")
	}
	if opts.Password == "" {
		return nil, errors.New("trojan: password is required")
	}
	if opts.Outer.Transport == "" {
		if opts.Outer.RealityPub != "" {
			opts.Outer.Transport = "reality"
		} else {
			opts.Outer.Transport = "tls"
		}
	}
	sum := sha256.Sum224([]byte(opts.Password))
	var passHex [56]byte
	hex.Encode(passHex[:], sum[:])
	return &TrojanOutbound{opts: opts, passHex: passHex}, nil
}

func (tr *TrojanOutbound) Tag() string  { return tr.opts.Tag }
func (tr *TrojanOutbound) Close() error { return nil }

func (tr *TrojanOutbound) DialTCP(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	addrBytes, err := EncodeSocksAddr(target)
	if err != nil {
		return nil, err
	}
	conn, err := transport.DialOuterStream(ctx, tr.opts.Server, tr.opts.Outer)
	if err != nil {
		return nil, err
	}
	var hdr bytes.Buffer
	hdr.Write(tr.passHex[:])
	hdr.WriteString("\r\n")
	hdr.WriteByte(trojanCmdConnect)
	hdr.Write(addrBytes)
	hdr.WriteString("\r\n")
	if _, err := conn.Write(hdr.Bytes()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

type trojanUDP struct {
	mu   sync.Mutex
	conn net.Conn
	tr   *TrojanOutbound
}

func (tr *TrojanOutbound) OpenUDP(ctx context.Context) (inbound.UDPHandler, error) {
	conn, err := transport.DialOuterStream(ctx, tr.opts.Server, tr.opts.Outer)
	if err != nil {
		return nil, err
	}
	addrBytes, _ := EncodeSocksAddr("0.0.0.0:0")
	var hdr bytes.Buffer
	hdr.Write(tr.passHex[:])
	hdr.WriteString("\r\n")
	hdr.WriteByte(trojanCmdUDP)
	hdr.Write(addrBytes)
	hdr.WriteString("\r\n")
	if _, err := conn.Write(hdr.Bytes()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &trojanUDP{conn: conn, tr: tr}, nil
}

func (u *trojanUDP) SendTo(addr string, data []byte) error {
	addrBytes, err := EncodeSocksAddr(addr)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	buf.Write(addrBytes)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(data)))
	buf.Write(lb[:])
	buf.WriteString("\r\n")
	buf.Write(data)
	u.mu.Lock()
	_, err = u.conn.Write(buf.Bytes())
	u.mu.Unlock()
	return err
}

func (u *trojanUDP) RecvFrom() (string, []byte, error) {
	addr, err := ReadSocksAddr(u.conn)
	if err != nil {
		return "", nil, err
	}
	var meta [4]byte // len(2) + CRLF(2)
	if _, err := io.ReadFull(u.conn, meta[:]); err != nil {
		return "", nil, err
	}
	ln := int(binary.BigEndian.Uint16(meta[:2]))
	buf := make([]byte, ln)
	if _, err := io.ReadFull(u.conn, buf); err != nil {
		return "", nil, err
	}
	return addr, buf, nil
}

func (u *trojanUDP) Close() error { return u.conn.Close() }
