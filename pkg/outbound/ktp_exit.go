package outbound

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/ktp"
	"github.com/psprt/kwik/pkg/transport"
)

// KTPExitOptions configures a client outbound dialing through a KTP Egress (/ktp-exit)
// or KTP Shell (/ktp-ssh) endpoint.
type KTPExitOptions struct {
	Tag          string
	Server       string
	Token        string
	EnableDirect bool
	Outer        transport.OuterOptions
}

// KTPExitOutbound dials TCP streams and Full-Cone UDP associations through a KTP/1 Exit Node
// using ephemeral P-256 ECDH + HKDF-SHA-256 + cached AES-256-GCM framing over WebSocket
// (ws / ws+tls / ws+utls / ws+reality).
type KTPExitOutbound struct {
	opts KTPExitOptions
}

// NewKTPExitOutbound constructs a KTPExitOutbound.
func NewKTPExitOutbound(opts KTPExitOptions) (*KTPExitOutbound, error) {
	if strings.TrimSpace(opts.Server) == "" {
		return nil, fmt.Errorf("outbound %q (ktp): server is required", opts.Tag)
	}
	if opts.Outer.Transport == "" {
		opts.Outer.Transport = "ws+tls"
	} else if !strings.HasPrefix(strings.ToLower(opts.Outer.Transport), "ws") {
		opts.Outer.Transport = "ws+" + strings.ToLower(opts.Outer.Transport)
	}
	if opts.Outer.WSPath == "" {
		opts.Outer.WSPath = ktp.ExitPath
	}
	return &KTPExitOutbound{opts: opts}, nil
}

var _ Outbound = (*KTPExitOutbound)(nil)

// Tag returns the outbound tag.
func (o *KTPExitOutbound) Tag() string { return o.opts.Tag }

// Close implements Outbound (per-stream connections close independently).
func (o *KTPExitOutbound) Close() error { return nil }

func (o *KTPExitOutbound) dialHandshake(ctx context.Context, target, network string) (net.Conn, *ktp.SessionCipher, *ktp.SessionCipher, *ktp.DirectChannel, error) {
	outer := o.opts.Outer
	if o.opts.Token != "" {
		sep := "?"
		if strings.Contains(outer.WSPath, "?") {
			sep = "&"
		}
		outer.WSPath = outer.WSPath + sep + "token=" + url.QueryEscape(o.opts.Token)
	}

	wsConn, err := transport.DialOuterStream(ctx, o.opts.Server, outer)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("ktp connect %s: %w", o.opts.Server, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = wsConn.SetDeadline(dl)
	} else {
		_ = wsConn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	cPriv, cJWK, err := ktp.GenerateECDHKey()
	if err != nil {
		_ = wsConn.Close()
		return nil, nil, nil, nil, err
	}
	if err := ktp.WriteExitJSON(wsConn, ktp.ExitMsgHello, ktp.ExitHello{
		PubKey:        cJWK,
		Target:        target,
		Network:       network,
		RequestDirect: o.opts.EnableDirect && network == "tcp",
		KeyMode:       "dir-v1",
	}); err != nil {
		_ = wsConn.Close()
		return nil, nil, nil, nil, fmt.Errorf("ktp handshake write: %w", err)
	}

	var ready ktp.ExitReady
	if err := ktp.ReadExitJSON(wsConn, ktp.ExitMsgReady, &ready); err != nil {
		_ = wsConn.Close()
		return nil, nil, nil, nil, fmt.Errorf("ktp handshake read: %w", err)
	}
	if !ready.OK {
		_ = wsConn.Close()
		return nil, nil, nil, nil, fmt.Errorf("ktp rejected: %s", ready.Error)
	}

	var txCipher, rxCipher *ktp.SessionCipher
	if ready.KeyMode == "dir-v1" {
		c2sKey, s2cKey, _, derr := ktp.DeriveDirectionalSession(cPriv, ready.PubKey, o.opts.Token)
		if derr != nil {
			_ = wsConn.Close()
			return nil, nil, nil, nil, fmt.Errorf("ktp ecdh: %w", derr)
		}
		txCipher, err = ktp.NewSessionCipher(c2sKey)
		if err != nil {
			_ = wsConn.Close()
			return nil, nil, nil, nil, err
		}
		rxCipher, err = ktp.NewSessionCipher(s2cKey)
		if err != nil {
			_ = wsConn.Close()
			return nil, nil, nil, nil, err
		}
	} else {
		aesKey, _, derr := ktp.DeriveSession(cPriv, ready.PubKey)
		if derr != nil {
			_ = wsConn.Close()
			return nil, nil, nil, nil, fmt.Errorf("ktp ecdh: %w", derr)
		}
		sc, serr := ktp.NewSessionCipher(aesKey)
		if serr != nil {
			_ = wsConn.Close()
			return nil, nil, nil, nil, serr
		}
		txCipher, rxCipher = sc, sc
	}
	_ = wsConn.SetDeadline(time.Time{})

	var dc *ktp.DirectChannel
	if o.opts.EnableDirect && network == "tcp" && ready.DirectUDP != "" && ready.SessionID != "" {
		if cand, derr := ktp.NewDirectChannel(":0", ready.SessionID, txCipher); derr == nil {
			if perr := cand.ProbeClient(ready.DirectUDP, 600*time.Millisecond); perr == nil {
				dc = cand
			} else {
				_ = cand.Close()
			}
		}
	}
	return wsConn, txCipher, rxCipher, dc, nil
}

// Dial delegates to DialTCP.
func (o *KTPExitOutbound) Dial(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	return o.DialTCP(ctx, target)
}

// DialTCP establishes an E2EE KTP/1 Egress TCP stream to target via the configured Exit Node.
func (o *KTPExitOutbound) DialTCP(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	wsConn, txSC, rxSC, dc, err := o.dialHandshake(ctx, target, "tcp")
	if err != nil {
		return nil, err
	}
	return &ktpExitConn{
		conn:   wsConn,
		txSC:   txSC,
		rxSC:   rxSC,
		direct: dc,
		txID:   ktp.NewTxID(),
		nonce:  ktp.NewCounterNonce(),
	}, nil
}

// OpenUDP establishes an E2EE KTP/1 Egress UDP-over-WS association (UoT).
func (o *KTPExitOutbound) OpenUDP(ctx context.Context) (inbound.UDPHandler, error) {
	wsConn, txSC, rxSC, _, err := o.dialHandshake(ctx, "", "udp")
	if err != nil {
		return nil, err
	}
	return &ktpExitUDP{
		conn:  wsConn,
		txSC:  txSC,
		rxSC:  rxSC,
		txID:  ktp.NewTxID(),
		nonce: ktp.NewCounterNonce(),
	}, nil
}

// DialNamedSSH connects to a named SSH/TCP target exposed by /ktp-ssh (KTP Shell).
func DialNamedSSH(ctx context.Context, opts KTPExitOptions, targetName string) (io.ReadWriteCloser, error) {
	opts.Outer.WSPath = ktp.SSHPath
	ob, err := NewKTPExitOutbound(opts)
	if err != nil {
		return nil, err
	}
	return ob.DialTCP(ctx, targetName)
}

type ktpExitConn struct {
	conn   net.Conn
	txSC   *ktp.SessionCipher
	rxSC   *ktp.SessionCipher
	direct *ktp.DirectChannel
	txID   string
	nonce  *ktp.CounterNonce
	seq    atomic.Uint32
	rmu    sync.Mutex
	rbuf   bytes.Buffer
	wmu    sync.Mutex
}

// IsDirect reports whether this connection upgraded to KTP Direct UDP.
func (c *ktpExitConn) IsDirect() bool { return c.direct != nil }

func (c *ktpExitConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if c.rbuf.Len() > 0 {
		return c.rbuf.Read(p)
	}
	var (
		plain []byte
		err   error
	)
	if c.direct != nil {
		plain, err = c.direct.RecvData(5 * time.Minute)
		if err != nil {
			return 0, err
		}
	} else {
		plain, err = ktp.ReadExitDataFrameCipher(c.conn, c.rxSC)
		if err != nil {
			return 0, err
		}
	}
	if len(plain) == 0 {
		return 0, nil
	}
	c.rbuf.Write(plain)
	return c.rbuf.Read(p)
}

func (c *ktpExitConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	const maxChunk = 32 * 1024
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunk {
			chunk = chunk[:maxChunk]
		}
		if c.direct != nil {
			udpChunk := chunk
			if len(udpChunk) > 1200 {
				udpChunk = udpChunk[:1200]
			}
			if err := c.direct.SendData(udpChunk); err != nil {
				return total, err
			}
			total += len(udpChunk)
			p = p[len(udpChunk):]
			continue
		}
		seq := c.seq.Add(1)
		if err := ktp.WriteExitDataFrameCipher(c.conn, c.txSC, c.txID, seq, c.nonce, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *ktpExitConn) Close() error {
	if c.direct != nil {
		_ = c.direct.Close()
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(time.Second))
	return c.conn.Close()
}

type ktpExitUDP struct {
	conn  net.Conn
	txSC  *ktp.SessionCipher
	rxSC  *ktp.SessionCipher
	txID  string
	nonce *ktp.CounterNonce
	seq   atomic.Uint32
	wmu   sync.Mutex
	rmu   sync.Mutex
}

func (u *ktpExitUDP) SendTo(addr string, data []byte) error {
	u.wmu.Lock()
	defer u.wmu.Unlock()
	pkt := ktp.EncodeExitUDP(addr, data)
	seq := u.seq.Add(1)
	return ktp.WriteExitDataFrameCipher(u.conn, u.txSC, u.txID, seq, u.nonce, pkt)
}

func (u *ktpExitUDP) RecvFrom() (string, []byte, error) {
	u.rmu.Lock()
	defer u.rmu.Unlock()
	plain, err := ktp.ReadExitDataFrameCipher(u.conn, u.rxSC)
	if err != nil {
		return "", nil, err
	}
	return ktp.DecodeExitUDP(plain)
}

func (u *ktpExitUDP) Close() error {
	_ = u.conn.SetWriteDeadline(time.Now().Add(time.Second))
	return u.conn.Close()
}
