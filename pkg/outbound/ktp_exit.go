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

// KTPExitOptions configures a client outbound dialing through a KTP Egress (/ktp-exit) node.
type KTPExitOptions struct {
	Tag   string
	Server string
	Token string
	Outer transport.OuterOptions
}

// KTPExitOutbound dials arbitrary TCP destinations through a KTP/1 Exit Node (KTP Egress)
// using ephemeral P-256 ECDH + HKDF-SHA-256 + AES-256-GCM framing over WebSocket (ws / ws+tls / ws+utls / ws+reality).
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

// OpenUDP returns an explicit error since KTP Egress currently tunnels TCP streams only.
func (o *KTPExitOutbound) OpenUDP(_ context.Context) (inbound.UDPHandler, error) {
	return nil, fmt.Errorf("ktp exit %q: UDP egress is not supported yet (TCP only)", o.opts.Tag)
}

// Dial delegates to DialTCP.
func (o *KTPExitOutbound) Dial(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	return o.DialTCP(ctx, target)
}

// DialTCP establishes an E2EE KTP/1 Egress stream to target via the configured Exit Node.
func (o *KTPExitOutbound) DialTCP(ctx context.Context, target string) (io.ReadWriteCloser, error) {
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
		return nil, fmt.Errorf("ktp exit connect %s: %w", o.opts.Server, err)
	}

	cPriv, cJWK, err := ktp.GenerateECDHKey()
	if err != nil {
		_ = wsConn.Close()
		return nil, err
	}
	if err := ktp.WriteExitJSON(wsConn, ktp.ExitMsgHello, ktp.ExitHello{
		PubKey:  cJWK,
		Target:  target,
		Network: "tcp",
	}); err != nil {
		_ = wsConn.Close()
		return nil, fmt.Errorf("ktp exit handshake write: %w", err)
	}

	var ready ktp.ExitReady
	if err := ktp.ReadExitJSON(wsConn, ktp.ExitMsgReady, &ready); err != nil {
		_ = wsConn.Close()
		return nil, fmt.Errorf("ktp exit handshake read: %w", err)
	}
	if !ready.OK {
		_ = wsConn.Close()
		return nil, fmt.Errorf("ktp exit rejected: %s", ready.Error)
	}

	aesKey, _, err := ktp.DeriveSession(cPriv, ready.PubKey)
	if err != nil {
		_ = wsConn.Close()
		return nil, fmt.Errorf("ktp exit ecdh: %w", err)
	}

	return &ktpExitConn{
		conn:   wsConn,
		aesKey: aesKey,
		txID:   ktp.NewTxID(),
		nonce:  ktp.NewCounterNonce(),
	}, nil
}

type ktpExitConn struct {
	conn   net.Conn
	aesKey []byte
	txID   string
	nonce  *ktp.CounterNonce
	seq    atomic.Uint32
	rmu    sync.Mutex
	rbuf   bytes.Buffer
	wmu    sync.Mutex
}

func (c *ktpExitConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if c.rbuf.Len() > 0 {
		return c.rbuf.Read(p)
	}
	plain, err := ktp.ReadExitDataFrame(c.conn, c.aesKey)
	if err != nil {
		return 0, err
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
		seq := c.seq.Add(1)
		if err := ktp.WriteExitDataFrame(c.conn, c.aesKey, c.txID, seq, c.nonce, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *ktpExitConn) Close() error {
	_ = c.conn.SetWriteDeadline(time.Now().Add(time.Second))
	return c.conn.Close()
}
