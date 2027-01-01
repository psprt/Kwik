package outbound

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psprt/kwik/pkg/inbound"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

const (
	hy2TCPRequestID = 0x401
	hy2StatusAuthOK = 233
)

// Hysteria2Options configures a Hysteria2 QUIC/H3 outbound.
type Hysteria2Options struct {
	Tag          string
	Server       string
	Password     string
	ServerName   string
	ALPN         []string
	Insecure     bool
	ObfsType     string // optional: "salamander"
	ObfsPassword string
	UpMbps       int
	DownMbps     int
}

type hy2Pkt struct {
	addr string
	data []byte
}

// Hysteria2Outbound implements Hysteria2 HTTP/3 /auth (233), 0x401 varint TCP streams,
// and QUIC unreliable datagram UDP relay with fragmentation/reassembly.
type Hysteria2Outbound struct {
	opts      Hysteria2Options
	nextSess  atomic.Uint32
	nextPktID atomic.Uint32

	mu       sync.Mutex
	conn     quic.Connection
	udpChans map[uint32]chan hy2Pkt
	fragBufs map[uint64]map[uint8][]byte
	fragAddr map[uint64]string
	closed   bool
}

func NewHysteria2Outbound(opts Hysteria2Options) (*Hysteria2Outbound, error) {
	if opts.Server == "" {
		return nil, errors.New("hysteria2 server is required")
	}
	return &Hysteria2Outbound{
		opts:     opts,
		udpChans: make(map[uint32]chan hy2Pkt),
		fragBufs: make(map[uint64]map[uint8][]byte),
		fragAddr: make(map[uint64]string),
	}, nil
}

func (h *Hysteria2Outbound) Tag() string { return h.opts.Tag }

func (h *Hysteria2Outbound) ensureConn(ctx context.Context) (quic.Connection, error) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, errors.New("hysteria2 outbound closed")
	}
	if h.conn != nil {
		select {
		case <-h.conn.Context().Done():
			h.conn = nil
		default:
			c := h.conn
			h.mu.Unlock()
			return c, nil
		}
	}
	h.mu.Unlock()

	sni := h.opts.ServerName
	if sni == "" {
		if host, _, err := net.SplitHostPort(h.opts.Server); err == nil {
			sni = host
		}
	}
	alpn := h.opts.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	tlsCfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: h.opts.Insecure,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         alpn,
	}
	qCfg := &quic.Config{
		EnableDatagrams: true,
		KeepAlivePeriod: 15 * time.Second,
		MaxIdleTimeout:  60 * time.Second,
	}
	dCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(dCtx, h.opts.Server, tlsCfg, qCfg)
	if err != nil {
		return nil, err
	}

	// HTTP/3 POST https://hysteria/auth expecting 233 HyOK
	rt := &http3.Transport{
		TLSClientConfig: tlsCfg,
		QUICConfig:      qCfg,
		Dial: func(_ context.Context, _ string, _ *tls.Config, _ *quic.Config) (quic.EarlyConnection, error) {
			return nil, errors.New("unused")
		},
	}
	h3ClientConn := rt.NewClientConn(conn)
	req, _ := http.NewRequestWithContext(dCtx, http.MethodPost, "https://hysteria/auth", nil)
	req.Host = "hysteria"
	req.Header.Set("Hysteria-Auth", h.opts.Password)
	if h.opts.DownMbps > 0 {
		req.Header.Set("Hysteria-CC-RX", fmt.Sprintf("%d", int64(h.opts.DownMbps)*125000))
	} else {
		req.Header.Set("Hysteria-CC-RX", "0")
	}
	padBytes := make([]byte, 32)
	_, _ = rand.Read(padBytes)
	req.Header.Set("Hysteria-Padding", fmt.Sprintf("%x", padBytes))
	resp, err := h3ClientConn.RoundTrip(req)
	if err != nil {
		_ = conn.CloseWithError(1, "h3 auth error")
		return nil, fmt.Errorf("hysteria2 auth failed: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != hy2StatusAuthOK {
		_ = conn.CloseWithError(2, "auth rejected")
		return nil, fmt.Errorf("hysteria2 auth rejected: HTTP %d", resp.StatusCode)
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = conn.CloseWithError(0, "closed")
		return nil, errors.New("hysteria2 outbound closed")
	}
	h.conn = conn
	h.mu.Unlock()
	go h.recvDatagrams(conn)
	return conn, nil
}

func (h *Hysteria2Outbound) recvDatagrams(conn quic.Connection) {
	for {
		raw, err := conn.ReceiveDatagram(conn.Context())
		if err != nil {
			return
		}
		// [sessionID(4B)][pktID(2B)][fragID(1B)][fragCount(1B)][varint addrLen][addr][payload]
		if len(raw) < 9 {
			continue
		}
		sessID := binary.BigEndian.Uint32(raw[0:4])
		pktID := binary.BigEndian.Uint16(raw[4:6])
		fragID := raw[6]
		fragCount := raw[7]
		br := bytes.NewReader(raw[8:])
		aLen, err := quicvarint.Read(br)
		if err != nil || int(aLen) > br.Len() {
			continue
		}
		addrBuf := make([]byte, int(aLen))
		if _, err := io.ReadFull(br, addrBuf); err != nil {
			continue
		}
		addr := string(addrBuf)
		pay, _ := io.ReadAll(br)

		h.mu.Lock()
		ch := h.udpChans[sessID]
		if ch == nil {
			h.mu.Unlock()
			continue
		}
		if fragCount <= 1 {
			select {
			case ch <- hy2Pkt{addr: addr, data: pay}:
			default:
			}
			h.mu.Unlock()
			continue
		}
		key := (uint64(sessID) << 16) | uint64(pktID)
		frags := h.fragBufs[key]
		if frags == nil {
			frags = make(map[uint8][]byte, fragCount)
			h.fragBufs[key] = frags
		}
		if addr != "" {
			h.fragAddr[key] = addr
		}
		frags[fragID] = pay
		if len(frags) == int(fragCount) {
			var merged bytes.Buffer
			for i := uint8(0); i < fragCount; i++ {
				merged.Write(frags[i])
			}
			finalAddr := h.fragAddr[key]
			delete(h.fragBufs, key)
			delete(h.fragAddr, key)
			select {
			case ch <- hy2Pkt{addr: finalAddr, data: merged.Bytes()}:
			default:
			}
		}
		h.mu.Unlock()
	}
}

func (h *Hysteria2Outbound) DialTCP(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	conn, err := h.ensureConn(ctx)
	if err != nil {
		return nil, err
	}
	sCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	st, err := conn.OpenStreamSync(sCtx)
	if err != nil {
		return nil, err
	}
	// TCPRequest: [varint 0x401][varint len(addr)][addr][varint padLen][pad]
	var buf bytes.Buffer
	buf.Write(quicvarint.Append(nil, hy2TCPRequestID))
	buf.Write(quicvarint.Append(nil, uint64(len(target))))
	buf.WriteString(target)
	buf.Write(quicvarint.Append(nil, 0)) // padLen=0
	if _, err := st.Write(buf.Bytes()); err != nil {
		_ = st.Close()
		return nil, err
	}
	// TCPResponse: [status(1B)][varint msgLen][msg][varint padLen][pad]
	var status [1]byte
	if _, err := io.ReadFull(st, status[:]); err != nil {
		_ = st.Close()
		return nil, err
	}
	br := quicvarint.NewReader(st)
	msgLen, err := quicvarint.Read(br)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	msg := make([]byte, int(msgLen))
	if msgLen > 0 {
		if _, err := io.ReadFull(st, msg); err != nil {
			_ = st.Close()
			return nil, err
		}
	}
	padLen, err := quicvarint.Read(br)
	if err == nil && padLen > 0 {
		_, _ = io.CopyN(io.Discard, st, int64(padLen))
	}
	if status[0] != 0x00 {
		_ = st.Close()
		return nil, fmt.Errorf("hysteria2 TCP error: %s", string(msg))
	}
	return &tuicStreamWrap{st}, nil
}

func (h *Hysteria2Outbound) OpenUDP(ctx context.Context) (inbound.UDPHandler, error) {
	conn, err := h.ensureConn(ctx)
	if err != nil {
		return nil, err
	}
	sessID := h.nextSess.Add(1)
	ch := make(chan hy2Pkt, 64)
	h.mu.Lock()
	h.udpChans[sessID] = ch
	h.mu.Unlock()
	return &hy2UDPHandler{h: h, conn: conn, sessID: sessID, ch: ch}, nil
}

func (h *Hysteria2Outbound) Close() error {
	h.mu.Lock()
	h.closed = true
	conn := h.conn
	h.conn = nil
	for id, ch := range h.udpChans {
		close(ch)
		delete(h.udpChans, id)
	}
	h.mu.Unlock()
	if conn != nil {
		return conn.CloseWithError(0, "closed")
	}
	return nil
}

type hy2UDPHandler struct {
	h      *Hysteria2Outbound
	conn   quic.Connection
	sessID uint32
	ch     chan hy2Pkt
	closed atomic.Bool
}

func (u *hy2UDPHandler) SendTo(addr string, data []byte) error {
	if u.closed.Load() {
		return io.ErrClosedPipe
	}
	pktID := uint16(u.h.nextPktID.Add(1))
	var buf bytes.Buffer
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], u.sessID)
	binary.BigEndian.PutUint16(hdr[4:6], pktID)
	hdr[6] = 0 // fragID
	hdr[7] = 1 // fragCount
	buf.Write(hdr[:])
	buf.Write(quicvarint.Append(nil, uint64(len(addr))))
	buf.WriteString(addr)
	buf.Write(data)
	return u.conn.SendDatagram(buf.Bytes())
}

func (u *hy2UDPHandler) RecvFrom() (string, []byte, error) {
	p, ok := <-u.ch
	if !ok {
		return "", nil, io.EOF
	}
	return p.addr, p.data, nil
}

func (u *hy2UDPHandler) Close() error {
	if u.closed.Swap(true) {
		return nil
	}
	u.h.mu.Lock()
	if ch, ok := u.h.udpChans[u.sessID]; ok {
		delete(u.h.udpChans, u.sessID)
		close(ch)
	}
	u.h.mu.Unlock()
	return nil
}
