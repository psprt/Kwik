package outbound

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psprt/kwik/pkg/inbound"
	"github.com/quic-go/quic-go"
)

const (
	tuicVersion       = 0x05
	tuicCmdAuth       = 0x00
	tuicCmdConnect    = 0x01
	tuicCmdPacket     = 0x02
	tuicCmdDissociate = 0x03
	tuicCmdHeartbeat  = 0x04

	tuicAddrNone = 0xff
	tuicAddrFQDN = 0x00
	tuicAddrIPv4 = 0x01
	tuicAddrIPv6 = 0x02
)

// TUICOptions configures a TUIC v5 outbound.
type TUICOptions struct {
	Tag               string
	Server            string
	UUID              string
	Password          string
	ServerName        string
	ALPN              []string
	Insecure          bool
	UDPRelayMode      string // "native" (default, QUIC datagrams) or "quic" (uni-streams)
	ZeroRTTHandshake  bool
	CongestionControl string // "bbr" | "cubic" | "new_reno"
	HeartbeatSec      int
}

func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	clean := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(clean) != 32 {
		return out, fmt.Errorf("invalid UUID %q", s)
	}
	b, err := hex.DecodeString(clean)
	if err != nil {
		return out, fmt.Errorf("invalid UUID hex %q: %w", s, err)
	}
	copy(out[:], b)
	return out, nil
}

// EncodeTUICAddr encodes host:port into TUIC v5 Address format.
func EncodeTUICAddr(addr string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out := make([]byte, 1+4+2)
			out[0] = tuicAddrIPv4
			copy(out[1:5], ip4)
			binary.BigEndian.PutUint16(out[5:7], uint16(port))
			return out, nil
		}
		out := make([]byte, 1+16+2)
		out[0] = tuicAddrIPv6
		copy(out[1:17], ip.To16())
		binary.BigEndian.PutUint16(out[17:19], uint16(port))
		return out, nil
	}
	if len(host) > 255 {
		return nil, errors.New("TUIC FQDN exceeds 255 bytes")
	}
	out := make([]byte, 1+1+len(host)+2)
	out[0] = tuicAddrFQDN
	out[1] = byte(len(host))
	copy(out[2:2+len(host)], host)
	binary.BigEndian.PutUint16(out[2+len(host):], uint16(port))
	return out, nil
}

// DecodeTUICAddr decodes a TUIC v5 Address and returns (host:port, rest, err).
func DecodeTUICAddr(b []byte) (string, []byte, error) {
	if len(b) < 1 {
		return "", nil, io.ErrUnexpectedEOF
	}
	switch b[0] {
	case tuicAddrNone:
		return "", b[1:], nil
	case tuicAddrFQDN:
		if len(b) < 2 {
			return "", nil, io.ErrUnexpectedEOF
		}
		l := int(b[1])
		if len(b) < 2+l+2 {
			return "", nil, io.ErrUnexpectedEOF
		}
		port := binary.BigEndian.Uint16(b[2+l : 4+l])
		return net.JoinHostPort(string(b[2:2+l]), strconv.Itoa(int(port))), b[4+l:], nil
	case tuicAddrIPv4:
		if len(b) < 7 {
			return "", nil, io.ErrUnexpectedEOF
		}
		port := binary.BigEndian.Uint16(b[5:7])
		return net.JoinHostPort(net.IP(b[1:5]).String(), strconv.Itoa(int(port))), b[7:], nil
	case tuicAddrIPv6:
		if len(b) < 19 {
			return "", nil, io.ErrUnexpectedEOF
		}
		port := binary.BigEndian.Uint16(b[17:19])
		return net.JoinHostPort(net.IP(b[1:17]).String(), strconv.Itoa(int(port))), b[19:], nil
	default:
		return "", nil, fmt.Errorf("unknown TUIC address type 0x%02x", b[0])
	}
}

type tuicPkt struct {
	addr string
	data []byte
}

// TUICOutbound implements TUIC v5 wire protocol over QUIC with ExportKeyingMaterial auth.
type TUICOutbound struct {
	opts      TUICOptions
	uuid      [16]byte
	nextAssoc atomic.Uint32
	nextPktID atomic.Uint32

	mu       sync.Mutex
	conn     quic.Connection
	udpChans map[uint16]chan tuicPkt
	fragBufs map[uint32]map[uint8][]byte
	fragAddr map[uint32]string
	stopHB   chan struct{}
	closed   bool
}

func NewTUICOutbound(opts TUICOptions) (*TUICOutbound, error) {
	u, err := ParseUUID(opts.UUID)
	if err != nil {
		return nil, err
	}
	if opts.UDPRelayMode == "" {
		opts.UDPRelayMode = "native"
	}
	opts.UDPRelayMode = strings.ToLower(opts.UDPRelayMode)
	if opts.UDPRelayMode != "native" && opts.UDPRelayMode != "quic" {
		return nil, fmt.Errorf("invalid tuic udp_relay_mode %q", opts.UDPRelayMode)
	}
	return &TUICOutbound{
		opts:     opts,
		uuid:     u,
		udpChans: make(map[uint16]chan tuicPkt),
		fragBufs: make(map[uint32]map[uint8][]byte),
		fragAddr: make(map[uint32]string),
	}, nil
}

func (t *TUICOutbound) Tag() string { return t.opts.Tag }

func (t *TUICOutbound) ensureConn(ctx context.Context) (quic.Connection, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, errors.New("tuic outbound closed")
	}
	if t.conn != nil {
		select {
		case <-t.conn.Context().Done():
			t.conn = nil
		default:
			c := t.conn
			t.mu.Unlock()
			return c, nil
		}
	}
	t.mu.Unlock()

	sni := t.opts.ServerName
	if sni == "" {
		if h, _, err := net.SplitHostPort(t.opts.Server); err == nil {
			sni = h
		}
	}
	alpn := t.opts.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	tlsCfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: t.opts.Insecure,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         alpn,
	}
	hbPeriod := 15 * time.Second
	if t.opts.HeartbeatSec > 0 {
		hbPeriod = time.Duration(t.opts.HeartbeatSec) * time.Second
	}
	qCfg := &quic.Config{
		EnableDatagrams: true,
		KeepAlivePeriod: hbPeriod,
		MaxIdleTimeout:  60 * time.Second,
	}
	dCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var conn quic.Connection
	var err error
	if t.opts.ZeroRTTHandshake {
		conn, err = quic.DialAddrEarly(dCtx, t.opts.Server, tlsCfg, qCfg)
	} else {
		conn, err = quic.DialAddr(dCtx, t.opts.Server, tlsCfg, qCfg)
	}
	if err != nil {
		return nil, err
	}

	// Authenticate using RFC 5705 TLS Keying Material Exporter:
	// label = string(uuid[16]), context = []byte(password), len = 32
	tlsState := conn.ConnectionState().TLS
	token, err := tlsState.ExportKeyingMaterial(string(t.uuid[:]), []byte(t.opts.Password), 32)
	if err != nil {
		_ = conn.CloseWithError(1, "ekm failed")
		return nil, err
	}
	authStream, err := conn.OpenUniStreamSync(dCtx)
	if err != nil {
		_ = conn.CloseWithError(1, "auth stream failed")
		return nil, err
	}
	var authPkt [2 + 16 + 32]byte
	authPkt[0] = tuicVersion
	authPkt[1] = tuicCmdAuth
	copy(authPkt[2:18], t.uuid[:])
	copy(authPkt[18:50], token)
	if _, err := authStream.Write(authPkt[:]); err != nil {
		_ = authStream.Close()
		_ = conn.CloseWithError(1, "auth write failed")
		return nil, err
	}
	_ = authStream.Close()

	stopHB := make(chan struct{})
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		_ = conn.CloseWithError(0, "closed")
		return nil, errors.New("tuic outbound closed")
	}
	t.conn = conn
	t.stopHB = stopHB
	t.mu.Unlock()

	go t.recvDatagrams(conn)
	go t.recvUniStreams(conn)
	go t.heartbeatLoop(conn, stopHB)
	return conn, nil
}

func (t *TUICOutbound) heartbeatLoop(conn quic.Connection, stop <-chan struct{}) {
	tk := time.NewTicker(15 * time.Second)
	defer tk.Stop()
	hb := []byte{tuicVersion, tuicCmdHeartbeat}
	for {
		select {
		case <-stop:
			return
		case <-conn.Context().Done():
			return
		case <-tk.C:
			_ = conn.SendDatagram(hb)
		}
	}
}

func (t *TUICOutbound) handlePacketFrame(raw []byte) {
	// [VER(1)][TYPE=0x02(1)][ASSOC_ID(2)][PKT_ID(2)][FRAG_TOTAL(1)][FRAG_ID(1)][SIZE(2)][ADDR][PAYLOAD]
	if len(raw) < 10 || raw[0] != tuicVersion || raw[1] != tuicCmdPacket {
		return
	}
	assocID := binary.BigEndian.Uint16(raw[2:4])
	pktID := binary.BigEndian.Uint16(raw[4:6])
	fragTotal := raw[6]
	fragID := raw[7]
	size := int(binary.BigEndian.Uint16(raw[8:10]))
	addr, rest, err := DecodeTUICAddr(raw[10:])
	if err != nil || len(rest) < size {
		return
	}
	payload := rest[:size]

	t.mu.Lock()
	ch := t.udpChans[assocID]
	if ch == nil {
		t.mu.Unlock()
		return
	}
	if fragTotal <= 1 {
		cp := make([]byte, len(payload))
		copy(cp, payload)
		select {
		case ch <- tuicPkt{addr: addr, data: cp}:
		default:
		}
		t.mu.Unlock()
		return
	}
	key := (uint32(assocID) << 16) | uint32(pktID)
	frags := t.fragBufs[key]
	if frags == nil {
		frags = make(map[uint8][]byte, fragTotal)
		t.fragBufs[key] = frags
	}
	if addr != "" {
		t.fragAddr[key] = addr
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	frags[fragID] = cp
	if len(frags) == int(fragTotal) {
		var merged bytes.Buffer
		for i := uint8(0); i < fragTotal; i++ {
			merged.Write(frags[i])
		}
		finalAddr := t.fragAddr[key]
		delete(t.fragBufs, key)
		delete(t.fragAddr, key)
		select {
		case ch <- tuicPkt{addr: finalAddr, data: merged.Bytes()}:
		default:
		}
	}
	t.mu.Unlock()
}

func (t *TUICOutbound) recvDatagrams(conn quic.Connection) {
	for {
		raw, err := conn.ReceiveDatagram(conn.Context())
		if err != nil {
			return
		}
		t.handlePacketFrame(raw)
	}
}

func (t *TUICOutbound) recvUniStreams(conn quic.Connection) {
	for {
		st, err := conn.AcceptUniStream(conn.Context())
		if err != nil {
			return
		}
		go func(s quic.ReceiveStream) {
			data, err := io.ReadAll(io.LimitReader(s, 65536))
			if err != nil {
				return
			}
			t.handlePacketFrame(data)
		}(st)
	}
}

func (t *TUICOutbound) DialTCP(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	addrBytes, err := EncodeTUICAddr(target)
	if err != nil {
		return nil, err
	}
	conn, err := t.ensureConn(ctx)
	if err != nil {
		return nil, err
	}
	sCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	st, err := conn.OpenStreamSync(sCtx)
	if err != nil {
		return nil, err
	}
	hdr := make([]byte, 2+len(addrBytes))
	hdr[0] = tuicVersion
	hdr[1] = tuicCmdConnect
	copy(hdr[2:], addrBytes)
	if _, err := st.Write(hdr); err != nil {
		_ = st.Close()
		return nil, err
	}
	return &tuicStreamWrap{st}, nil
}

type tuicStreamWrap struct{ quic.Stream }

func (w *tuicStreamWrap) Close() error {
	w.CancelRead(0)
	return w.Stream.Close()
}

func (t *TUICOutbound) OpenUDP(ctx context.Context) (inbound.UDPHandler, error) {
	conn, err := t.ensureConn(ctx)
	if err != nil {
		return nil, err
	}
	assocID := uint16(t.nextAssoc.Add(1))
	ch := make(chan tuicPkt, 64)
	t.mu.Lock()
	t.udpChans[assocID] = ch
	t.mu.Unlock()
	return &tuicUDPHandler{t: t, conn: conn, assocID: assocID, ch: ch}, nil
}

func (t *TUICOutbound) Close() error {
	t.mu.Lock()
	t.closed = true
	if t.stopHB != nil {
		close(t.stopHB)
		t.stopHB = nil
	}
	conn := t.conn
	t.conn = nil
	for id, ch := range t.udpChans {
		close(ch)
		delete(t.udpChans, id)
	}
	t.mu.Unlock()
	if conn != nil {
		return conn.CloseWithError(0, "closed")
	}
	return nil
}

type tuicUDPHandler struct {
	t       *TUICOutbound
	conn    quic.Connection
	assocID uint16
	ch      chan tuicPkt
	closed  atomic.Bool
}

func (u *tuicUDPHandler) SendTo(addr string, data []byte) error {
	if u.closed.Load() {
		return io.ErrClosedPipe
	}
	addrBytes, err := EncodeTUICAddr(addr)
	if err != nil {
		return err
	}
	pktID := uint16(u.t.nextPktID.Add(1))
	pkt := make([]byte, 10+len(addrBytes)+len(data))
	pkt[0] = tuicVersion
	pkt[1] = tuicCmdPacket
	binary.BigEndian.PutUint16(pkt[2:4], u.assocID)
	binary.BigEndian.PutUint16(pkt[4:6], pktID)
	pkt[6] = 1 // FRAG_TOTAL
	pkt[7] = 0 // FRAG_ID
	binary.BigEndian.PutUint16(pkt[8:10], uint16(len(data)))
	copy(pkt[10:], addrBytes)
	copy(pkt[10+len(addrBytes):], data)

	if u.t.opts.UDPRelayMode == "quic" {
		st, err := u.conn.OpenUniStreamSync(context.Background())
		if err != nil {
			return err
		}
		_, err = st.Write(pkt)
		_ = st.Close()
		return err
	}
	return u.conn.SendDatagram(pkt)
}

func (u *tuicUDPHandler) RecvFrom() (string, []byte, error) {
	p, ok := <-u.ch
	if !ok {
		return "", nil, io.EOF
	}
	return p.addr, p.data, nil
}

func (u *tuicUDPHandler) Close() error {
	if u.closed.Swap(true) {
		return nil
	}
	var dis [4]byte
	dis[0] = tuicVersion
	dis[1] = tuicCmdDissociate
	binary.BigEndian.PutUint16(dis[2:4], u.assocID)
	if st, err := u.conn.OpenUniStreamSync(context.Background()); err == nil {
		_, _ = st.Write(dis[:])
		_ = st.Close()
	}
	u.t.mu.Lock()
	if ch, ok := u.t.udpChans[u.assocID]; ok {
		delete(u.t.udpChans, u.assocID)
		close(ch)
	}
	u.t.mu.Unlock()
	return nil
}
