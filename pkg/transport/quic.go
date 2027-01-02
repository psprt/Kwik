package transport

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psprt/kwik/pkg/kpp"
	"github.com/quic-go/quic-go"
)

// QUICOptions configures a KPP/1-over-QUIC/H3 client connection.
type QUICOptions struct {
	ServerName string
	ALPN       []string
	Insecure   bool
	Timeout    time.Duration
}

// QUICStream adapts a quic.Stream to io.ReadWriteCloser.
type QUICStream struct {
	quic.Stream
}

func (s *QUICStream) Close() error {
	s.CancelRead(0)
	return s.Stream.Close()
}

// QUICConn wraps a quic.Stream as a minimal net.Conn for running kpp.ClientHandshake/ServerHandshake.
type QUICConn struct {
	quic.Stream
	local  net.Addr
	remote net.Addr
}

func (c *QUICConn) LocalAddr() net.Addr  { return c.local }
func (c *QUICConn) RemoteAddr() net.Addr { return c.remote }

// QUICSession runs KPP/1 over QUIC/H3 with native independent bidirectional TCP streams
// (eliminating head-of-line blocking) and native RFC 9221 QUIC Datagrams for Full-Cone UDP.
type QUICSession struct {
	conn   quic.Connection
	nextID atomic.Uint32

	mu       sync.Mutex
	udpChans map[uint32]chan kpp.UDPPacket
	closed   bool
	closeCh  chan struct{}
	once     sync.Once

	OnOpenTCP func(targetAddr string, st io.ReadWriteCloser)
	OnOpenUDP func(u *QUICUDPSession)
}

// ListenPacketFunc optionally supplies protected UDP sockets (e.g. Linux SO_MARK
// or Android VpnService.protect) for outbound QUIC sessions.
var ListenPacketFunc func(ctx context.Context, network, address string) (net.PacketConn, error)

func DialQUICSession(ctx context.Context, addr string, psk []byte, opts QUICOptions) (*QUICSession, error) {
	serverName := opts.ServerName
	if serverName == "" {
		if h, _, err := net.SplitHostPort(addr); err == nil {
			serverName = h
		}
	}
	alpn := opts.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 2500 * time.Millisecond
	}
	dCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tlsCfg := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: opts.Insecure,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         alpn,
	}
	qCfg := &quic.Config{
		EnableDatagrams: true,
		KeepAlivePeriod: 15 * time.Second,
		MaxIdleTimeout:  60 * time.Second,
	}
	var qConn quic.Connection
	var err error
	if ListenPacketFunc != nil {
		udpAddr, rerr := net.ResolveUDPAddr("udp", addr)
		if rerr != nil {
			return nil, rerr
		}
		netName := "udp6"
		if udpAddr.IP.To4() != nil {
			netName = "udp4"
		}
		pc, lerr := ListenPacketFunc(dCtx, netName, ":0")
		if lerr != nil {
			return nil, lerr
		}
		tr := &quic.Transport{Conn: pc}
		qConn, err = tr.Dial(dCtx, udpAddr, tlsCfg, qCfg)
		if err != nil {
			_ = tr.Close()
			_ = pc.Close()
			return nil, err
		}
		context.AfterFunc(qConn.Context(), func() {
			_ = tr.Close()
			_ = pc.Close()
		})
	} else {
		qConn, err = quic.DialAddr(dCtx, addr, tlsCfg, qCfg)
		if err != nil {
			return nil, err
		}
	}
	ctrl, err := qConn.OpenStreamSync(dCtx)
	if err != nil {
		_ = qConn.CloseWithError(1, "ctrl stream failed")
		return nil, err
	}
	// Run KPP/1 mutual PSK handshake on control stream 0
	qc := &QUICConn{Stream: ctrl, local: qConn.LocalAddr(), remote: qConn.RemoteAddr()}
	if _, err := kpp.ClientHandshake(qc, psk); err != nil {
		_ = qConn.CloseWithError(2, "kpp auth failed")
		return nil, err
	}
	_ = ctrl.Close()

	qs := &QUICSession{
		conn:     qConn,
		udpChans: make(map[uint32]chan kpp.UDPPacket),
		closeCh:  make(chan struct{}),
	}
	qs.nextID.Store(1)
	go qs.datagramLoop()
	return qs, nil
}

// ListenQUIC starts a QUIC/H3 listener on the given UDP address.
func ListenQUIC(addr string, cert tls.Certificate, alpn []string) (*quic.Listener, error) {
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   alpn,
	}
	qCfg := &quic.Config{
		EnableDatagrams: true,
		KeepAlivePeriod: 15 * time.Second,
		MaxIdleTimeout:  60 * time.Second,
	}
	return quic.ListenAddr(addr, tlsCfg, qCfg)
}

// AcceptQUICSession authenticates an incoming QUIC connection via KPP/1 control stream 0.
func AcceptQUICSession(ctx context.Context, qConn quic.Connection, psk []byte, replay *kpp.ReplayCache) (*QUICSession, error) {
	aCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ctrl, err := qConn.AcceptStream(aCtx)
	if err != nil {
		return nil, err
	}
	qc := &QUICConn{Stream: ctrl, local: qConn.LocalAddr(), remote: qConn.RemoteAddr()}
	_, keys, err := kpp.ServerHandshake(qc, psk, replay)
	_ = ctrl.Close()
	if err != nil || keys == nil {
		// Close quietly with standard HTTP/3 H3_NO_ERROR (0x100) and empty reason
		// to avoid exposing a non-standard KPP error fingerprint to active probers.
		_ = qConn.CloseWithError(quic.ApplicationErrorCode(0x100), "")
		if err == nil {
			err = errors.New("kpp quic auth failed")
		}
		return nil, err
	}
	qs := &QUICSession{
		conn:     qConn,
		udpChans: make(map[uint32]chan kpp.UDPPacket),
		closeCh:  make(chan struct{}),
	}
	qs.nextID.Store(2)
	return qs, nil
}

// Serve runs the server accept loop for native QUIC TCP streams and RFC 9221 UDP datagrams.
func (qs *QUICSession) Serve() {
	go qs.datagramLoop()
	for {
		st, err := qs.conn.AcceptStream(context.Background())
		if err != nil {
			_ = qs.Close()
			return
		}
		go qs.handleIncomingStream(st)
	}
}

func (qs *QUICSession) handleIncomingStream(st quic.Stream) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(st, lenBuf[:]); err != nil {
		_ = st.Close()
		return
	}
	aLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if aLen <= 0 || aLen > 512 {
		_ = st.Close()
		return
	}
	addrBytes := make([]byte, aLen)
	if _, err := io.ReadFull(st, addrBytes); err != nil {
		_ = st.Close()
		return
	}
	target, _, err := kpp.DecodeAddr(addrBytes)
	if err != nil {
		_ = st.Close()
		return
	}
	if qs.OnOpenTCP != nil {
		qs.OnOpenTCP(target, &QUICStream{Stream: st})
	} else {
		_ = st.Close()
	}
}

func (qs *QUICSession) OpenTCP(targetAddr string) (io.ReadWriteCloser, error) {
	addrBytes, err := kpp.EncodeAddr(targetAddr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := qs.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	hdr := make([]byte, 2+len(addrBytes))
	binary.BigEndian.PutUint16(hdr[0:2], uint16(len(addrBytes)))
	copy(hdr[2:], addrBytes)
	if _, err := st.Write(hdr); err != nil {
		_ = st.Close()
		return nil, err
	}
	return &QUICStream{Stream: st}, nil
}

func (qs *QUICSession) OpenUDP() (*QUICUDPSession, error) {
	id := qs.nextID.Add(2) - 2
	ch := make(chan kpp.UDPPacket, 64)
	qs.mu.Lock()
	if qs.closed {
		qs.mu.Unlock()
		return nil, io.ErrClosedPipe
	}
	qs.udpChans[id] = ch
	qs.mu.Unlock()
	return &QUICUDPSession{qs: qs, id: id, ch: ch}, nil
}

func (qs *QUICSession) datagramLoop() {
	for {
		raw, err := qs.conn.ReceiveDatagram(context.Background())
		if err != nil {
			_ = qs.Close()
			return
		}
		if len(raw) < 8 {
			continue
		}
		id := binary.BigEndian.Uint32(raw[0:4])
		addr, data, err := kpp.DecodeAddr(raw[4:])
		if err != nil {
			continue
		}
		qs.mu.Lock()
		ch, exists := qs.udpChans[id]
		spawn := false
		if !exists && !qs.closed {
			ch = make(chan kpp.UDPPacket, 64)
			qs.udpChans[id] = ch
			spawn = qs.OnOpenUDP != nil
		}
		if ch != nil {
			cp := make([]byte, len(data))
			copy(cp, data)
			select {
			case ch <- kpp.UDPPacket{Addr: addr, Data: cp}:
			default:
			}
		}
		qs.mu.Unlock()
		if spawn {
			go qs.OnOpenUDP(&QUICUDPSession{qs: qs, id: id, ch: ch})
		}
	}
}

func (qs *QUICSession) Done() <-chan struct{} {
	return qs.closeCh
}

func (qs *QUICSession) Close() error {
	var err error
	qs.once.Do(func() {
		qs.mu.Lock()
		qs.closed = true
		for _, ch := range qs.udpChans {
			close(ch)
		}
		qs.udpChans = make(map[uint32]chan kpp.UDPPacket)
		qs.mu.Unlock()
		close(qs.closeCh)
		err = qs.conn.CloseWithError(0, "closed")
	})
	return err
}

// QUICUDPSession relays Full-Cone UDP datagrams using native RFC 9221 QUIC Datagrams.
type QUICUDPSession struct {
	qs     *QUICSession
	id     uint32
	ch     chan kpp.UDPPacket
	closed atomic.Bool
}

func (u *QUICUDPSession) SendTo(addr string, data []byte) error {
	if u.closed.Load() {
		return io.ErrClosedPipe
	}
	addrBytes, err := kpp.EncodeAddr(addr)
	if err != nil {
		return err
	}
	pkt := make([]byte, 4+len(addrBytes)+len(data))
	binary.BigEndian.PutUint32(pkt[0:4], u.id)
	copy(pkt[4:4+len(addrBytes)], addrBytes)
	copy(pkt[4+len(addrBytes):], data)
	return u.qs.conn.SendDatagram(pkt)
}

func (u *QUICUDPSession) RecvFrom() (kpp.UDPPacket, error) {
	pkt, ok := <-u.ch
	if !ok {
		return kpp.UDPPacket{}, io.EOF
	}
	return pkt, nil
}

func (u *QUICUDPSession) Close() error {
	if u.closed.Swap(true) {
		return nil
	}
	u.qs.mu.Lock()
	if ch, ok := u.qs.udpChans[u.id]; ok {
		delete(u.qs.udpChans, u.id)
		close(ch)
	}
	u.qs.mu.Unlock()
	return nil
}
