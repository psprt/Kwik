package outbound

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/transport"
)

const (
	anyCmdWaste               = 0
	anyCmdSYN                 = 1
	anyCmdPSH                 = 2
	anyCmdFIN                 = 3
	anyCmdSettings            = 4
	anyCmdAlert               = 5
	anyCmdUpdatePaddingScheme = 6
	anyCmdSYNACK              = 7
	anyCmdHeartRequest        = 8
	anyCmdHeartResponse       = 9
	anyCmdServerSettings      = 10
)

// DefaultAnyTLSPaddingScheme matches the reference anytls-go padding profile.
const DefaultAnyTLSPaddingScheme = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000"

const anyTLSUoTMagic = "sp.v2.udp-over-tcp.arpa:0"

// AnyTLSOptions configures an AnyTLS v2 outbound composable over TLS, uTLS, or XTLS REALITY.
type AnyTLSOptions struct {
	Tag                string
	Server             string
	Password           string
	PaddingScheme      string
	MinIdleSession     int
	IdleSessionCheck   int
	IdleSessionTimeout int
	Outer              transport.OuterOptions
}

type anyPaddingScheme struct {
	raw   string
	md5   string
	stop  int
	rules map[int][]string
}

func parseAnyPaddingScheme(raw string) *anyPaddingScheme {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = DefaultAnyTLSPaddingScheme
	}
	sum := md5.Sum([]byte(raw))
	ps := &anyPaddingScheme{
		raw:   raw,
		md5:   hex.EncodeToString(sum[:]),
		stop:  8,
		rules: make(map[int][]string),
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(kv[1])
		if k == "stop" {
			if n, err := strconv.Atoi(v); err == nil {
				ps.stop = n
			}
			continue
		}
		if idx, err := strconv.Atoi(k); err == nil {
			ps.rules[idx] = strings.Split(v, ",")
		}
	}
	return ps
}

func randRange(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(hi-lo+1)))
	if err != nil {
		return lo
	}
	return lo + int(n.Int64())
}

func (ps *anyPaddingScheme) firstPadLen() int {
	if parts, ok := ps.rules[0]; ok && len(parts) > 0 {
		p := strings.TrimSpace(parts[0])
		if ab := strings.SplitN(p, "-", 2); len(ab) == 2 {
			lo, _ := strconv.Atoi(ab[0])
			hi, _ := strconv.Atoi(ab[1])
			if hi >= lo && hi >= 0 {
				return randRange(lo, hi)
			}
		}
	}
	return 30
}

func (ps *anyPaddingScheme) packetRanges(pktIdx int) []string {
	return ps.rules[pktIdx]
}

// AnyTLSOutbound implements AnyTLS v2 multiplexed sessions with dynamic padding & session reuse.
type AnyTLSOutbound struct {
	opts      AnyTLSOptions
	passHash  [32]byte
	schemeMu  sync.RWMutex
	scheme    *anyPaddingScheme
	mu        sync.Mutex
	sessions  []*anySession
	closed    bool
}

func NewAnyTLSOutbound(opts AnyTLSOptions) (*AnyTLSOutbound, error) {
	if opts.Password == "" {
		return nil, errors.New("anytls password is required")
	}
	if opts.Outer.Transport == "" {
		if opts.Outer.RealityPub != "" {
			opts.Outer.Transport = "reality"
		} else {
			opts.Outer.Transport = "tls"
		}
	}
	a := &AnyTLSOutbound{
		opts:     opts,
		passHash: sha256.Sum256([]byte(opts.Password)),
		scheme:   parseAnyPaddingScheme(opts.PaddingScheme),
	}
	if opts.MinIdleSession > 0 {
		go a.warmIdlePool()
	}
	return a, nil
}

func (a *AnyTLSOutbound) warmIdlePool() {
	check := time.Duration(a.opts.IdleSessionCheck) * time.Second
	if check <= 0 {
		check = 30 * time.Second
	}
	ticker := time.NewTicker(check)
	defer ticker.Stop()
	for range ticker.C {
		a.mu.Lock()
		if a.closed {
			a.mu.Unlock()
			return
		}
		alive := 0
		for i := len(a.sessions) - 1; i >= 0; i-- {
			if a.sessions[i].isClosed() {
				a.sessions = append(a.sessions[:i], a.sessions[i+1:]...)
			} else {
				alive++
			}
		}
		need := a.opts.MinIdleSession - alive
		a.mu.Unlock()
		for i := 0; i < need; i++ {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			_, _ = a.getOrDialSession(ctx)
			cancel()
		}
	}
}

func (a *AnyTLSOutbound) Tag() string { return a.opts.Tag }

func (a *AnyTLSOutbound) Close() error {
	a.mu.Lock()
	a.closed = true
	list := a.sessions
	a.sessions = nil
	a.mu.Unlock()
	for _, s := range list {
		_ = s.Close()
	}
	return nil
}

func (a *AnyTLSOutbound) getScheme() *anyPaddingScheme {
	a.schemeMu.RLock()
	defer a.schemeMu.RUnlock()
	return a.scheme
}

func (a *AnyTLSOutbound) setScheme(raw string) {
	a.schemeMu.Lock()
	a.scheme = parseAnyPaddingScheme(raw)
	a.schemeMu.Unlock()
}

func (a *AnyTLSOutbound) getOrDialSession(ctx context.Context) (*anySession, error) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return nil, errors.New("anytls outbound closed")
	}
	for i := len(a.sessions) - 1; i >= 0; i-- {
		if a.sessions[i].isClosed() {
			a.sessions = append(a.sessions[:i], a.sessions[i+1:]...)
			continue
		}
		s := a.sessions[i]
		a.mu.Unlock()
		return s, nil
	}
	a.mu.Unlock()

	conn, err := transport.DialOuterStream(ctx, a.opts.Server, a.opts.Outer)
	if err != nil {
		return nil, err
	}
	ps := a.getScheme()
	padLen := ps.firstPadLen()
	auth := make([]byte, 32+2+padLen)
	copy(auth[:32], a.passHash[:])
	binary.BigEndian.PutUint16(auth[32:34], uint16(padLen))
	if padLen > 0 {
		_, _ = rand.Read(auth[34:])
	}

	s := &anySession{
		owner:   a,
		conn:    conn,
		scheme:  ps,
		streams: make(map[uint32]*anyStream),
		done:    make(chan struct{}),
	}
	// Buffer initial auth + cmdSettings(4) so pkt 0/1 match reference wire format
	var initBuf bytes.Buffer
	initBuf.Write(auth)
	settingsPayload := fmt.Sprintf("v=2\nclient=kwik/0.3\npadding-md5=%s\n", ps.md5)
	writeAnyFrame(&initBuf, anyCmdSettings, 0, []byte(settingsPayload))
	s.pktIdx = 1
	s.initBuf = initBuf.Bytes()
	s.buffering = true

	go s.readLoop()

	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		_ = s.Close()
		return nil, errors.New("anytls outbound closed")
	}
	a.sessions = append(a.sessions, s)
	a.mu.Unlock()
	return s, nil
}

func (a *AnyTLSOutbound) DialTCP(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	addrBytes, err := EncodeSocksAddr(target)
	if err != nil {
		return nil, err
	}
	s, err := a.getOrDialSession(ctx)
	if err != nil {
		return nil, err
	}
	st, err := s.openStream()
	if err != nil {
		_ = s.Close()
		// Retry once on a fresh session
		s, err = a.getOrDialSession(ctx)
		if err != nil {
			return nil, err
		}
		st, err = s.openStream()
		if err != nil {
			return nil, err
		}
	}
	// Exact anytls-go order: cmdSYN(1) carries dataLen=0, then SocksAddr is written in first cmdPSH(2)!
	if _, err := st.Write(addrBytes); err != nil {
		_ = st.Close()
		return nil, err
	}
	return st, nil
}

func (a *AnyTLSOutbound) OpenUDP(ctx context.Context) (inbound.UDPHandler, error) {
	// AnyTLS UDP-over-TCP v2 tunnel target
	st, err := a.DialTCP(ctx, anyTLSUoTMagic)
	if err != nil {
		return nil, err
	}
	return &anyUoTUDP{st: st}, nil
}

func writeAnyFrame(w io.Writer, cmd byte, sid uint32, data []byte) error {
	var hdr [7]byte
	hdr[0] = cmd
	binary.BigEndian.PutUint32(hdr[1:5], sid)
	binary.BigEndian.PutUint16(hdr[5:7], uint16(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(data) > 0 {
		_, err := w.Write(data)
		return err
	}
	return nil
}

type anySession struct {
	owner     *AnyTLSOutbound
	conn      net.Conn
	scheme    *anyPaddingScheme
	nextSID   atomic.Uint32
	pktIdx    int
	initBuf   []byte
	buffering bool

	wmu     sync.Mutex
	mu      sync.Mutex
	streams map[uint32]*anyStream
	closed  bool
	done    chan struct{}
	once    sync.Once
}

func (s *anySession) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *anySession) writeFrame(cmd byte, sid uint32, data []byte, allowFlush bool) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()

	var buf bytes.Buffer
	if len(s.initBuf) > 0 {
		buf.Write(s.initBuf)
		s.initBuf = nil
	}
	if err := writeAnyFrame(&buf, cmd, sid, data); err != nil {
		return err
	}
	if s.buffering && !allowFlush {
		s.initBuf = buf.Bytes()
		return nil
	}
	s.buffering = false
	payload := buf.Bytes()

	// Apply padding scheme for early packets (< stop)
	if s.pktIdx < s.scheme.stop {
		s.pktIdx++
		if ranges := s.scheme.packetRanges(s.pktIdx); len(ranges) > 0 {
			for _, tok := range ranges {
				tok = strings.TrimSpace(tok)
				if tok == "c" {
					continue
				}
				if ab := strings.SplitN(tok, "-", 2); len(ab) == 2 {
					lo, _ := strconv.Atoi(ab[0])
					hi, _ := strconv.Atoi(ab[1])
					targetLen := randRange(lo, hi)
					if len(payload) < targetLen {
						pad := targetLen - len(payload)
						if pad > 7 && pad <= 65535 {
							var pbuf bytes.Buffer
							writeAnyFrame(&pbuf, anyCmdWaste, 0, make([]byte, pad-7))
							payload = append(payload, pbuf.Bytes()...)
						}
					}
					break
				}
			}
		}
	}
	_, err := s.conn.Write(payload)
	return err
}

func (s *anySession) openStream() (*anyStream, error) {
	sid := s.nextSID.Add(1)
	st := &anyStream{
		sess:  s,
		sid:   sid,
		ch:    make(chan []byte, 64),
		ackCh: make(chan error, 1),
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, io.ErrClosedPipe
	}
	s.streams[sid] = st
	s.mu.Unlock()
	// cmdSYN carries dataLen=0; flushed together with first cmdPSH(SocksAddr)
	if err := s.writeFrame(anyCmdSYN, sid, nil, false); err != nil {
		return nil, err
	}
	return st, nil
}

func (s *anySession) readLoop() {
	var hdr [7]byte
	for {
		if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
			_ = s.Close()
			return
		}
		cmd := hdr[0]
		sid := binary.BigEndian.Uint32(hdr[1:5])
		dLen := int(binary.BigEndian.Uint16(hdr[5:7]))
		var data []byte
		if dLen > 0 {
			data = make([]byte, dLen)
			if _, err := io.ReadFull(s.conn, data); err != nil {
				_ = s.Close()
				return
			}
		}
		switch cmd {
		case anyCmdWaste, anyCmdServerSettings:
			continue
		case anyCmdAlert:
			_ = s.Close()
			return
		case anyCmdUpdatePaddingScheme:
			if len(data) > 0 && s.owner != nil {
				s.owner.setScheme(string(data))
			}
		case anyCmdHeartRequest:
			_ = s.writeFrame(anyCmdHeartResponse, 0, nil, true)
		case anyCmdSYNACK:
			s.mu.Lock()
			st := s.streams[sid]
			s.mu.Unlock()
			if st != nil {
				var err error
				if len(data) > 0 {
					err = errors.New(string(data))
				}
				select {
				case st.ackCh <- err:
				default:
				}
			}
		case anyCmdPSH:
			s.mu.Lock()
			st := s.streams[sid]
			if st != nil && !st.closed {
				select {
				case st.ch <- data:
				default:
				}
			}
			s.mu.Unlock()
		case anyCmdFIN:
			s.mu.Lock()
			st := s.streams[sid]
			delete(s.streams, sid)
			if st != nil && !st.closed {
				st.closed = true
				close(st.ch)
			}
			s.mu.Unlock()
		}
	}
}

func (s *anySession) Close() error {
	var err error
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		for id, st := range s.streams {
			if !st.closed {
				st.closed = true
				close(st.ch)
			}
			delete(s.streams, id)
		}
		s.mu.Unlock()
		close(s.done)
		err = s.conn.Close()
	})
	return err
}

type anyStream struct {
	sess   *anySession
	sid    uint32
	ch     chan []byte
	ackCh  chan error
	buf    []byte
	closed bool
	rmu    sync.Mutex
	once   sync.Once
}

func (st *anyStream) Read(p []byte) (int, error) {
	st.rmu.Lock()
	defer st.rmu.Unlock()
	if len(st.buf) > 0 {
		n := copy(p, st.buf)
		st.buf = st.buf[n:]
		return n, nil
	}
	data, ok := <-st.ch
	if !ok {
		return 0, io.EOF
	}
	n := copy(p, data)
	if n < len(data) {
		st.buf = data[n:]
	}
	return n, nil
}

func (st *anyStream) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 16384 {
			chunk = p[:16384]
		}
		if err := st.sess.writeFrame(anyCmdPSH, st.sid, chunk, true); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (st *anyStream) Close() error {
	st.once.Do(func() {
		_ = st.sess.writeFrame(anyCmdFIN, st.sid, nil, true)
		st.sess.mu.Lock()
		delete(st.sess.streams, st.sid)
		if !st.closed {
			st.closed = true
			close(st.ch)
		}
		st.sess.mu.Unlock()
	})
	return nil
}

// anyUoTUDP wraps an AnyTLS TCP stream using simple UoT v2 framing: [socks5Addr][len(2B BE)][payload].
type anyUoTUDP struct {
	st  io.ReadWriteCloser
	wmu sync.Mutex
	rmu sync.Mutex
}

func (u *anyUoTUDP) SendTo(addr string, data []byte) error {
	addrBytes, err := EncodeSocksAddr(addr)
	if err != nil {
		return err
	}
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(data)))
	u.wmu.Lock()
	defer u.wmu.Unlock()
	pkt := make([]byte, len(addrBytes)+2+len(data))
	copy(pkt, addrBytes)
	copy(pkt[len(addrBytes):], lb[:])
	copy(pkt[len(addrBytes)+2:], data)
	_, err = u.st.Write(pkt)
	return err
}

func (u *anyUoTUDP) RecvFrom() (string, []byte, error) {
	u.rmu.Lock()
	defer u.rmu.Unlock()
	addr, err := ReadSocksAddr(u.st)
	if err != nil {
		return "", nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(u.st, lb[:]); err != nil {
		return "", nil, err
	}
	pay := make([]byte, int(binary.BigEndian.Uint16(lb[:])))
	if len(pay) > 0 {
		if _, err := io.ReadFull(u.st, pay); err != nil {
			return "", nil, err
		}
	}
	return addr, pay, nil
}

func (u *anyUoTUDP) Close() error {
	_ = time.Now()
	return u.st.Close()
}
