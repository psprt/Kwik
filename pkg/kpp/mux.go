package kpp

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const interactiveThreshold = 1400

// UDPPacket represents a Full-Cone UDP datagram tagged with its peer/target address.
type UDPPacket struct {
	Addr string
	Data []byte
}

// MuxSession multiplexes concurrent TCP streams and Full-Cone UDP sessions
// over a single encrypted KPP/1 connection with 3-tier QoS write scheduling.
type MuxSession struct {
	conn   net.Conn
	keys   *SessionKeys
	nextID atomic.Uint32

	writeMu  sync.Mutex
	queues   [3][]*Frame // 0: Realtime, 1: Interactive, 2: Bulk
	writeSig chan struct{}

	mu         sync.Mutex
	tcpStreams map[uint32]*muxTCPStream
	udpChans   map[uint32]chan UDPPacket
	closed     bool
	closeCh    chan struct{}
	closeOnce  sync.Once

	OnOpenTCP func(streamID uint32, targetAddr string, s *MuxStream)
	OnOpenUDP func(streamID uint32, u *MuxUDPSession)
}

func NewMuxSession(conn net.Conn, keys *SessionKeys, isClient bool) *MuxSession {
	ms := &MuxSession{
		conn:       conn,
		keys:       keys,
		writeSig:   make(chan struct{}, 1),
		tcpStreams: make(map[uint32]*muxTCPStream),
		udpChans:   make(map[uint32]chan UDPPacket),
		closeCh:    make(chan struct{}),
	}
	if isClient {
		ms.nextID.Store(1) // odd IDs for client
	} else {
		ms.nextID.Store(2) // even IDs for server
	}
	return ms
}

// Start launches the QoS writer loop and encrypted frame reader loop.
func (m *MuxSession) Start() {
	go m.writeLoop()
	go m.readLoop()
}

// Done returns a channel closed when the session terminates.
func (m *MuxSession) Done() <-chan struct{} {
	return m.closeCh
}

// Close closes the session and all active streams.
func (m *MuxSession) Close() error {
	var err error
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		streams := make([]*muxTCPStream, 0, len(m.tcpStreams))
		for _, s := range m.tcpStreams {
			streams = append(streams, s)
		}
		m.tcpStreams = make(map[uint32]*muxTCPStream)
		uChans := make([]chan UDPPacket, 0, len(m.udpChans))
		for _, ch := range m.udpChans {
			uChans = append(uChans, ch)
		}
		m.udpChans = make(map[uint32]chan UDPPacket)
		for _, ch := range uChans {
			close(ch)
		}
		m.mu.Unlock()

		for _, s := range streams {
			s.closeLocal()
		}
		close(m.closeCh)
		err = m.conn.Close()
	})
	return err
}

func (m *MuxSession) allocStreamID() uint32 {
	return m.nextID.Add(2) - 2
}

// Enqueue schedules a frame into the 3-tier QoS priority queue.
func (m *MuxSession) Enqueue(f *Frame) error {
	qos := f.QoS
	if qos > QoSBulk {
		qos = QoSBulk
	}
	m.writeMu.Lock()
	select {
	case <-m.closeCh:
		m.writeMu.Unlock()
		return io.ErrClosedPipe
	default:
	}
	m.queues[qos] = append(m.queues[qos], f)
	m.writeMu.Unlock()

	select {
	case m.writeSig <- struct{}{}:
	default:
	}
	return nil
}

func (m *MuxSession) popNextFrame() *Frame {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	for tier := 0; tier < 3; tier++ {
		if len(m.queues[tier]) > 0 {
			f := m.queues[tier][0]
			m.queues[tier][0] = nil
			m.queues[tier] = m.queues[tier][1:]
			if len(m.queues[tier]) == 0 {
				m.queues[tier] = nil
			}
			return f
		}
	}
	return nil
}

func (m *MuxSession) writeLoop() {
	for {
		for {
			f := m.popNextFrame()
			if f == nil {
				break
			}
			if err := writeRecord(m.conn, m.keys.Send, f); err != nil {
				_ = m.Close()
				return
			}
		}
		select {
		case <-m.writeSig:
		case <-m.closeCh:
			return
		}
	}
}

func (m *MuxSession) readLoop() {
	for {
		f, err := readRecord(m.conn, m.keys.Recv)
		if err != nil {
			_ = m.Close()
			return
		}
		switch f.Type {
		case FrameOpenTCP:
			target, _, err := DecodeAddr(f.Payload)
			if err != nil {
				_ = m.Enqueue(&Frame{Type: FrameCloseTCP, QoS: QoSRealtime, StreamID: f.StreamID})
				continue
			}
			st := newMuxTCPStream(m, f.StreamID)
			m.mu.Lock()
			if m.closed {
				m.mu.Unlock()
				return
			}
			m.tcpStreams[f.StreamID] = st
			m.mu.Unlock()
			if m.OnOpenTCP != nil {
				go m.OnOpenTCP(f.StreamID, target, &MuxStream{s: st})
			} else {
				st.closeBoth()
			}
		case FrameDataTCP:
			m.mu.Lock()
			st := m.tcpStreams[f.StreamID]
			m.mu.Unlock()
			if st != nil {
				st.pushData(f.Payload)
			}
		case FrameCloseTCP:
			m.mu.Lock()
			st := m.tcpStreams[f.StreamID]
			delete(m.tcpStreams, f.StreamID)
			m.mu.Unlock()
			if st != nil {
				st.closeLocal()
			}
		case FrameUDPPacket:
			addr, data, err := DecodeAddr(f.Payload)
			if err != nil {
				continue
			}
			m.mu.Lock()
			ch, exists := m.udpChans[f.StreamID]
			spawn := false
			if !exists && !m.closed {
				ch = make(chan UDPPacket, 64)
				m.udpChans[f.StreamID] = ch
				spawn = m.OnOpenUDP != nil
			}
			if ch != nil {
				pktCopy := make([]byte, len(data))
				copy(pktCopy, data)
				select {
				case ch <- UDPPacket{Addr: addr, Data: pktCopy}:
				default:
					// drop oldest pressure on saturated UDP buffer
				}
			}
			m.mu.Unlock()
			if spawn {
				go m.OnOpenUDP(f.StreamID, &MuxUDPSession{m: m, id: f.StreamID, ch: ch})
			}
		case FramePing:
			_ = m.Enqueue(&Frame{Type: FramePong, QoS: QoSRealtime, Payload: f.Payload})
		case FramePong:
			// keepalive response observed
		case FrameGoAway:
			_ = m.Close()
			return
		}
	}
}

// Ping sends a realtime keepalive frame.
func (m *MuxSession) Ping() error {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(time.Now().UnixNano()))
	return m.Enqueue(&Frame{Type: FramePing, QoS: QoSRealtime, Payload: b[:]})
}

// OpenTCP opens a multiplexed TCP stream to targetAddr ("host:port").
func (m *MuxSession) OpenTCP(targetAddr string) (*MuxStream, error) {
	addrBytes, err := EncodeAddr(targetAddr)
	if err != nil {
		return nil, err
	}
	id := m.allocStreamID()
	st := newMuxTCPStream(m, id)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, io.ErrClosedPipe
	}
	m.tcpStreams[id] = st
	m.mu.Unlock()
	if err := m.Enqueue(&Frame{Type: FrameOpenTCP, QoS: QoSRealtime, StreamID: id, Payload: addrBytes}); err != nil {
		m.mu.Lock()
		delete(m.tcpStreams, id)
		m.mu.Unlock()
		return nil, err
	}
	return &MuxStream{s: st}, nil
}

// OpenUDP allocates a Full-Cone UDP relay session over the mux.
func (m *MuxSession) OpenUDP() (*MuxUDPSession, error) {
	id := m.allocStreamID()
	ch := make(chan UDPPacket, 64)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, io.ErrClosedPipe
	}
	m.udpChans[id] = ch
	m.mu.Unlock()
	return &MuxUDPSession{m: m, id: id, ch: ch}, nil
}

// MuxUDPSession represents a multiplexed Full-Cone UDP association.
type MuxUDPSession struct {
	m      *MuxSession
	id     uint32
	ch     chan UDPPacket
	closed atomic.Bool
}

func (u *MuxUDPSession) SendTo(addr string, data []byte) error {
	if u.closed.Load() {
		return io.ErrClosedPipe
	}
	addrBytes, err := EncodeAddr(addr)
	if err != nil {
		return err
	}
	payload := make([]byte, len(addrBytes)+len(data))
	copy(payload, addrBytes)
	copy(payload[len(addrBytes):], data)
	return u.m.Enqueue(&Frame{
		Type:     FrameUDPPacket,
		QoS:      QoSRealtime,
		StreamID: u.id,
		Payload:  payload,
	})
}

func (u *MuxUDPSession) RecvFrom() (UDPPacket, error) {
	pkt, ok := <-u.ch
	if !ok {
		return UDPPacket{}, io.EOF
	}
	return pkt, nil
}

func (u *MuxUDPSession) Close() error {
	if u.closed.Swap(true) {
		return nil
	}
	u.m.mu.Lock()
	ch, ok := u.m.udpChans[u.id]
	if ok {
		delete(u.m.udpChans, u.id)
		close(ch)
	}
	u.m.mu.Unlock()
	return nil
}

// muxTCPStream implements buffered full-duplex stream semantics.
type muxTCPStream struct {
	m            *MuxSession
	id           uint32
	pr           *io.PipeReader
	pw           *io.PipeWriter
	inCh         chan []byte
	closeCh      chan struct{}
	once         sync.Once
	lastWriteQoS uint8
}

func newMuxTCPStream(m *MuxSession, id uint32) *muxTCPStream {
	pr, pw := io.Pipe()
	st := &muxTCPStream{
		m:            m,
		id:           id,
		pr:           pr,
		pw:           pw,
		inCh:         make(chan []byte, 128),
		closeCh:      make(chan struct{}),
		lastWriteQoS: QoSInteractive,
	}
	go func() {
		defer pw.Close()
		for {
			select {
			case chunk, ok := <-st.inCh:
				if !ok {
					return
				}
				if _, err := pw.Write(chunk); err != nil {
					return
				}
			case <-st.closeCh:
				// drain queued chunks before closing pipe
				for {
					select {
					case chunk, ok := <-st.inCh:
						if !ok {
							return
						}
						if _, err := pw.Write(chunk); err != nil {
							return
						}
					default:
						return
					}
				}
			}
		}
	}()
	return st
}

func (st *muxTCPStream) pushData(b []byte) {
	select {
	case <-st.closeCh:
		return
	case st.inCh <- b:
	}
}

func (st *muxTCPStream) closeLocal() {
	st.once.Do(func() {
		close(st.closeCh)
		// Do NOT close st.pr here: let the drain goroutine flush all queued
		// chunks in st.inCh into pw, then defer pw.Close() delivers clean EOF.
	})
}

func (st *muxTCPStream) closeBoth() {
	st.m.mu.Lock()
	delete(st.m.tcpStreams, st.id)
	qos := st.lastWriteQoS
	st.m.mu.Unlock()
	st.closeLocal()
	_ = st.pr.Close()
	// Send CloseTCP at the stream's last data QoS (never higher) so it cannot
	// overtake queued FrameDataTCP chunks in the priority scheduler.
	_ = st.m.Enqueue(&Frame{Type: FrameCloseTCP, QoS: qos, StreamID: st.id})
}

// MuxStream wraps muxTCPStream as an io.ReadWriteCloser.
type MuxStream struct {
	s *muxTCPStream
}

func (ms *MuxStream) Read(p []byte) (int, error) {
	return ms.s.pr.Read(p)
}

func (ms *MuxStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > MaxPayloadSize {
			n = MaxPayloadSize
		}
		chunk := make([]byte, n)
		copy(chunk, p[:n])
		qos := QoSInteractive
		if n > interactiveThreshold {
			qos = QoSBulk
		}
		ms.s.m.mu.Lock()
		if qos > ms.s.lastWriteQoS {
			ms.s.lastWriteQoS = qos
		}
		ms.s.m.mu.Unlock()
		if err := ms.s.m.Enqueue(&Frame{
			Type:     FrameDataTCP,
			QoS:      qos,
			StreamID: ms.s.id,
			Payload:  chunk,
		}); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func (ms *MuxStream) Close() error {
	ms.s.closeBoth()
	return nil
}

var ErrStreamReset = errors.New("kpp stream reset")
