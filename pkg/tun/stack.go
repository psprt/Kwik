package tun

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psprt/kwik/pkg/dns"
	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/ruleset"
	"github.com/psprt/kwik/pkg/sniff"
)

const (
	defaultRecvWindow = 65535
	tcpRTO            = 200 * time.Millisecond
	tcpMaxRetries     = 5
	udpIdleTimeout    = 60 * time.Second
	tcpHalfOpenTTL    = 15 * time.Second
	tcpIdleTimeout    = 120 * time.Second
)

// TUNStats reports live counters from Kwik's pure-Go TUN stack.
type TUNStats struct {
	ActiveTCP   int    `json:"active_tcp"`
	ActiveUDP   int    `json:"active_udp"`
	DNSQueries  uint64 `json:"dns_queries"`
	DroppedIPv6 uint64 `json:"dropped_ipv6"`
}

// StackOptions configures Kwik's lean pure-Go L3 TUN TCP/UDP stack (zero gVisor dependency).
type StackOptions struct {
	Device  PacketDevice
	DNS     *dns.Server
	FakeIP  *dns.FakeIPPool
	Sniff   bool
	DialTCP func(meta ruleset.MatchMeta) (io.ReadWriteCloser, error)
	OpenUDP func() (inbound.UDPHandler, error)
}

type tcpKey struct {
	srcIP   [4]byte
	dstIP   [4]byte
	srcPort uint16
	dstPort uint16
}

type udpKey struct {
	srcIP   [4]byte
	srcPort uint16
}

// Stack bridges an L3 PacketDevice into Kwik's DialTCP / OpenUDP / Fake-IP DNS handlers.
type Stack struct {
	opts StackOptions
	mtu  int

	mu       sync.Mutex
	tcpFlows map[tcpKey]*tcpFlow
	udpNAT   map[udpKey]*udpSession
	closed   bool
	done     chan struct{}
	wg       sync.WaitGroup

	dnsQueries  atomic.Uint64
	droppedIPv6 atomic.Uint64
}

// Stats returns live flow counts and packet counters.
func (s *Stack) Stats() TUNStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return TUNStats{
		ActiveTCP:   len(s.tcpFlows),
		ActiveUDP:   len(s.udpNAT),
		DNSQueries:  s.dnsQueries.Load(),
		DroppedIPv6: s.droppedIPv6.Load(),
	}
}

// NewStack creates a new TUN userspace TCP/UDP stack.
func NewStack(opts StackOptions) *Stack {
	mtu := opts.Device.MTU()
	if mtu < 576 {
		mtu = 1500
	}
	return &Stack{
		opts:     opts,
		mtu:      mtu,
		tcpFlows: make(map[tcpKey]*tcpFlow),
		udpNAT:   make(map[udpKey]*udpSession),
		done:     make(chan struct{}),
	}
}

// Start begins reading L3 packets from Device in a background goroutine.
func (s *Stack) Start() {
	s.wg.Add(1)
	go s.readLoop()
	s.wg.Add(1)
	go s.reapLoop()
}

// Close shuts down the stack and closes the underlying device and active flows.
func (s *Stack) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.done)
	flows := make([]*tcpFlow, 0, len(s.tcpFlows))
	for _, f := range s.tcpFlows {
		flows = append(flows, f)
	}
	s.tcpFlows = make(map[tcpKey]*tcpFlow)
	udps := make([]*udpSession, 0, len(s.udpNAT))
	for _, u := range s.udpNAT {
		udps = append(udps, u)
	}
	s.udpNAT = make(map[udpKey]*udpSession)
	s.mu.Unlock()

	err := s.opts.Device.Close()
	for _, f := range flows {
		f.abort()
	}
	for _, u := range udps {
		u.close()
	}
	s.wg.Wait()
	return err
}

func (s *Stack) writePacket(pkt []byte) {
	_, _ = s.opts.Device.WritePacket(pkt)
}

func (s *Stack) readLoop() {
	defer s.wg.Done()
	buf := make([]byte, s.mtu+128)
	for {
		n, err := s.opts.Device.ReadPacket(buf)
		if err != nil {
			return
		}
		if n <= 0 {
			continue
		}
		ipPkt, ver, err := ParseIPv4(buf[:n])
		if err != nil {
			if ver == 6 {
				s.droppedIPv6.Add(1)
			}
			continue
		}
		switch ipPkt.Proto {
		case ProtoTCP:
			hdr, err := ParseTCP(ipPkt.Payload)
			if err != nil {
				continue
			}
			// Copy payload so buf reuse is completely race-free.
			var payload []byte
			if len(hdr.Payload) > 0 {
				payload = make([]byte, len(hdr.Payload))
				copy(payload, hdr.Payload)
			}
			hdr.Payload = payload
			s.handleTCP(ipPkt.Src, ipPkt.Dst, hdr)
		case ProtoUDP:
			hdr, err := ParseUDP(ipPkt.Payload)
			if err != nil {
				continue
			}
			payload := make([]byte, len(hdr.Payload))
			copy(payload, hdr.Payload)
			s.handleUDP(ipPkt.Src, ipPkt.Dst, hdr.SrcPort, hdr.DstPort, payload)
		}
	}
}

func (s *Stack) reapLoop() {
	defer s.wg.Done()
	tk := time.NewTicker(10 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-s.done:
			return
		case now := <-tk.C:
			var staleUDP []*udpSession
			var staleTCP []*tcpFlow
			s.mu.Lock()
			for k, u := range s.udpNAT {
				u.mu.Lock()
				idle := now.Sub(u.lastActive) > udpIdleTimeout
				u.mu.Unlock()
				if idle {
					delete(s.udpNAT, k)
					staleUDP = append(staleUDP, u)
				}
			}
			for k, f := range s.tcpFlows {
				f.mu.Lock()
				age := now.Sub(f.lastActivity)
				isStale := (!f.established && age > tcpHalfOpenTTL) || age > tcpIdleTimeout
				f.mu.Unlock()
				if isStale {
					delete(s.tcpFlows, k)
					staleTCP = append(staleTCP, f)
				}
			}
			s.mu.Unlock()
			for _, u := range staleUDP {
				u.close()
			}
			for _, f := range staleTCP {
				f.abort()
			}
		}
	}
}

func (s *Stack) handleUDP(srcIP, dstIP [4]byte, srcPort, dstPort uint16, payload []byte) {
	// Intercept DNS port 53 directly into Kwik's pure-Go Fake-IP DNS server.
	if dstPort == 53 && s.opts.DNS != nil {
		s.dnsQueries.Add(1)
		go func() {
			resp, err := s.opts.DNS.HandlePacket(payload)
			if err != nil || len(resp) == 0 {
				return
			}
			pkt := BuildIPv4UDP(dstIP, srcIP, dstPort, srcPort, resp)
			s.writePacket(pkt)
		}()
		return
	}

	if s.opts.OpenUDP == nil {
		return
	}

	key := udpKey{srcIP: srcIP, srcPort: srcPort}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	sess := s.udpNAT[key]
	created := false
	if sess == nil {
		sess = &udpSession{
			stack:      s,
			key:        key,
			lastActive: time.Now(),
			domToIP:    make(map[string][4]byte),
		}
		s.udpNAT[key] = sess
		created = true
	}
	s.mu.Unlock()

	if created {
		h, err := s.opts.OpenUDP()
		if err != nil {
			s.mu.Lock()
			if s.udpNAT[key] == sess {
				delete(s.udpNAT, key)
			}
			s.mu.Unlock()
			return
		}
		sess.mu.Lock()
		if sess.closed {
			sess.mu.Unlock()
			_ = h.Close()
			return
		}
		sess.handler = h
		sess.mu.Unlock()
		go sess.recvLoop()
	}

	dstAddr := netip.AddrFrom4(dstIP)
	targetHost := dstAddr.String()
	if s.opts.FakeIP != nil {
		if dom, ok := s.opts.FakeIP.Lookup(dstAddr); ok {
			targetHost = dom
		}
	}
	target := net.JoinHostPort(targetHost, strconv.Itoa(int(dstPort)))

	sess.mu.Lock()
	sess.lastActive = time.Now()
	sess.domToIP[targetHost] = dstIP
	h := sess.handler
	sess.mu.Unlock()
	if h != nil {
		_ = h.SendTo(target, payload)
	}
}

type udpSession struct {
	stack      *Stack
	key        udpKey
	mu         sync.Mutex
	handler    inbound.UDPHandler
	lastActive time.Time
	domToIP    map[string][4]byte
	closed     bool
}

func (u *udpSession) recvLoop() {
	for {
		u.mu.Lock()
		h := u.handler
		u.mu.Unlock()
		if h == nil {
			return
		}
		rAddr, data, err := h.RecvFrom()
		if err != nil {
			u.stack.mu.Lock()
			if u.stack.udpNAT[u.key] == u {
				delete(u.stack.udpNAT, u.key)
			}
			u.stack.mu.Unlock()
			u.close()
			return
		}
		host, portStr, err := net.SplitHostPort(rAddr)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		var srcIP [4]byte
		u.mu.Lock()
		u.lastActive = time.Now()
		if mapped, ok := u.domToIP[host]; ok {
			srcIP = mapped
		} else if a, err := netip.ParseAddr(host); err == nil && a.Unmap().Is4() {
			srcIP = a.Unmap().As4()
		} else {
			u.mu.Unlock()
			continue
		}
		u.mu.Unlock()
		pkt := BuildIPv4UDP(srcIP, u.key.srcIP, uint16(port), u.key.srcPort, data)
		u.stack.writePacket(pkt)
	}
}

func (u *udpSession) close() {
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		return
	}
	u.closed = true
	h := u.handler
	u.handler = nil
	u.mu.Unlock()
	if h != nil {
		_ = h.Close()
	}
}

// --- Lean Userspace TCP State Machine (lean userspace TUN inspired, pure Go) ---

type unackedSeg struct {
	seq     uint32
	flags   uint8
	payload []byte
	sentAt  time.Time
	retries int
}

type tcpFlow struct {
	stack *Stack
	key   tcpKey

	mu        sync.Mutex
	rcvNxt    uint32
	sndNxt    uint32
	sndUna    uint32
	peerMSS   int
	established  bool
	peerFIN      bool
	localFIN     bool
	aborted      bool
	closed       bool
	lastActivity time.Time

	rxBuf     bytes.Buffer
	rxCond    *sync.Cond
	ackNotify chan struct{}
	unacked   []unackedSeg
	retxStop  chan struct{}
	onceClose sync.Once
}

func (s *Stack) handleTCP(srcIP, dstIP [4]byte, hdr TCPHeader) {
	key := tcpKey{
		srcIP:   srcIP,
		dstIP:   dstIP,
		srcPort: hdr.SrcPort,
		dstPort: hdr.DstPort,
	}

	if hdr.Flags&TCPRST != 0 {
		s.mu.Lock()
		f := s.tcpFlows[key]
		delete(s.tcpFlows, key)
		s.mu.Unlock()
		if f != nil {
			f.abort()
		}
		return
	}

	s.mu.Lock()
	f := s.tcpFlows[key]
	if f == nil {
		if hdr.Flags&TCPSYN == 0 || s.closed {
			s.mu.Unlock()
			return
		}
		var issBuf [4]byte
		_, _ = rand.Read(issBuf[:])
		iss := binary.BigEndian.Uint32(issBuf[:])
		mss := s.mtu - 40
		if mss > 1460 {
			mss = 1460
		}
		if hdr.MSS > 0 && int(hdr.MSS) < mss {
			mss = int(hdr.MSS)
		}
		if mss < 536 {
			mss = 536
		}
		f = &tcpFlow{
			stack:        s,
			key:          key,
			rcvNxt:       hdr.Seq + 1,
			sndUna:       iss,
			sndNxt:       iss + 1,
			peerMSS:      mss,
			lastActivity: time.Now(),
			ackNotify:    make(chan struct{}, 1),
			retxStop:     make(chan struct{}),
		}
		f.rxCond = sync.NewCond(&f.mu)
		s.tcpFlows[key] = f
		s.mu.Unlock()

		synAck := BuildIPv4TCP(key.dstIP, key.srcIP, key.dstPort, key.srcPort, iss, f.rcvNxt, TCPSYN|TCPACK, defaultRecvWindow, uint16(mss), nil)
		s.writePacket(synAck)
		go f.retxLoop()
		go s.serveTCPFlow(f)
		return
	}
	s.mu.Unlock()

	f.onSegment(hdr)
}

func (f *tcpFlow) onSegment(hdr TCPHeader) {
	var ackToSend uint32
	sendAck := false
	reAck := false
	remove := false

	f.mu.Lock()
	if f.aborted {
		f.mu.Unlock()
		return
	}
	f.lastActivity = time.Now()

	// Process ACK advances
	if hdr.Flags&TCPACK != 0 {
		if seqAfter(hdr.Ack, f.sndUna) && !seqAfter(hdr.Ack, f.sndNxt) {
			f.sndUna = hdr.Ack
			f.established = true
			// Drop acked segments
			kept := f.unacked[:0]
			for _, seg := range f.unacked {
				segEnd := seg.seq + uint32(len(seg.payload))
				if seg.flags&TCPFIN != 0 {
					segEnd++
				}
				if seqAfter(segEnd, f.sndUna) {
					kept = append(kept, seg)
				}
			}
			f.unacked = kept
			select {
			case f.ackNotify <- struct{}{}:
			default:
			}
		}
	}

	// Handle duplicate SYN while waiting for final handshake ACK
	if hdr.Flags&TCPSYN != 0 && !f.established {
		synAck := BuildIPv4TCP(f.key.dstIP, f.key.srcIP, f.key.dstPort, f.key.srcPort, f.sndUna, f.rcvNxt, TCPSYN|TCPACK, defaultRecvWindow, uint16(f.peerMSS), nil)
		f.mu.Unlock()
		f.stack.writePacket(synAck)
		return
	}

	// In-order data delivery
	if len(hdr.Payload) > 0 {
		if hdr.Seq == f.rcvNxt {
			_, _ = f.rxBuf.Write(hdr.Payload)
			f.rcvNxt += uint32(len(hdr.Payload))
			f.rxCond.Broadcast()
			sendAck = true
			ackToSend = f.rcvNxt
		} else {
			// Out-of-order or duplicate: re-ACK expected seq.
			reAck = true
			ackToSend = f.rcvNxt
		}
	}

	// FIN handling
	if hdr.Flags&TCPFIN != 0 && hdr.Seq+uint32(len(hdr.Payload)) == f.rcvNxt {
		if !f.peerFIN {
			f.peerFIN = true
			f.rcvNxt++
			f.rxCond.Broadcast()
		}
		sendAck = true
		ackToSend = f.rcvNxt
		if f.localFIN {
			remove = true
		}
	}

	sndNxt := f.sndNxt
	f.mu.Unlock()

	if sendAck || reAck {
		pkt := BuildIPv4TCP(f.key.dstIP, f.key.srcIP, f.key.dstPort, f.key.srcPort, sndNxt, ackToSend, TCPACK, defaultRecvWindow, 0, nil)
		f.stack.writePacket(pkt)
	}
	if remove {
		f.stack.removeTCPFlow(f.key)
	}
}

func (f *tcpFlow) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for f.rxBuf.Len() == 0 {
		if f.aborted || f.closed || f.peerFIN {
			return 0, io.EOF
		}
		f.rxCond.Wait()
	}
	return f.rxBuf.Read(p)
}

func (f *tcpFlow) ReadPeekTimeout(timeout time.Duration) ([]byte, error) {
	timer := time.AfterFunc(timeout, func() {
		f.mu.Lock()
		f.rxCond.Broadcast()
		f.mu.Unlock()
	})
	defer timer.Stop()

	deadline := time.Now().Add(timeout)
	f.mu.Lock()
	defer f.mu.Unlock()
	for f.rxBuf.Len() == 0 {
		if f.aborted || f.closed || f.peerFIN {
			return nil, io.EOF
		}
		if time.Now().After(deadline) {
			return nil, nil
		}
		f.rxCond.Wait()
	}
	buf := make([]byte, f.rxBuf.Len())
	n, _ := f.rxBuf.Read(buf)
	return buf[:n], nil
}

func (f *tcpFlow) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		f.mu.Lock()
		if f.aborted || f.localFIN || f.closed {
			f.mu.Unlock()
			return total, errors.New("tcp flow closed")
		}
		f.lastActivity = time.Now()
		mss := f.peerMSS
		chunkLen := len(p)
		if chunkLen > mss {
			chunkLen = mss
		}
		chunk := make([]byte, chunkLen)
		copy(chunk, p[:chunkLen])
		seq := f.sndNxt
		ack := f.rcvNxt
		f.sndNxt += uint32(chunkLen)
		f.unacked = append(f.unacked, unackedSeg{
			seq:     seq,
			flags:   TCPPSH | TCPACK,
			payload: chunk,
			sentAt:  time.Now(),
		})
		f.mu.Unlock()

		pkt := BuildIPv4TCP(f.key.dstIP, f.key.srcIP, f.key.dstPort, f.key.srcPort, seq, ack, TCPPSH|TCPACK, defaultRecvWindow, 0, chunk)
		f.stack.writePacket(pkt)
		total += chunkLen
		p = p[chunkLen:]
	}
	return total, nil
}

func (f *tcpFlow) Close() error {
	f.onceClose.Do(func() {
		f.mu.Lock()
		if f.aborted {
			f.mu.Unlock()
			return
		}
		f.closed = true
		f.localFIN = true
		seq := f.sndNxt
		ack := f.rcvNxt
		f.sndNxt++
		f.unacked = append(f.unacked, unackedSeg{
			seq:    seq,
			flags:  TCPFIN | TCPACK,
			sentAt: time.Now(),
		})
		f.rxCond.Broadcast()
		f.mu.Unlock()

		pkt := BuildIPv4TCP(f.key.dstIP, f.key.srcIP, f.key.dstPort, f.key.srcPort, seq, ack, TCPFIN|TCPACK, defaultRecvWindow, 0, nil)
		f.stack.writePacket(pkt)
		close(f.retxStop)
		f.stack.removeTCPFlow(f.key)
	})
	return nil
}

func (f *tcpFlow) abort() {
	f.onceClose.Do(func() {
		f.mu.Lock()
		f.aborted = true
		f.closed = true
		f.rxCond.Broadcast()
		f.mu.Unlock()
		close(f.retxStop)
	})
}

func (f *tcpFlow) retxLoop() {
	tk := time.NewTicker(tcpRTO / 2)
	defer tk.Stop()
	for {
		select {
		case <-f.retxStop:
			return
		case now := <-tk.C:
			var resend []unackedSeg
			var ack uint32
			abort := false
			f.mu.Lock()
			ack = f.rcvNxt
			for i := range f.unacked {
				seg := &f.unacked[i]
				if now.Sub(seg.sentAt) >= tcpRTO {
					if seg.retries >= tcpMaxRetries {
						abort = true
						break
					}
					seg.retries++
					seg.sentAt = now
					resend = append(resend, *seg)
				}
			}
			f.mu.Unlock()
			if abort {
				f.stack.removeTCPFlow(f.key)
				f.abort()
				return
			}
			for _, seg := range resend {
				pkt := BuildIPv4TCP(f.key.dstIP, f.key.srcIP, f.key.dstPort, f.key.srcPort, seg.seq, ack, seg.flags, defaultRecvWindow, 0, seg.payload)
				f.stack.writePacket(pkt)
			}
		}
	}
}

func (s *Stack) removeTCPFlow(k tcpKey) {
	s.mu.Lock()
	delete(s.tcpFlows, k)
	s.mu.Unlock()
}

func (s *Stack) serveTCPFlow(f *tcpFlow) {
	defer f.Close()
	if s.opts.DialTCP == nil {
		return
	}
	dstAddr := netip.AddrFrom4(f.key.dstIP)
	meta := ruleset.MatchMeta{
		Host:    dstAddr.String(),
		IP:      dstAddr,
		Port:    f.key.dstPort,
		Network: "tcp",
	}
	if s.opts.FakeIP != nil {
		if dom, ok := s.opts.FakeIP.Lookup(dstAddr); ok {
			meta.Host = dom
		}
	}

	var clientConn io.ReadWriteCloser = f
	if s.opts.Sniff && netip.AddrFrom4(f.key.dstIP).String() == meta.Host {
		peek, err := f.ReadPeekTimeout(400 * time.Millisecond)
		if err != nil && len(peek) == 0 {
			return
		}
		if len(peek) > 0 {
			if sr := sniff.SniffTCP(peek); sr.Host != "" {
				meta.Host = sr.Host
				meta.Protocol = sr.Protocol
			}
			clientConn = sniff.NewPeekConn(f, peek)
		}
	}

	up, err := s.opts.DialTCP(meta)
	if err != nil {
		return
	}
	defer up.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, clientConn)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(f, up)
		_ = f.Close()
	}()
	wg.Wait()
}

func seqAfter(a, b uint32) bool {
	return int32(a-b) > 0
}
