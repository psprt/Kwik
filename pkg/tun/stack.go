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
	localWScale       = 6                 // RFC 7323 shift=6 -> ~4 MiB effective receive window
	maxRecvWindow     = 65535 << 6        // 4,194,240 bytes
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
	IPv6Packets uint64 `json:"ipv6_packets"`
	DroppedIPv6 uint64 `json:"dropped_ipv6"`
}

// StackOptions configures Kwik's lean pure-Go L3 TUN TCP/UDP stack (zero gVisor dependency).
type StackOptions struct {
	Device  PacketDevice
	DNS     *dns.Server
	FakeIP  *dns.FakeIPPool
	FakeIP6 *dns.FakeIP6Pool
	Sniff   bool
	DialTCP func(meta ruleset.MatchMeta) (io.ReadWriteCloser, error)
	OpenUDP func() (inbound.UDPHandler, error)
}

type tcpKey struct {
	srcIP   netip.Addr
	dstIP   netip.Addr
	srcPort uint16
	dstPort uint16
}

type udpKey struct {
	srcIP   netip.Addr
	srcPort uint16
}

// Stack bridges an L3 PacketDevice into Kwik's DialTCP / OpenUDP / Fake-IP DNS handlers.
type Stack struct {
	opts       StackOptions
	mtu        int
	pktBufPool sync.Pool

	mu       sync.Mutex
	tcpFlows map[tcpKey]*tcpFlow
	udpNAT   map[udpKey]*udpSession
	closed   bool
	done     chan struct{}
	wg       sync.WaitGroup

	dnsQueries  atomic.Uint64
	ipv6Packets atomic.Uint64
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
		IPv6Packets: s.ipv6Packets.Load(),
		DroppedIPv6: s.droppedIPv6.Load(),
	}
}

// NewStack creates a new TUN userspace TCP/UDP stack.
func NewStack(opts StackOptions) *Stack {
	mtu := opts.Device.MTU()
	if mtu < 576 {
		mtu = 1500
	}
	st := &Stack{
		opts:     opts,
		mtu:      mtu,
		tcpFlows: make(map[tcpKey]*tcpFlow),
		udpNAT:   make(map[udpKey]*udpSession),
		done:     make(chan struct{}),
	}
	bufSz := mtu + 128
	st.pktBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, bufSz)
			return &b
		},
	}
	return st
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

func buildTCPPacket(src, dst netip.Addr, srcPort, dstPort uint16, seq, ack uint32, flags uint8, window, mss uint16, payload []byte) []byte {
	return buildTCPPacketOpts(src, dst, srcPort, dstPort, seq, ack, flags, window, TCPOptions{MSS: mss, WScale: -1}, payload)
}

func buildTCPPacketOpts(src, dst netip.Addr, srcPort, dstPort uint16, seq, ack uint32, flags uint8, window uint16, opts TCPOptions, payload []byte) []byte {
	src = src.Unmap()
	dst = dst.Unmap()
	if src.Is6() || dst.Is6() {
		return BuildIPv6TCPOpts(src.As16(), dst.As16(), srcPort, dstPort, seq, ack, flags, window, opts, payload)
	}
	return BuildIPv4TCPOpts(src.As4(), dst.As4(), srcPort, dstPort, seq, ack, flags, window, opts, payload)
}

func buildUDPPacket(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	src = src.Unmap()
	dst = dst.Unmap()
	if src.Is6() || dst.Is6() {
		return BuildIPv6UDP(src.As16(), dst.As16(), srcPort, dstPort, payload)
	}
	return BuildIPv4UDP(src.As4(), dst.As4(), srcPort, dstPort, payload)
}

func (s *Stack) readLoop() {
	defer s.wg.Done()
	bufPtr := s.pktBufPool.Get().(*[]byte)
	defer s.pktBufPool.Put(bufPtr)
	buf := *bufPtr
	for {
		n, err := s.opts.Device.ReadPacket(buf)
		if err != nil {
			return
		}
		if n <= 0 {
			continue
		}
		var (
			srcIP, dstIP netip.Addr
			proto        uint8
			l4           []byte
		)
		ver := buf[0] >> 4
		if ver == 4 {
			ipPkt, _, err := ParseIPv4(buf[:n])
			if err != nil {
				continue
			}
			srcIP, dstIP, proto, l4 = ipPkt.SrcAddr(), ipPkt.DstAddr(), ipPkt.Proto, ipPkt.Payload
		} else if ver == 6 {
			ip6, err := ParseIPv6(buf[:n])
			if err != nil {
				s.droppedIPv6.Add(1)
				continue
			}
			if ip6.NextHeader != ProtoTCP && ip6.NextHeader != ProtoUDP {
				s.droppedIPv6.Add(1)
				continue
			}
			s.ipv6Packets.Add(1)
			srcIP, dstIP, proto, l4 = ip6.SrcAddr(), ip6.DstAddr(), ip6.NextHeader, ip6.Payload
		} else {
			continue
		}

		switch proto {
		case ProtoTCP:
			hdr, err := ParseTCP(l4)
			if err != nil {
				continue
			}
			var payload []byte
			if len(hdr.Payload) > 0 {
				payload = make([]byte, len(hdr.Payload))
				copy(payload, hdr.Payload)
			}
			hdr.Payload = payload
			s.handleTCP(srcIP, dstIP, hdr)
		case ProtoUDP:
			hdr, err := ParseUDP(l4)
			if err != nil {
				continue
			}
			payload := make([]byte, len(hdr.Payload))
			copy(payload, hdr.Payload)
			s.handleUDP(srcIP, dstIP, hdr.SrcPort, hdr.DstPort, payload)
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

func (s *Stack) handleUDP(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, payload []byte) {
	// Intercept DNS port 53 directly into Kwik's pure-Go Fake-IP DNS server.
	if dstPort == 53 && s.opts.DNS != nil {
		s.dnsQueries.Add(1)
		go func() {
			resp, err := s.opts.DNS.HandlePacket(payload)
			if err != nil || len(resp) == 0 {
				return
			}
			pkt := buildUDPPacket(dstIP, srcIP, dstPort, srcPort, resp)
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
			domToIP:    make(map[string]netip.Addr),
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

	targetHost := dstIP.Unmap().String()
	if s.opts.FakeIP != nil && dstIP.Is4() {
		if dom, ok := s.opts.FakeIP.Lookup(dstIP); ok {
			targetHost = dom
		}
	} else if s.opts.FakeIP6 != nil && dstIP.Is6() {
		if dom, ok := s.opts.FakeIP6.Lookup(dstIP); ok {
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
	domToIP    map[string]netip.Addr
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
		var srcIP netip.Addr
		u.mu.Lock()
		u.lastActive = time.Now()
		if mapped, ok := u.domToIP[host]; ok {
			srcIP = mapped
		} else if a, err := netip.ParseAddr(host); err == nil {
			srcIP = a.Unmap()
		} else {
			u.mu.Unlock()
			continue
		}
		u.mu.Unlock()
		pkt := buildUDPPacket(srcIP, u.key.srcIP, uint16(port), u.key.srcPort, data)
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

// --- Kwik Lean Userspace TCP State Machine (pure Go) ---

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
	peerMSS       int
	localScale    int  // negotiated RFC 7323 receive window scale shift (0 or localWScale)
	peerScale     int  // peer advertised window scale shift
	sackPermitted bool
	established   bool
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

func (s *Stack) handleTCP(srcIP, dstIP netip.Addr, hdr TCPHeader) {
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
		hdrOverhead := 40
		if key.dstIP.Is6() || key.srcIP.Is6() {
			hdrOverhead = 60
		}
		mss := s.mtu - hdrOverhead
		if mss > 1440 {
			mss = 1440
		}
		if hdr.MSS > 0 && int(hdr.MSS) < mss {
			mss = int(hdr.MSS)
		}
		if mss < 536 {
			mss = 536
		}
		lScale := 0
		pScale := 0
		if hdr.WScale >= 0 {
			lScale = localWScale
			pScale = hdr.WScale
		}
		f = &tcpFlow{
			stack:         s,
			key:           key,
			rcvNxt:        hdr.Seq + 1,
			sndUna:        iss,
			sndNxt:        iss + 1,
			peerMSS:       mss,
			localScale:    lScale,
			peerScale:     pScale,
			sackPermitted: hdr.SACKPermitted,
			lastActivity:  time.Now(),
			ackNotify:     make(chan struct{}, 1),
			retxStop:      make(chan struct{}),
		}
		f.rxCond = sync.NewCond(&f.mu)
		s.tcpFlows[key] = f
		s.mu.Unlock()

		wsOpt := -1
		if lScale > 0 {
			wsOpt = lScale
		}
		synAck := buildTCPPacketOpts(key.dstIP, key.srcIP, key.dstPort, key.srcPort, iss, f.rcvNxt, TCPSYN|TCPACK, defaultRecvWindow, TCPOptions{
			MSS:           uint16(mss),
			WScale:        wsOpt,
			SACKPermitted: f.sackPermitted,
		}, nil)
		s.writePacket(synAck)
		go f.retxLoop()
		go s.serveTCPFlow(f)
		return
	}
	s.mu.Unlock()

	f.onSegment(hdr)
}

func (f *tcpFlow) advWindowLocked() uint16 {
	if f.localScale <= 0 {
		avail := defaultRecvWindow - f.rxBuf.Len()
		if avail < 0 {
			avail = 0
		}
		return uint16(avail)
	}
	avail := maxRecvWindow - f.rxBuf.Len()
	if avail < 0 {
		avail = 0
	}
	scaled := avail >> f.localScale
	if scaled > defaultRecvWindow {
		scaled = defaultRecvWindow
	}
	return uint16(scaled)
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
		wsOpt := -1
		if f.localScale > 0 {
			wsOpt = f.localScale
		}
		synAck := buildTCPPacketOpts(f.key.dstIP, f.key.srcIP, f.key.dstPort, f.key.srcPort, f.sndUna, f.rcvNxt, TCPSYN|TCPACK, f.advWindowLocked(), TCPOptions{
			MSS:           uint16(f.peerMSS),
			WScale:        wsOpt,
			SACKPermitted: f.sackPermitted,
		}, nil)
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
	advWin := f.advWindowLocked()
	f.mu.Unlock()

	if sendAck || reAck {
		pkt := buildTCPPacket(f.key.dstIP, f.key.srcIP, f.key.dstPort, f.key.srcPort, sndNxt, ackToSend, TCPACK, advWin, 0, nil)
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
		advWin := f.advWindowLocked()
		f.sndNxt += uint32(chunkLen)
		f.unacked = append(f.unacked, unackedSeg{
			seq:     seq,
			flags:   TCPPSH | TCPACK,
			payload: chunk,
			sentAt:  time.Now(),
		})
		f.mu.Unlock()

		pkt := buildTCPPacket(f.key.dstIP, f.key.srcIP, f.key.dstPort, f.key.srcPort, seq, ack, TCPPSH|TCPACK, advWin, 0, chunk)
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

		pkt := buildTCPPacket(f.key.dstIP, f.key.srcIP, f.key.dstPort, f.key.srcPort, seq, ack, TCPFIN|TCPACK, defaultRecvWindow, 0, nil)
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
				pkt := buildTCPPacket(f.key.dstIP, f.key.srcIP, f.key.dstPort, f.key.srcPort, seg.seq, ack, seg.flags, defaultRecvWindow, 0, seg.payload)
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
	dstAddr := f.key.dstIP.Unmap()
	meta := ruleset.MatchMeta{
		Host:    dstAddr.String(),
		IP:      dstAddr,
		Port:    f.key.dstPort,
		Network: "tcp",
	}
	if s.opts.FakeIP != nil && dstAddr.Is4() {
		if dom, ok := s.opts.FakeIP.Lookup(dstAddr); ok {
			meta.Host = dom
		}
	} else if s.opts.FakeIP6 != nil && dstAddr.Is6() {
		if dom, ok := s.opts.FakeIP6.Lookup(dstAddr); ok {
			meta.Host = dom
		}
	}

	var clientConn io.ReadWriteCloser = f
	if s.opts.Sniff && dstAddr.String() == meta.Host {
		peek, err := sniff.ReadPeekTLS(func(rem time.Duration) ([]byte, error) {
			return f.ReadPeekTimeout(rem)
		}, 400*time.Millisecond, 16*1024)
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
