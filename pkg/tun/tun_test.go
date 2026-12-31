package tun

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/dns"
	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/ruleset"
)

func TestPacketChecksumsAndRoundTrip(t *testing.T) {
	src := [4]byte{10, 0, 0, 2}
	dst := [4]byte{198, 18, 0, 5}
	tcpPkt := BuildIPv4TCP(src, dst, 12345, 443, 100, 200, TCPSYN|TCPACK, 65535, 1400, []byte("abc"))
	ip, ver, err := ParseIPv4(tcpPkt)
	if err != nil || ver != 4 || ip.Proto != ProtoTCP {
		t.Fatalf("ParseIPv4 failed: ver=%d proto=%d err=%v", ver, ip.Proto, err)
	}
	th, err := ParseTCP(ip.Payload)
	if err != nil || th.SrcPort != 12345 || th.DstPort != 443 || th.MSS != 1400 || string(th.Payload) != "abc" {
		t.Fatalf("ParseTCP mismatch: %+v err=%v", th, err)
	}
	if Checksum(tcpPkt[:20]) != 0 {
		t.Fatal("IPv4 header checksum invalid")
	}
	if TransportChecksum(src, dst, ProtoTCP, ip.Payload) != 0 {
		t.Fatal("TCP checksum invalid")
	}
}

type mockUDPHandler struct {
	ch     chan udpMsg
	mu     sync.Mutex
	closed bool
}

type udpMsg struct {
	addr string
	data []byte
}

func (m *mockUDPHandler) SendTo(addr string, data []byte) error {
	cp := make([]byte, len(data))
	copy(cp, data)
	m.ch <- udpMsg{addr: addr, data: cp}
	return nil
}

func (m *mockUDPHandler) RecvFrom() (string, []byte, error) {
	msg, ok := <-m.ch
	if !ok {
		return "", nil, io.EOF
	}
	return msg.addr, msg.data, nil
}

func (m *mockUDPHandler) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed {
		m.closed = true
		close(m.ch)
	}
	return nil
}

func TestTUNStackFakeIPDNSTCPAndUDP(t *testing.T) {
	clientDev, stackDev := NewPipePair(1500)
	defer clientDev.Close()
	pool, err := dns.NewFakeIPPool("198.18.0.0/15")
	if err != nil {
		t.Fatal(err)
	}
	dnsSrv, err := dns.NewServer(dns.Options{FakeIP: pool})
	if err != nil {
		t.Fatal(err)
	}

	gotMetaCh := make(chan ruleset.MatchMeta, 4)
	udpEcho := &mockUDPHandler{ch: make(chan udpMsg, 16)}

	st := NewStack(StackOptions{
		Device: stackDev,
		DNS:    dnsSrv,
		FakeIP: pool,
		Sniff:  true,
		DialTCP: func(meta ruleset.MatchMeta) (io.ReadWriteCloser, error) {
			gotMetaCh <- meta
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				_, _ = io.Copy(c2, c2) // echo
			}()
			return c1, nil
		},
		OpenUDP: func() (inbound.UDPHandler, error) {
			return udpEcho, nil
		},
	})
	st.Start()
	defer st.Close()

	clientIP := [4]byte{172, 19, 0, 2}
	dnsIP := [4]byte{8, 8, 8, 8}

	// 1. Send UDP DNS A query for api.example.com -> receive Fake-IP
	q := dns.EncodeQuery(0x2222, "api.example.com", dns.TypeA)
	_, _ = clientDev.WritePacket(BuildIPv4UDP(clientIP, dnsIP, 55000, 53, q))
	buf := make([]byte, 2048)
	n, err := readWithTimeout(clientDev, buf, 2*time.Second)
	if err != nil {
		t.Fatalf("read DNS reply: %v", err)
	}
	ipResp, _, err := ParseIPv4(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	udpResp, err := ParseUDP(ipResp.Payload)
	if err != nil {
		t.Fatal(err)
	}
	fakeIP, ok := dns.DecodeResponseA(udpResp.Payload)
	if !ok || !pool.Contains(fakeIP) {
		t.Fatalf("expected Fake-IP reply, got (%s, %v)", fakeIP, ok)
	}
	fake4 := fakeIP.As4()

	// 2. TCP 3-way handshake + multi-segment (3500B > 2*MSS) echo over Fake-IP
	var cSeq uint32 = 1000
	_, _ = clientDev.WritePacket(BuildIPv4TCP(clientIP, fake4, 40001, 443, cSeq, 0, TCPSYN, 65535, 1400, nil))
	synAck, err := readTCPFrom(clientDev, 2*time.Second)
	if err != nil || synAck.Flags&(TCPSYN|TCPACK) != (TCPSYN|TCPACK) {
		t.Fatalf("expected SYN+ACK, got %+v err=%v", synAck, err)
	}
	sSeq := synAck.Seq + 1
	cSeq++
	_, _ = clientDev.WritePacket(BuildIPv4TCP(clientIP, fake4, 40001, 443, cSeq, sSeq, TCPACK, 65535, 0, nil))

	payload := bytes.Repeat([]byte("KWIK-TUN-DATA-"), 250) // 3500 bytes
	for off := 0; off < len(payload); off += 1200 {
		end := off + 1200
		if end > len(payload) {
			end = len(payload)
		}
		chunk := payload[off:end]
		_, _ = clientDev.WritePacket(BuildIPv4TCP(clientIP, fake4, 40001, 443, cSeq, sSeq, TCPPSH|TCPACK, 65535, 0, chunk))
		cSeq += uint32(len(chunk))
	}

	var echoed bytes.Buffer
	deadline := time.Now().Add(3 * time.Second)
	for echoed.Len() < len(payload) && time.Now().Before(deadline) {
		seg, err := readTCPFrom(clientDev, time.Until(deadline))
		if err != nil {
			t.Fatalf("read echoed TCP: %v (got %d/%d)", err, echoed.Len(), len(payload))
		}
		if len(seg.Payload) > 0 && seg.Seq == sSeq {
			echoed.Write(seg.Payload)
			sSeq += uint32(len(seg.Payload))
			_, _ = clientDev.WritePacket(BuildIPv4TCP(clientIP, fake4, 40001, 443, cSeq, sSeq, TCPACK, 65535, 0, nil))
		}
	}
	if !bytes.Equal(echoed.Bytes(), payload) {
		t.Fatalf("echoed payload mismatch: got %d want %d", echoed.Len(), len(payload))
	}
	meta1 := <-gotMetaCh
	if meta1.Host != "api.example.com" || meta1.Port != 443 || meta1.Network != "tcp" {
		t.Fatalf("unexpected TCP Fake-IP meta: %+v", meta1)
	}
	// Send FIN teardown
	_, _ = clientDev.WritePacket(BuildIPv4TCP(clientIP, fake4, 40001, 443, cSeq, sSeq, TCPFIN|TCPACK, 65535, 0, nil))

	// 3. Raw IP TCP connection with real TLS ClientHello -> SNI sniffing
	rawDst := [4]byte{93, 184, 216, 34}
	cSeq = 5000
	_, _ = clientDev.WritePacket(BuildIPv4TCP(clientIP, rawDst, 40002, 443, cSeq, 0, TCPSYN, 65535, 1400, nil))
	synAck2, err := readTCPUntil(clientDev, 40002, TCPSYN|TCPACK, 2*time.Second)
	if err != nil {
		t.Fatalf("expected SYN+ACK for sniff flow: %v", err)
	}
	sSeq = synAck2.Seq + 1
	cSeq++
	_, _ = clientDev.WritePacket(BuildIPv4TCP(clientIP, rawDst, 40002, 443, cSeq, sSeq, TCPACK, 65535, 0, nil))
	ch := captureClientHello(t, "sniffed.test")
	_, _ = clientDev.WritePacket(BuildIPv4TCP(clientIP, rawDst, 40002, 443, cSeq, sSeq, TCPPSH|TCPACK, 65535, 0, ch))
	cSeq += uint32(len(ch))
	meta2 := <-gotMetaCh
	if meta2.Host != "sniffed.test" || meta2.Protocol != "tls" {
		t.Fatalf("expected sniffed TLS host sniffed.test, got %+v", meta2)
	}
	_, _ = clientDev.WritePacket(BuildIPv4TCP(clientIP, rawDst, 40002, 443, cSeq, sSeq, TCPFIN|TCPACK, 65535, 0, nil))

	// 4. UDP relay over Fake-IP
	_, _ = clientDev.WritePacket(BuildIPv4UDP(clientIP, fake4, 56000, 9999, []byte("ping-udp")))
	udpReply, err := readUDPFrom(clientDev, 56000, 2*time.Second)
	if err != nil {
		t.Fatalf("read UDP echo: %v", err)
	}
	if string(udpReply.Payload) != "ping-udp" {
		t.Fatalf("UDP echo mismatch: %q", string(udpReply.Payload))
	}
	_ = netip.MustParseAddr("198.18.0.1")
}

func captureClientHello(t *testing.T, sni string) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		tc := tls.Client(c1, &tls.Config{ServerName: sni, InsecureSkipVerify: true})
		_ = tc.Handshake()
	}()
	buf := make([]byte, 2048)
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c2.Read(buf)
	if err != nil {
		t.Fatalf("captureClientHello: %v", err)
	}
	return buf[:n]
}

func readWithTimeout(dev PacketDevice, buf []byte, to time.Duration) (int, error) {
	ch := make(chan struct {
		n   int
		err error
	}, 1)
	go func() {
		n, err := dev.ReadPacket(buf)
		ch <- struct {
			n   int
			err error
		}{n, err}
	}()
	select {
	case r := <-ch:
		return r.n, r.err
	case <-time.After(to):
		return 0, io.ErrUnexpectedEOF
	}
}

func readTCPFrom(dev PacketDevice, to time.Duration) (TCPHeader, error) {
	deadline := time.Now().Add(to)
	buf := make([]byte, 2048)
	for time.Now().Before(deadline) {
		n, err := readWithTimeout(dev, buf, time.Until(deadline))
		if err != nil {
			return TCPHeader{}, err
		}
		ip, _, err := ParseIPv4(buf[:n])
		if err != nil || ip.Proto != ProtoTCP {
			continue
		}
		return ParseTCP(ip.Payload)
	}
	return TCPHeader{}, io.ErrUnexpectedEOF
}

func readTCPUntil(dev PacketDevice, dstPort uint16, flags uint8, to time.Duration) (TCPHeader, error) {
	deadline := time.Now().Add(to)
	for time.Now().Before(deadline) {
		th, err := readTCPFrom(dev, time.Until(deadline))
		if err != nil {
			return TCPHeader{}, err
		}
		if th.DstPort == dstPort && th.Flags&flags == flags {
			return th, nil
		}
	}
	return TCPHeader{}, io.ErrUnexpectedEOF
}

func readUDPFrom(dev PacketDevice, dstPort uint16, to time.Duration) (UDPHeader, error) {
	deadline := time.Now().Add(to)
	buf := make([]byte, 2048)
	for time.Now().Before(deadline) {
		n, err := readWithTimeout(dev, buf, time.Until(deadline))
		if err != nil {
			return UDPHeader{}, err
		}
		ip, _, err := ParseIPv4(buf[:n])
		if err != nil || ip.Proto != ProtoUDP {
			continue
		}
		uh, err := ParseUDP(ip.Payload)
		if err == nil && uh.DstPort == dstPort {
			return uh, nil
		}
	}
	return UDPHeader{}, io.ErrUnexpectedEOF
}

func TestUTUNHeaderHelpersAndFDDevice(t *testing.T) {
	// 1. Prepend / Strip IPv4 and IPv6 headers
	v4 := BuildIPv4TCP([4]byte{10, 0, 0, 1}, [4]byte{1, 1, 1, 1}, 40000, 443, 1, 0, TCPSYN, 65535, 1400, nil)
	framed, err := PrependUTUNHeader(nil, v4, DefaultDarwinAFInet, DefaultDarwinAFInet6)
	if err != nil {
		t.Fatalf("PrependUTUNHeader IPv4 failed: %v", err)
	}
	payload, af, err := StripUTUNHeader(framed)
	if err != nil || af != DefaultDarwinAFInet || !bytes.Equal(payload, v4) {
		t.Fatalf("StripUTUNHeader IPv4 mismatch: af=%d err=%v", af, err)
	}

	v6 := []byte{0x60, 0, 0, 0, 0, 0, 6, 64}
	framed6, err := PrependUTUNHeader(framed, v6, DefaultDarwinAFInet, DefaultDarwinAFInet6)
	if err != nil {
		t.Fatalf("PrependUTUNHeader IPv6 failed: %v", err)
	}
	payload6, af6, err := StripUTUNHeader(framed6)
	if err != nil || af6 != DefaultDarwinAFInet6 || !bytes.Equal(payload6, v6) {
		t.Fatalf("StripUTUNHeader IPv6 mismatch: af=%d err=%v", af6, err)
	}

	if _, _, err := StripUTUNHeader([]byte{0, 0, 0, 2}); err == nil {
		t.Fatal("expected error for short utun frame")
	}
	if _, err := PrependUTUNHeader(nil, []byte{0x50, 0}, DefaultDarwinAFInet, DefaultDarwinAFInet6); err == nil {
		t.Fatal("expected error for unsupported IP version")
	}

	// 2. OpenFromFD with 4-byte AF header framing via pipe/socketpair
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("Socketpair failed: %v", err)
	}
	devA, err := OpenFromFD(fds[0], "utun-test-a", 1500, true)
	if err != nil {
		_ = syscall.Close(fds[0])
		_ = syscall.Close(fds[1])
		t.Fatalf("OpenFromFD A failed: %v", err)
	}
	defer devA.Close()
	peerFile := os.NewFile(uintptr(fds[1]), "utun-test-b")
	defer peerFile.Close()

	if _, err := devA.WritePacket(v4); err != nil {
		t.Fatalf("devA.WritePacket failed: %v", err)
	}
	rawBuf := make([]byte, 2048)
	n, err := peerFile.Read(rawBuf)
	if err != nil {
		t.Fatalf("peerFile.Read failed: %v", err)
	}
	got, gotAF, err := StripUTUNHeader(rawBuf[:n])
	if err != nil || gotAF != DefaultDarwinAFInet || !bytes.Equal(got, v4) {
		t.Fatalf("framed write mismatch: gotAF=%d len=%d err=%v", gotAF, len(got), err)
	}

	if _, err := peerFile.Write(rawBuf[:n]); err != nil {
		t.Fatalf("peerFile.Write failed: %v", err)
	}
	readBuf := make([]byte, 2048)
	rn, err := devA.ReadPacket(readBuf)
	if err != nil || !bytes.Equal(readBuf[:rn], v4) {
		t.Fatalf("devA.ReadPacket mismatch: n=%d err=%v", rn, err)
	}

	// 3. Socket protector callback
	defer SetSocketProtector(nil)
	var protectedFD int
	SetSocketProtector(func(fd int) error {
		protectedFD = fd
		return nil
	})
	if err := ProtectSocketFD(42); err != nil || protectedFD != 42 {
		t.Fatalf("ProtectSocketFD mismatch: fd=%d err=%v", protectedFD, err)
	}

	// 4. Verify NewProtectedDialer invokes the callback on a real loopback dial
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_ = c.Close()
		}
	}()
	called := 0
	SetSocketProtector(func(fd int) error {
		called++
		if fd < 0 {
			t.Errorf("expected valid socket fd, got %d", fd)
		}
		return nil
	})
	c, err := NewProtectedDialer(2 * time.Second).Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("NewProtectedDialer failed: %v", err)
	}
	_ = c.Close()
	if called == 0 {
		t.Fatal("expected NewProtectedDialer to invoke socket protector callback")
	}
}
