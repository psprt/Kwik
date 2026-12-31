package tun

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/dns"
	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/ruleset"
)

type fakeUDPHandler struct {
	ch chan udpItem
}

type udpItem struct {
	addr string
	data []byte
}

func (f *fakeUDPHandler) SendTo(addr string, data []byte) error {
	cp := make([]byte, len(data))
	copy(cp, data)
	f.ch <- udpItem{addr: addr, data: cp}
	return nil
}

func (f *fakeUDPHandler) RecvFrom() (string, []byte, error) {
	it, ok := <-f.ch
	if !ok {
		return "", nil, io.EOF
	}
	return it.addr, it.data, nil
}

func (f *fakeUDPHandler) Close() error {
	close(f.ch)
	return nil
}

func TestTUNIPv6TCPUDPAndDNS(t *testing.T) {
	dev, peer := NewPipePair(1500)
	pool, err := dns.NewFakeIPPool("198.18.0.0/15")
	if err != nil {
		t.Fatal(err)
	}
	dnsSrv, err := dns.NewServer(dns.Options{
		FakeIP: pool,
		Hosts:  map[string]netip.Addr{"v6.local": netip.MustParseAddr("fd00::99")},
	})
	if err != nil {
		t.Fatal(err)
	}

	gotTCP := make(chan string, 1)
	st := NewStack(StackOptions{
		Device: dev,
		DNS:    dnsSrv,
		FakeIP: pool,
		DialTCP: func(meta ruleset.MatchMeta) (io.ReadWriteCloser, error) {
			gotTCP <- meta.Host
			clientConn, serverConn := net.Pipe()
			go func() {
				defer serverConn.Close()
				_, _ = io.Copy(serverConn, serverConn)
			}()
			return clientConn, nil
		},
		OpenUDP: func() (inbound.UDPHandler, error) {
			return &fakeUDPHandler{ch: make(chan udpItem, 4)}, nil
		},
	})
	st.Start()
	defer st.Close()

	src := netip.MustParseAddr("fd00::1").As16()
	dst := netip.MustParseAddr("2001:db8::42").As16()

	// 1. IPv6 DNS :53 static AAAA query
	dnsQ := dns.EncodeQuery(0x77, "v6.local", dns.TypeAAAA)
	if _, err := peer.WritePacket(BuildIPv6UDP(src, dst, 53000, 53, dnsQ)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, err := readPacketTimeout(peer, buf, 2*time.Second)
	if err != nil {
		t.Fatalf("read dns6 resp: %v", err)
	}
	ip6Resp, err := ParseIPv6(buf[:n])
	if err != nil || ip6Resp.NextHeader != ProtoUDP {
		t.Fatalf("invalid dns6 ip6 resp: %v", err)
	}
	udpResp, err := ParseUDP(ip6Resp.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := dns.DecodeResponseAAAA(udpResp.Payload); !ok || a != netip.MustParseAddr("fd00::99") {
		t.Fatalf("unexpected AAAA response: (%s, %v)", a, ok)
	}

	// 2. IPv6 UDP echo
	payload := []byte("hello-ipv6-udp")
	if _, err := peer.WritePacket(BuildIPv6UDP(src, dst, 54000, 9999, payload)); err != nil {
		t.Fatal(err)
	}
	n, err = readPacketTimeout(peer, buf, 2*time.Second)
	if err != nil {
		t.Fatalf("read udp6 echo: %v", err)
	}
	ip6UDP, err := ParseIPv6(buf[:n])
	if err != nil || ip6UDP.NextHeader != ProtoUDP {
		t.Fatalf("invalid udp6 echo: %v", err)
	}
	uHdr, err := ParseUDP(ip6UDP.Payload)
	if err != nil || !bytes.Equal(uHdr.Payload, payload) {
		t.Fatalf("udp6 payload mismatch: %q err=%v", uHdr.Payload, err)
	}

	// 3. IPv6 TCP handshake + data echo
	if _, err := peer.WritePacket(BuildIPv6TCP(src, dst, 40000, 443, 1000, 0, TCPSYN, 65535, 1400, nil)); err != nil {
		t.Fatal(err)
	}
	n, err = readPacketTimeout(peer, buf, 2*time.Second)
	if err != nil {
		t.Fatalf("read syn-ack6: %v", err)
	}
	ip6SA, err := ParseIPv6(buf[:n])
	if err != nil || ip6SA.NextHeader != ProtoTCP {
		t.Fatalf("expected IPv6 TCP SYN-ACK: %v", err)
	}
	sa, err := ParseTCP(ip6SA.Payload)
	if err != nil || sa.Flags&(TCPSYN|TCPACK) != (TCPSYN|TCPACK) {
		t.Fatalf("unexpected flags: 0x%x err=%v", sa.Flags, err)
	}
	if _, err := peer.WritePacket(BuildIPv6TCP(src, dst, 40000, 443, 1001, sa.Seq+1, TCPACK, 65535, 0, nil)); err != nil {
		t.Fatal(err)
	}
	msg := []byte("ipv6-stream-ok")
	if _, err := peer.WritePacket(BuildIPv6TCP(src, dst, 40000, 443, 1001, sa.Seq+1, TCPPSH|TCPACK, 65535, 0, msg)); err != nil {
		t.Fatal(err)
	}
	select {
	case h := <-gotTCP:
		if h != "2001:db8::42" {
			t.Fatalf("unexpected dialed host: %q", h)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DialTCP")
	}

	// Read packets until we receive the echoed IPv6 TCP payload (ignoring pure ACKs).
	var echoed []byte
	deadline := time.Now().Add(2 * time.Second)
	for len(echoed) < len(msg) && time.Now().Before(deadline) {
		n, rerr := readPacketTimeout(peer, buf, time.Until(deadline))
		if rerr != nil {
			t.Fatalf("read echoed tcp6 payload: %v", rerr)
		}
		ip6Echo, perr := ParseIPv6(buf[:n])
		if perr != nil || ip6Echo.NextHeader != ProtoTCP {
			continue
		}
		th, terr := ParseTCP(ip6Echo.Payload)
		if terr == nil && len(th.Payload) > 0 {
			echoed = append(echoed, th.Payload...)
		}
	}
	if !bytes.Equal(echoed, msg) {
		t.Fatalf("tcp6 echo mismatch: got %q want %q", echoed, msg)
	}

	stats := st.Stats()
	if stats.IPv6Packets < 5 || stats.DNSQueries != 1 {
		t.Fatalf("unexpected TUN stats: %+v", stats)
	}
}

func readPacketTimeout(dev PacketDevice, buf []byte, timeout time.Duration) (int, error) {
	type res struct {
		n   int
		err error
	}
	ch := make(chan res, 1)
	go func() {
		n, err := dev.ReadPacket(buf)
		ch <- res{n: n, err: err}
	}()
	select {
	case r := <-ch:
		return r.n, r.err
	case <-time.After(timeout):
		return 0, io.ErrUnexpectedEOF
	}
}
