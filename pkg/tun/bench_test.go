package tun

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/ruleset"
)

type benchPipeDev struct {
	conn net.Conn
	mtu  int
	name string
}

func (d *benchPipeDev) Name() string                      { return d.name }
func (d *benchPipeDev) MTU() int                          { return d.mtu }
func (d *benchPipeDev) ReadPacket(buf []byte) (int, error) { return d.conn.Read(buf) }
func (d *benchPipeDev) WritePacket(pkt []byte) (int, error) { return d.conn.Write(pkt) }
func (d *benchPipeDev) Close() error                      { return d.conn.Close() }

func TestRFC7323WindowScaleNegotiation(t *testing.T) {
	clientSide, stackSide := net.Pipe()
	defer clientSide.Close()

	st := NewStack(StackOptions{
		Device: &benchPipeDev{conn: stackSide, mtu: 1500, name: "test-ws"},
		DialTCP: func(meta ruleset.MatchMeta) (io.ReadWriteCloser, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				_, _ = io.Copy(c2, c2)
			}()
			return c1, nil
		},
	})
	st.Start()
	defer st.Close()

	src := [4]byte{172, 24, 0, 2}
	dst := [4]byte{198, 51, 100, 10}
	syn := BuildIPv4TCPOpts(src, dst, 55000, 443, 1000, 0, TCPSYN, 65535, TCPOptions{
		MSS:           1460,
		WScale:        7,
		SACKPermitted: true,
	}, nil)
	if _, err := clientSide.Write(syn); err != nil {
		t.Fatal(err)
	}

	_ = clientSide.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	n, err := clientSide.Read(buf)
	if err != nil {
		t.Fatalf("read syn-ack failed: %v", err)
	}
	ipPkt, ver, err := ParseIPv4(buf[:n])
	if err != nil || ver != 4 {
		t.Fatalf("invalid syn-ack ip packet: ver=%d err=%v", ver, err)
	}
	th, err := ParseTCP(ipPkt.Payload)
	if err != nil {
		t.Fatalf("parse syn-ack tcp failed: %v", err)
	}
	if th.Flags&(TCPSYN|TCPACK) != (TCPSYN | TCPACK) {
		t.Fatalf("expected SYN|ACK, got flags=0x%02x", th.Flags)
	}
	if th.WScale != localWScale {
		t.Fatalf("expected negotiated WScale=%d, got %d", localWScale, th.WScale)
	}
	if !th.SACKPermitted {
		t.Fatalf("expected SACKPermitted=true in SYN|ACK")
	}

	// Complete handshake and echo 256 KiB payload across scaled window
	ack := BuildIPv4TCP(src, dst, 55000, 443, 1001, th.Seq+1, TCPACK, 65535, 0, nil)
	_, _ = clientSide.Write(ack)

	const total = 256 * 1024
	payload := bytes.Repeat([]byte("KWIK-WS-"), total/8)
	var got bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		seq := uint32(1001)
		for off := 0; off < len(payload); off += 1400 {
			end := off + 1400
			if end > len(payload) {
				end = len(payload)
			}
			seg := BuildIPv4TCP(src, dst, 55000, 443, seq, th.Seq+1, TCPPSH|TCPACK, 65535, 0, payload[off:end])
			_, _ = clientSide.Write(seg)
			seq += uint32(end - off)
		}
	}()

	nextAck := th.Seq + 1
	_ = clientSide.SetReadDeadline(time.Now().Add(5 * time.Second))
	for got.Len() < total {
		n, err := clientSide.Read(buf)
		if err != nil {
			t.Fatalf("read data failed at %d/%d: %v", got.Len(), total, err)
		}
		p, _, err := ParseIPv4(buf[:n])
		if err != nil || p.Proto != ProtoTCP {
			continue
		}
		h, err := ParseTCP(p.Payload)
		if err != nil || len(h.Payload) == 0 {
			continue
		}
		if h.Seq == nextAck {
			got.Write(h.Payload)
			nextAck += uint32(len(h.Payload))
		}
	}
	wg.Wait()
	if !bytes.Equal(got.Bytes(), payload) {
		t.Fatalf("echoed payload mismatch (%d vs %d)", got.Len(), len(payload))
	}
	_ = netip.AddrFrom4(dst)
}

func BenchmarkTCPOptsRoundTrip(b *testing.B) {
	src := [4]byte{10, 0, 0, 1}
	dst := [4]byte{10, 0, 0, 2}
	payload := make([]byte, 1400)
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pkt := BuildIPv4TCPOpts(src, dst, 12345, 443, uint32(i), 1, TCPPSH|TCPACK, 65535, TCPOptions{WScale: -1}, payload)
		ip, _, err := ParseIPv4(pkt)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := ParseTCP(ip.Payload); err != nil {
			b.Fatal(err)
		}
	}
}
