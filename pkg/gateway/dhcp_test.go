package gateway

import (
	"bytes"
	"net/netip"
	"testing"
)

func buildClientDHCP(msgType byte, xid [4]byte, mac [6]byte, reqIP netip.Addr) []byte {
	pkt := make([]byte, 240)
	pkt[0] = dhcpOpBootRequest
	pkt[1] = 1
	pkt[2] = 6
	copy(pkt[4:8], xid[:])
	copy(pkt[28:34], mac[:])
	copy(pkt[236:240], dhcpMagicCookie[:])
	var buf bytes.Buffer
	buf.Write(pkt)
	buf.Write([]byte{dhcpOptMsgType, 1, msgType})
	if reqIP.IsValid() {
		a4 := reqIP.As4()
		buf.Write([]byte{dhcpOptRequestedIP, 4})
		buf.Write(a4[:])
	}
	buf.WriteByte(dhcpOptEnd)
	return buf.Bytes()
}

func TestDHCPDiscoverOfferRequestAckRelease(t *testing.T) {
	srv, err := NewDHCPServer(DHCPOptions{
		RangeStart: netip.MustParseAddr("192.168.100.10"),
		RangeEnd:   netip.MustParseAddr("192.168.100.20"),
		SubnetMask: netip.MustParseAddr("255.255.255.0"),
		GatewayIP:  netip.MustParseAddr("192.168.100.1"),
		DNSIP:      netip.MustParseAddr("192.168.100.1"),
		LeaseSec:   600,
	})
	if err != nil {
		t.Fatal(err)
	}

	xid := [4]byte{0x12, 0x34, 0x56, 0x78}
	mac := [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}

	offer := srv.HandlePacket(buildClientDHCP(dhcpMsgDiscover, xid, mac, netip.Addr{}))
	if len(offer) < 240 || offer[0] != dhcpOpBootReply {
		t.Fatalf("invalid OFFER packet (len=%d)", len(offer))
	}
	offerIP := netip.AddrFrom4([4]byte{offer[16], offer[17], offer[18], offer[19]})
	if offerIP.String() != "192.168.100.10" {
		t.Fatalf("expected 192.168.100.10, got %s", offerIP)
	}
	opts := parseDHCPOptions(offer[240:])
	if len(opts[dhcpOptMsgType]) != 1 || opts[dhcpOptMsgType][0] != dhcpMsgOffer {
		t.Fatalf("expected DHCP OFFER msg type")
	}

	ack := srv.HandlePacket(buildClientDHCP(dhcpMsgRequest, xid, mac, offerIP))
	ackOpts := parseDHCPOptions(ack[240:])
	if len(ackOpts[dhcpOptMsgType]) != 1 || ackOpts[dhcpOptMsgType][0] != dhcpMsgAck {
		t.Fatalf("expected DHCP ACK msg type")
	}
	if srv.ActiveLeases() != 1 {
		t.Fatalf("expected 1 active lease, got %d", srv.ActiveLeases())
	}

	// Out-of-pool request from new MAC must receive NAK
	mac2 := [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02}
	nak := srv.HandlePacket(buildClientDHCP(dhcpMsgRequest, xid, mac2, netip.MustParseAddr("10.0.0.5")))
	nakOpts := parseDHCPOptions(nak[240:])
	if len(nakOpts[dhcpOptMsgType]) != 1 || nakOpts[dhcpOptMsgType][0] != dhcpMsgNak {
		t.Fatalf("expected DHCP NAK for out-of-pool IP")
	}

	srv.HandlePacket(buildClientDHCP(dhcpMsgRelease, xid, mac, netip.Addr{}))
	if srv.ActiveLeases() != 0 {
		t.Fatalf("expected 0 leases after RELEASE, got %d", srv.ActiveLeases())
	}
}
