package outbound

import (
	"context"
	"crypto/tls"
	"net"

	"github.com/quic-go/quic-go"
)

// DialQUIC opens a QUIC connection over a socket configured with ListenConfig()
// so Linux SO_MARK (routing_mark) and Android VpnService.protect apply to UDP/443
// packets and prevent routing loops in TUN/TPROXY/REDIRECT modes.
func DialQUIC(ctx context.Context, addr string, tlsCfg *tls.Config, qCfg *quic.Config) (quic.Connection, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	netName := "udp6"
	if udpAddr.IP.To4() != nil {
		netName = "udp4"
	}
	pc, err := ListenConfig().ListenPacket(ctx, netName, ":0")
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: pc}
	conn, err := tr.Dial(ctx, udpAddr, tlsCfg, qCfg)
	if err != nil {
		_ = tr.Close()
		_ = pc.Close()
		return nil, err
	}
	context.AfterFunc(conn.Context(), func() {
		_ = tr.Close()
		_ = pc.Close()
	})
	return conn, nil
}

// DialQUICEarly opens a 0-RTT capable QUIC connection over a socket configured
// with ListenConfig() so SO_MARK / VpnService.protect apply properly.
func DialQUICEarly(ctx context.Context, addr string, tlsCfg *tls.Config, qCfg *quic.Config) (quic.EarlyConnection, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	netName := "udp6"
	if udpAddr.IP.To4() != nil {
		netName = "udp4"
	}
	pc, err := ListenConfig().ListenPacket(ctx, netName, ":0")
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: pc}
	conn, err := tr.DialEarly(ctx, udpAddr, tlsCfg, qCfg)
	if err != nil {
		_ = tr.Close()
		_ = pc.Close()
		return nil, err
	}
	context.AfterFunc(conn.Context(), func() {
		_ = tr.Close()
		_ = pc.Close()
	})
	return conn, nil
}
