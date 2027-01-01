package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
)

// DialContextFunc is an optional custom dialer used to route DNS upstream queries through a detour outbound.
type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// ForwardUpstream sends a raw RFC 1035 DNS wire query over plain UDP, TCP, DoT (tls://),
// DoH (https://), or DoQ (quic://).
func ForwardUpstream(addr string, query []byte, timeout time.Duration, insecure bool) ([]byte, error) {
	return ForwardUpstreamWithDial(addr, query, timeout, insecure, nil)
}

// ForwardUpstreamWithDial is like ForwardUpstream but accepts an optional DialContextFunc for detour routing.
func ForwardUpstreamWithDial(addr string, query []byte, timeout time.Duration, insecure bool, dialCtx DialContextFunc) ([]byte, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	a := strings.TrimSpace(addr)
	if a == "" {
		a = "223.5.5.5:53"
	}
	lower := strings.ToLower(a)
	switch {
	case strings.HasPrefix(lower, "https://"), strings.HasPrefix(lower, "http://"):
		return forwardDoH(a, query, timeout, insecure, dialCtx)
	case strings.HasPrefix(lower, "tls://"):
		return forwardDoT(strings.TrimPrefix(a, "tls://"), query, timeout, insecure, dialCtx)
	case strings.HasPrefix(lower, "tcp://"):
		return forwardTCP(strings.TrimPrefix(a, "tcp://"), query, timeout, dialCtx)
	case strings.HasPrefix(lower, "quic://"):
		return forwardDoQ(strings.TrimPrefix(a, "quic://"), query, timeout, insecure)
	case strings.HasPrefix(lower, "udp://"):
		return forwardUDP(strings.TrimPrefix(a, "udp://"), query, timeout, dialCtx)
	default:
		return forwardUDP(a, query, timeout, dialCtx)
	}
}

func ensurePort(hostPort, defaultPort string) string {
	if _, _, err := net.SplitHostPort(hostPort); err == nil {
		return hostPort
	}
	return net.JoinHostPort(strings.Trim(hostPort, "[]"), defaultPort)
}

func forwardUDP(addr string, query []byte, timeout time.Duration, dialCtx DialContextFunc) ([]byte, error) {
	addr = ensurePort(addr, "53")
	var conn net.Conn
	var err error
	if dialCtx != nil {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		conn, err = dialCtx(ctx, "udp", addr)
	} else {
		conn, err = net.DialTimeout("udp", addr, timeout)
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func forwardTCP(target string, query []byte, timeout time.Duration, dialCtx DialContextFunc) ([]byte, error) {
	target = ensurePort(target, "53")
	var conn net.Conn
	var err error
	if dialCtx != nil {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		conn, err = dialCtx(ctx, "tcp", target)
	} else {
		conn, err = net.DialTimeout("tcp", target, timeout)
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	rLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if rLen == 0 || rLen > 65535 {
		return nil, errors.New("dns: invalid TCP response length")
	}
	resp := make([]byte, rLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// forwardDoT implements RFC 7858 DNS-over-TLS (2-byte length-prefixed framing).
func forwardDoT(target string, query []byte, timeout time.Duration, insecure bool, dialCtx DialContextFunc) ([]byte, error) {
	if idx := strings.IndexByte(target, '/'); idx >= 0 {
		target = target[:idx]
	}
	target = ensurePort(target, "853")
	host, _, _ := net.SplitHostPort(target)
	tlsCfg := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure,
	}
	var conn net.Conn
	var err error
	if dialCtx != nil {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		raw, rErr := dialCtx(ctx, "tcp", target)
		if rErr != nil {
			return nil, rErr
		}
		tc := tls.Client(raw, tlsCfg)
		if hErr := tc.HandshakeContext(ctx); hErr != nil {
			_ = raw.Close()
			return nil, hErr
		}
		conn = tc
	} else {
		dialer := &net.Dialer{Timeout: timeout}
		conn, err = tls.DialWithDialer(dialer, "tcp", target, tlsCfg)
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	rLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if rLen == 0 || rLen > 65535 {
		return nil, errors.New("dns: invalid DoT response length")
	}
	resp := make([]byte, rLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

// forwardDoH implements RFC 8484 DNS-over-HTTPS (POST application/dns-message).
func forwardDoH(endpoint string, query []byte, timeout time.Duration, insecure bool, dialCtx DialContextFunc) ([]byte, error) {
	if _, err := url.ParseRequestURI(endpoint); err != nil {
		return nil, fmt.Errorf("invalid DoH URL %q: %w", endpoint, err)
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: insecure,
		},
	}
	if dialCtx != nil {
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialCtx(ctx, network, addr)
		}
	}
	client := &http.Client{Timeout: timeout, Transport: tr}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH upstream returned HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 65535))
}

// forwardDoQ implements RFC 9250 DNS-over-QUIC (2-byte length-prefixed framing over QUIC stream).
func forwardDoQ(target string, query []byte, timeout time.Duration, insecure bool) ([]byte, error) {
	if idx := strings.IndexByte(target, '/'); idx >= 0 {
		target = target[:idx]
	}
	target = ensurePort(target, "853")
	host, _, _ := net.SplitHostPort(target)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := quic.DialAddr(ctx, target, &tls.Config{
		ServerName:         host,
		NextProtos:         []string{"doq"},
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: insecure,
	}, &quic.Config{HandshakeIdleTimeout: timeout})
	if err != nil {
		return nil, err
	}
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	_ = stream.SetDeadline(time.Now().Add(timeout))
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := stream.Write(frame); err != nil {
		return nil, err
	}
	_ = stream.Close()
	var lenBuf [2]byte
	if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
		return nil, err
	}
	rLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if rLen == 0 || rLen > 65535 {
		return nil, errors.New("dns: invalid DoQ response length")
	}
	resp := make([]byte, rLen)
	if _, err := io.ReadFull(stream, resp); err != nil {
		return nil, err
	}
	return resp, nil
}
