package outbound

import (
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
	"sync"
	"time"

	"github.com/psprt/kwik/pkg/inbound"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// MASQUEOptions configures an IETF MASQUE outbound (RFC 9114 CONNECT + RFC 9298 CONNECT-UDP over HTTP/3).
type MASQUEOptions struct {
	Tag        string
	Server     string
	URI        string // e.g. "https://example.com/.well-known/masque/udp/{target_host}/{target_port}/"
	ServerName string
	ALPN       []string
	Insecure   bool
	Headers    map[string]string
}

// MASQUEOutbound implements RFC 9114 HTTP/3 CONNECT (TCP) and RFC 9298 CONNECT-UDP (capsule/stream fallback).
type MASQUEOutbound struct {
	opts     MASQUEOptions
	endpoint string
	sni      string
	rt       *http3.Transport
	mu       sync.Mutex
	conn     quic.EarlyConnection
}

func NewMASQUEOutbound(opts MASQUEOptions) (*MASQUEOutbound, error) {
	if opts.Server == "" && opts.URI == "" {
		return nil, errors.New("masque: server or uri is required")
	}
	sni := opts.ServerName
	server := opts.Server
	if opts.URI != "" {
		u, err := url.Parse(opts.URI)
		if err != nil {
			return nil, fmt.Errorf("masque: invalid uri: %w", err)
		}
		if sni == "" {
			sni = u.Hostname()
		}
		if server == "" {
			port := u.Port()
			if port == "" {
				port = "443"
			}
			server = net.JoinHostPort(u.Hostname(), port)
		}
	}
	if sni == "" {
		if h, _, err := net.SplitHostPort(server); err == nil {
			sni = h
		}
	}
	alpn := opts.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	tlsCfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: opts.Insecure,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         alpn,
	}
	qCfg := &quic.Config{
		EnableDatagrams: true,
		KeepAlivePeriod: 15 * time.Second,
		MaxIdleTimeout:  60 * time.Second,
	}
	rt := &http3.Transport{
		TLSClientConfig: tlsCfg,
		QUICConfig:      qCfg,
	}
	return &MASQUEOutbound{
		opts:     opts,
		endpoint: server,
		sni:      sni,
		rt:       rt,
	}, nil
}

func (m *MASQUEOutbound) Tag() string { return m.opts.Tag }

func (m *MASQUEOutbound) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rt != nil {
		return m.rt.Close()
	}
	return nil
}

func (m *MASQUEOutbound) expandTemplate(target string) (string, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return "", err
	}
	tmpl := m.opts.URI
	if tmpl == "" {
		tmpl = fmt.Sprintf("https://%s/.well-known/masque/udp/{target_host}/{target_port}/", m.sni)
	}
	out := strings.ReplaceAll(tmpl, "{target_host}", url.PathEscape(host))
	out = strings.ReplaceAll(out, "{target_port}", url.PathEscape(port))
	return out, nil
}

func (m *MASQUEOutbound) DialTCP(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	pr, pw := io.Pipe()
	req := &http.Request{
		Method: http.MethodConnect,
		URL: &url.URL{
			Scheme: "https",
			Host:   m.endpoint,
			Opaque: target,
		},
		Host:   target,
		Header: make(http.Header),
		Body:   pr,
	}
	req = req.WithContext(ctx)
	for k, v := range m.opts.Headers {
		req.Header.Set(k, v)
	}
	resp, err := m.rt.RoundTrip(req)
	if err != nil {
		_ = pw.Close()
		_ = pr.Close()
		return nil, fmt.Errorf("masque CONNECT %s: %w", target, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		_ = pw.Close()
		_ = pr.Close()
		return nil, fmt.Errorf("masque CONNECT rejected: HTTP %d", resp.StatusCode)
	}
	return &naiveStream{r: resp.Body, w: pw}, nil
}

type masqueUDP struct {
	mu     sync.Mutex
	m      *MASQUEOutbound
	target string
	r      io.ReadCloser
	w      *io.PipeWriter
}

func (m *MASQUEOutbound) OpenUDP(ctx context.Context) (inbound.UDPHandler, error) {
	return &masqueUDP{m: m}, nil
}

func (u *masqueUDP) ensureTunnel(target string) error {
	if u.r != nil && u.target == target {
		return nil
	}
	expanded, err := u.m.expandTemplate(target)
	if err != nil {
		return err
	}
	parsed, err := url.Parse(expanded)
	if err != nil {
		return err
	}
	// Dial explicitly against m.endpoint when template host differs.
	parsed.Host = u.m.endpoint
	pr, pw := io.Pipe()
	req := &http.Request{
		Method: http.MethodConnect,
		Proto:  "HTTP/3",
		URL:    parsed,
		Host:   u.m.sni,
		Header: make(http.Header),
		Body:   pr,
	}
	// RFC 9298 Extended CONNECT for UDP capsules.
	req.Header.Set("Capsule-Protocol", "?1")
	req.Header.Set("Upgrade", "connect-udp")
	for k, v := range u.m.opts.Headers {
		req.Header.Set(k, v)
	}
	resp, err := u.m.rt.RoundTrip(req)
	if err != nil {
		_ = pw.Close()
		_ = pr.Close()
		return fmt.Errorf("masque CONNECT-UDP %s: %w", target, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		_ = pw.Close()
		_ = pr.Close()
		return fmt.Errorf("masque CONNECT-UDP rejected: HTTP %d", resp.StatusCode)
	}
	u.target = target
	u.r = resp.Body
	u.w = pw
	return nil
}

// SendTo encodes an RFC 9297 DATAGRAM capsule (type=0x00, varint len, contextID=0x00, payload).
func (u *masqueUDP) SendTo(addr string, data []byte) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if err := u.ensureTunnel(addr); err != nil {
		return err
	}
	payloadLen := 1 + len(data)
	var hdr [16]byte
	hdr[0] = 0x00 // DATAGRAM capsule type
	n := binary.PutUvarint(hdr[1:], uint64(payloadLen))
	hdr[1+n] = 0x00 // Context ID 0
	pkt := make([]byte, 2+n+len(data))
	copy(pkt, hdr[:2+n])
	copy(pkt[2+n:], data)
	_, err := u.w.Write(pkt)
	return err
}

func (u *masqueUDP) RecvFrom() (string, []byte, error) {
	u.mu.Lock()
	r := u.r
	tgt := u.target
	u.mu.Unlock()
	if r == nil {
		return "", nil, io.EOF
	}
	for {
		var tb [1]byte
		if _, err := io.ReadFull(r, tb[:]); err != nil {
			return "", nil, err
		}
		var lb [8]byte
		var ln uint64
		for i := 0; i < 8; i++ {
			if _, err := io.ReadFull(r, lb[i:i+1]); err != nil {
				return "", nil, err
			}
			v, read := binary.Uvarint(lb[:i+1])
			if read > 0 {
				ln = v
				break
			}
		}
		buf := make([]byte, ln)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", nil, err
		}
		if tb[0] == 0x00 && len(buf) >= 1 && buf[0] == 0x00 {
			return tgt, buf[1:], nil
		}
	}
}

func (u *masqueUDP) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.w != nil {
		_ = u.w.Close()
		u.w = nil
	}
	if u.r != nil {
		err := u.r.Close()
		u.r = nil
		return err
	}
	return nil
}
