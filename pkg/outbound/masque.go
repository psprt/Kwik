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
		Dial: func(ctx context.Context, addr string, tc *tls.Config, qc *quic.Config) (quic.EarlyConnection, error) {
			return DialQUICEarly(ctx, addr, tc, qc)
		},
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

// appendQUICVarint encodes v using RFC 9000 Section 16 variable-length integer encoding.
func appendQUICVarint(dst []byte, v uint64) ([]byte, error) {
	switch {
	case v <= 63:
		return append(dst, byte(v)), nil
	case v <= 16383:
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(v)|0x4000)
		return append(dst, b[:]...), nil
	case v <= 1073741823:
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(v)|0x80000000)
		return append(dst, b[:]...), nil
	case v <= 4611686018427387903:
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], v|0xC000000000000000)
		return append(dst, b[:]...), nil
	default:
		return nil, fmt.Errorf("quic varint overflow: %d", v)
	}
}

// readQUICVarint decodes an RFC 9000 Section 16 variable-length integer from r.
func readQUICVarint(r io.Reader) (uint64, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return 0, err
	}
	prefix := first[0] >> 6
	length := 1 << prefix
	val := uint64(first[0] & 0x3f)
	if length == 1 {
		return val, nil
	}
	var rest [7]byte
	if _, err := io.ReadFull(r, rest[:length-1]); err != nil {
		return 0, err
	}
	for i := 0; i < length-1; i++ {
		val = (val << 8) | uint64(rest[i])
	}
	return val, nil
}

// SendTo encodes an RFC 9297 DATAGRAM capsule (type=0x00, RFC 9000 varint len, contextID=0x00, payload).
func (u *masqueUDP) SendTo(addr string, data []byte) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if err := u.ensureTunnel(addr); err != nil {
		return err
	}
	payloadLen := uint64(1 + len(data))
	pkt := make([]byte, 0, 1+8+1+len(data))
	var err error
	pkt, err = appendQUICVarint(pkt, 0x00) // DATAGRAM capsule type
	if err != nil {
		return err
	}
	pkt, err = appendQUICVarint(pkt, payloadLen)
	if err != nil {
		return err
	}
	pkt = append(pkt, 0x00) // Context ID 0
	pkt = append(pkt, data...)
	_, err = u.w.Write(pkt)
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
		capType, err := readQUICVarint(r)
		if err != nil {
			return "", nil, err
		}
		ln, err := readQUICVarint(r)
		if err != nil {
			return "", nil, err
		}
		if ln > 16*1024*1024 {
			return "", nil, fmt.Errorf("masque capsule too large: %d", ln)
		}
		// RFC 9297: skip unknown capsule types gracefully.
		if capType != 0x00 {
			if _, err := io.CopyN(io.Discard, r, int64(ln)); err != nil {
				return "", nil, err
			}
			continue
		}
		buf := make([]byte, ln)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", nil, err
		}
		if len(buf) >= 1 {
			ctxID, n := readQUICVarintBytes(buf)
			if n > 0 && ctxID == 0 {
				return tgt, buf[n:], nil
			}
		}
	}
}

func readQUICVarintBytes(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	length := 1 << (b[0] >> 6)
	if len(b) < length {
		return 0, 0
	}
	val := uint64(b[0] & 0x3f)
	for i := 1; i < length; i++ {
		val = (val << 8) | uint64(b[i])
	}
	return val, length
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
