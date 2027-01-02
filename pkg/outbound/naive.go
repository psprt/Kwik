package outbound

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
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
	"github.com/psprt/kwik/pkg/transport"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

// NaiveOptions configures a NaiveProxy-compatible HTTPS (HTTP/2) or QUIC (HTTP/3) outbound.
type NaiveOptions struct {
	Tag                 string
	Server              string
	ServerName          string
	Username            string
	Password            string
	Fingerprint         string
	Insecure            bool
	QUIC                bool
	ExtraHeaders        map[string]string
	InsecureConcurrency int
	UDPOverTCP          bool
	Outer               transport.OuterOptions
}

// NaiveOutbound implements NaiveProxy-compatible CONNECT tunneling over HTTP/2 or HTTP/3
// with Chrome-style padding negotiation headers and optional detour chaining.
type NaiveOutbound struct {
	opts     NaiveOptions
	authHdr  string
	h2Client *http.Client
	h3RT     *http3.Transport
	mu       sync.Mutex
}

func NewNaiveOutbound(opts NaiveOptions) (*NaiveOutbound, error) {
	if opts.Server == "" {
		return nil, errors.New("naive: server is required")
	}
	authHdr := ""
	if opts.Username != "" || opts.Password != "" {
		authHdr = "Basic " + base64.StdEncoding.EncodeToString([]byte(opts.Username+":"+opts.Password))
	}
	n := &NaiveOutbound{opts: opts, authHdr: authHdr}
	sni := opts.ServerName
	if sni == "" {
		if h, _, err := net.SplitHostPort(opts.Server); err == nil {
			sni = h
		}
	}
	if opts.QUIC {
		n.h3RT = &http3.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         sni,
				InsecureSkipVerify: opts.Insecure,
				MinVersion:         tls.VersionTLS13,
				NextProtos:         []string{"h3"},
			},
			QUICConfig: &quic.Config{
				KeepAlivePeriod: 15 * time.Second,
				MaxIdleTimeout:  60 * time.Second,
			},
		}
	} else {
		outer := opts.Outer
		if outer.Transport == "" {
			outer.Transport = "tls"
		}
		if outer.ServerName == "" {
			outer.ServerName = sni
		}
		outer.Insecure = opts.Insecure
		if len(outer.ALPN) == 0 {
			outer.ALPN = []string{"h2"}
		}
		n.h2Client = &http.Client{
			Transport: &http2.Transport{
				DialTLSContext: func(ctx context.Context, _, addr string, _ *tls.Config) (net.Conn, error) {
					return transport.DialOuterStream(ctx, addr, outer)
				},
			},
		}
	}
	return n, nil
}

func (n *NaiveOutbound) Tag() string { return n.opts.Tag }

func (n *NaiveOutbound) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.h2Client != nil {
		n.h2Client.CloseIdleConnections()
	}
	if n.h3RT != nil {
		_ = n.h3RT.Close()
	}
	return nil
}

func randomNaivePadding() string {
	var b [24]byte
	_, _ = rand.Read(b[:])
	// NaiveProxy uses non-Huffman printable ASCII padding header values.
	const chars = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	out := make([]byte, len(b))
	for i := range b {
		out[i] = chars[int(b[i])%len(chars)]
	}
	return string(out)
}

func (n *NaiveOutbound) DialTCP(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	pr, pw := io.Pipe()
	reqURL := &url.URL{
		Scheme: "https",
		Host:   n.opts.Server,
		Opaque: target,
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    reqURL,
		Host:   target,
		Header: make(http.Header),
		Body:   pr,
	}
	req = req.WithContext(ctx)
	if n.authHdr != "" {
		req.Header.Set("Proxy-Authorization", n.authHdr)
	}
	// NaiveProxy padding negotiation headers
	req.Header.Set("Padding", randomNaivePadding())
	req.Header.Set("Padding-Type-Request", "0, 1")
	for k, v := range n.opts.ExtraHeaders {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}

	var resp *http.Response
	var err error
	if n.opts.QUIC {
		resp, err = n.h3RT.RoundTrip(req)
	} else {
		resp, err = n.h2Client.Do(req)
	}
	if err != nil {
		_ = pw.Close()
		_ = pr.Close()
		return nil, fmt.Errorf("naive CONNECT %s: %w", target, err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = pw.Close()
		_ = pr.Close()
		return nil, fmt.Errorf("naive CONNECT rejected: HTTP %d", resp.StatusCode)
	}
	if ptr := strings.TrimSpace(resp.Header.Get("Padding-Type-Response")); ptr != "" && ptr != "0" && ptr != "1" {
		_ = resp.Body.Close()
		_ = pw.Close()
		_ = pr.Close()
		return nil, fmt.Errorf("naive CONNECT unsupported Padding-Type-Response %q", ptr)
	}
	return &naiveStream{r: resp.Body, w: pw}, nil
}

type naiveStream struct {
	r io.ReadCloser
	w *io.PipeWriter
}

func (s *naiveStream) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *naiveStream) Write(p []byte) (int, error) { return s.w.Write(p) }
func (s *naiveStream) Close() error {
	_ = s.w.Close()
	return s.r.Close()
}

type naiveUoT struct {
	mu     sync.Mutex
	stream io.ReadWriteCloser
	n      *NaiveOutbound
}

func (n *NaiveOutbound) OpenUDP(ctx context.Context) (inbound.UDPHandler, error) {
	if !n.opts.UDPOverTCP {
		return nil, errors.New("naive: enable udp_over_tcp for UDP relay")
	}
	st, err := n.DialTCP(ctx, anyTLSUoTMagic)
	if err != nil {
		return nil, err
	}
	return &naiveUoT{stream: st, n: n}, nil
}

func (u *naiveUoT) SendTo(addr string, data []byte) error {
	ab, err := EncodeSocksAddr(addr)
	if err != nil {
		return err
	}
	buf := make([]byte, len(ab)+2+len(data))
	copy(buf, ab)
	binary.BigEndian.PutUint16(buf[len(ab):len(ab)+2], uint16(len(data)))
	copy(buf[len(ab)+2:], data)
	u.mu.Lock()
	_, err = u.stream.Write(buf)
	u.mu.Unlock()
	return err
}

func (u *naiveUoT) RecvFrom() (string, []byte, error) {
	addr, err := ReadSocksAddr(u.stream)
	if err != nil {
		return "", nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(u.stream, lb[:]); err != nil {
		return "", nil, err
	}
	buf := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(u.stream, buf); err != nil {
		return "", nil, err
	}
	return addr, buf, nil
}

func (u *naiveUoT) Close() error { return u.stream.Close() }
