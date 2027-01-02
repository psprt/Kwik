package transport

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

const (
	xhttpMaxChunk   = 32 * 1024
	xhttpMinPadding = 100
	xhttpMaxPadding = 1000
	xhttpPadChars   = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_"
)

// XHTTPOptions configures a pure-Go XHTTP (SplitHTTP) client stream.
type XHTTPOptions struct {
	Host string
	Path string
	Mode string // "stream-one" (default) or "packet-up"
}

// randomXHTTPPadding generates an ASCII padding string of length [100, 1000]
// matching SplitHTTP X-Padding traffic-shaping behavior.
func randomXHTTPPadding() string {
	span := big.NewInt(xhttpMaxPadding - xhttpMinPadding + 1)
	nBig, err := rand.Int(rand.Reader, span)
	padLen := xhttpMinPadding
	if err == nil {
		padLen += int(nBig.Int64())
	}
	raw := make([]byte, padLen)
	_, _ = rand.Read(raw)
	out := make([]byte, padLen)
	for i, b := range raw {
		out[i] = xhttpPadChars[int(b)%len(xhttpPadChars)]
	}
	return string(out)
}

func normalizeXHTTPPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/xhttp"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimRight(p, "/")
}

func normalizeXHTTPMode(m string) string {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case "packet-up", "packetup":
		return "packet-up"
	default:
		return "stream-one"
	}
}

func newXHTTPTransport(conn net.Conn) *http2.Transport {
	return &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(_ context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			return conn, nil
		},
	}
}

func newXHTTPSessionID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// DialXHTTP opens a pure-Go XHTTP (SplitHTTP) stream over a pre-dialed net.Conn.
// Supports "stream-one" (single bidirectional HTTP/2 POST) and "packet-up"
// (persistent GET download paired with sequential POST chunk uploads).
func DialXHTTP(ctx context.Context, conn net.Conn, opts XHTTPOptions) (net.Conn, error) {
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		host = "localhost"
	}
	path := normalizeXHTTPPath(opts.Path)
	mode := normalizeXHTTPMode(opts.Mode)
	tr := newXHTTPTransport(conn)

	if mode == "packet-up" {
		sid := newXHTTPSessionID()
		pad := randomXHTTPPadding()
		getURL := fmt.Sprintf("https://%s%s/%s?x_padding=%s", host, path, sid, url.QueryEscape(pad[:min(len(pad), 120)]))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, getURL, nil)
		if err != nil {
			tr.CloseIdleConnections()
			return nil, err
		}
		req.Header.Set("X-Padding", pad)
		req.Header.Set("Cache-Control", "no-store")
		req.Header.Set("Accept", "application/octet-stream")

		resp, err := tr.RoundTrip(req)
		if err != nil {
			tr.CloseIdleConnections()
			return nil, fmt.Errorf("xhttp packet-up GET: %w", err)
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			tr.CloseIdleConnections()
			return nil, fmt.Errorf("xhttp packet-up GET unexpected status %d", resp.StatusCode)
		}
		return &xhttpPacketUpConn{
			ctx:  ctx,
			raw:  conn,
			tr:   tr,
			host: host,
			path: path,
			sid:  sid,
			rc:   resp.Body,
		}, nil
	}

	// stream-one: single bidirectional HTTP/2 POST
	pr, pw := io.Pipe()
	pad := randomXHTTPPadding()
	postURL := fmt.Sprintf("https://%s%s?x_padding=%s", host, path, url.QueryEscape(pad[:min(len(pad), 120)]))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, postURL, pr)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		tr.CloseIdleConnections()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("X-Padding", pad)

	resp, err := tr.RoundTrip(req)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("xhttp stream-one POST: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = pr.Close()
		_ = pw.Close()
		tr.CloseIdleConnections()
		return nil, fmt.Errorf("xhttp stream-one POST unexpected status %d", resp.StatusCode)
	}
	return &xhttpStreamOneConn{
		raw: conn,
		tr:  tr,
		pw:  pw,
		rc:  resp.Body,
	}, nil
}

type xhttpStreamOneConn struct {
	raw    net.Conn
	tr     *http2.Transport
	pw     *io.PipeWriter
	rc     io.ReadCloser
	closed atomic.Bool
}

func (c *xhttpStreamOneConn) Read(p []byte) (int, error)  { return c.rc.Read(p) }
func (c *xhttpStreamOneConn) Write(p []byte) (int, error) { return c.pw.Write(p) }

func (c *xhttpStreamOneConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	_ = c.pw.Close()
	if c.rc != nil {
		_ = c.rc.Close()
	}
	c.tr.CloseIdleConnections()
	return c.raw.Close()
}

func (c *xhttpStreamOneConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *xhttpStreamOneConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *xhttpStreamOneConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *xhttpStreamOneConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *xhttpStreamOneConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

type xhttpPacketUpConn struct {
	ctx    context.Context
	raw    net.Conn
	tr     *http2.Transport
	host   string
	path   string
	sid    string
	rc     io.ReadCloser
	wMu    sync.Mutex
	seq    uint64
	closed atomic.Bool
}

func (c *xhttpPacketUpConn) Read(p []byte) (int, error) {
	return c.rc.Read(p)
}

func (c *xhttpPacketUpConn) Write(p []byte) (int, error) {
	c.wMu.Lock()
	defer c.wMu.Unlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	total := 0
	for off := 0; off < len(p); off += xhttpMaxChunk {
		end := off + xhttpMaxChunk
		if end > len(p) {
			end = len(p)
		}
		chunk := p[off:end]
		seq := c.seq
		c.seq++
		u := fmt.Sprintf("https://%s%s/%s/%d", c.host, c.path, c.sid, seq)
		req, err := http.NewRequestWithContext(c.ctx, http.MethodPost, u, strings.NewReader(string(chunk)))
		if err != nil {
			return total, err
		}
		req.ContentLength = int64(len(chunk))
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Cache-Control", "no-store")
		req.Header.Set("X-Padding", randomXHTTPPadding())
		resp, err := c.tr.RoundTrip(req)
		if err != nil {
			return total, fmt.Errorf("xhttp packet-up POST seq=%d: %w", seq, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
			return total, fmt.Errorf("xhttp packet-up POST seq=%d status=%d", seq, resp.StatusCode)
		}
		total += len(chunk)
	}
	return total, nil
}

func (c *xhttpPacketUpConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	if c.rc != nil {
		_ = c.rc.Close()
	}
	c.tr.CloseIdleConnections()
	return c.raw.Close()
}

func (c *xhttpPacketUpConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *xhttpPacketUpConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *xhttpPacketUpConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *xhttpPacketUpConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *xhttpPacketUpConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

// NewXHTTPHandler returns an http.Handler supporting both stream-one (POST /path)
// and packet-up (GET /path/{sid} + sequential POST /path/{sid}/{seq}) for servers/tests.
func NewXHTTPHandler(basePath string, onStream func(net.Conn)) http.Handler {
	base := normalizeXHTTPPath(basePath)
	type packetSession struct {
		pr       *io.PipeReader
		pw       *io.PipeWriter
		wMu      sync.Mutex
		nextSeq  uint64
		pending  map[uint64][]byte
		closed   atomic.Bool
		lastSeen time.Time
	}
	var mu sync.Mutex
	sessions := make(map[string]*packetSession)

	getOrCreate := func(sid string) *packetSession {
		mu.Lock()
		defer mu.Unlock()
		if s, ok := sessions[sid]; ok {
			s.lastSeen = time.Now()
			return s
		}
		pr, pw := io.Pipe()
		s := &packetSession{
			pr:       pr,
			pw:       pw,
			pending:  make(map[uint64][]byte),
			lastSeen: time.Now(),
		}
		sessions[sid] = s
		return s
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimRight(r.URL.Path, "/")
		if p == "" {
			p = "/"
		}
		// stream-one: POST {base}
		if p == base && r.Method == http.MethodPost {
			fl, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "streaming unsupported", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Padding", randomXHTTPPadding())
			w.WriteHeader(http.StatusOK)
			fl.Flush()

			c := &xhttpServerConn{r: r.Body, w: w, fl: fl}
			onStream(c)
			return
		}

		if !strings.HasPrefix(p, base+"/") {
			http.NotFound(w, r)
			return
		}
		rest := strings.TrimPrefix(p, base+"/")
		parts := strings.Split(rest, "/")

		// packet-up download: GET {base}/{sid}
		if len(parts) == 1 && r.Method == http.MethodGet && parts[0] != "" {
			sid := parts[0]
			fl, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "streaming unsupported", http.StatusInternalServerError)
				return
			}
			sess := getOrCreate(sid)
			defer func() {
				sess.closed.Store(true)
				_ = sess.pw.Close()
				_ = sess.pr.Close()
				mu.Lock()
				delete(sessions, sid)
				mu.Unlock()
			}()
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Padding", randomXHTTPPadding())
			w.WriteHeader(http.StatusOK)
			fl.Flush()

			c := &xhttpServerConn{r: sess.pr, w: w, fl: fl}
			onStream(c)
			return
		}

		// packet-up upload: POST {base}/{sid}/{seq}
		if len(parts) == 2 && r.Method == http.MethodPost && parts[0] != "" {
			sid := parts[0]
			seq, err := strconv.ParseUint(parts[1], 10, 64)
			if err != nil {
				http.Error(w, "invalid seq", http.StatusBadRequest)
				return
			}
			body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
			if err != nil {
				http.Error(w, "read body", http.StatusBadRequest)
				return
			}
			sess := getOrCreate(sid)
			if sess.closed.Load() {
				http.Error(w, "session closed", http.StatusGone)
				return
			}
			sess.wMu.Lock()
			sess.pending[seq] = body
			var flushErr error
			for {
				chunk, ok := sess.pending[sess.nextSeq]
				if !ok {
					break
				}
				delete(sess.pending, sess.nextSeq)
				sess.nextSeq++
				if len(chunk) > 0 {
					if _, werr := sess.pw.Write(chunk); werr != nil {
						flushErr = werr
						break
					}
				}
			}
			sess.wMu.Unlock()
			if flushErr != nil && !errors.Is(flushErr, io.ErrClosedPipe) {
				http.Error(w, "pipe error", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Padding", randomXHTTPPadding())
			w.WriteHeader(http.StatusOK)
			return
		}

		http.NotFound(w, r)
	})
}

type xhttpServerConn struct {
	r      io.ReadCloser
	w      io.Writer
	fl     http.Flusher
	wMu    sync.Mutex
	closed atomic.Bool
}

func (c *xhttpServerConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func (c *xhttpServerConn) Write(p []byte) (int, error) {
	c.wMu.Lock()
	defer c.wMu.Unlock()
	if c.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	n, err := c.w.Write(p)
	if n > 0 {
		c.fl.Flush()
	}
	return n, err
}

func (c *xhttpServerConn) Close() error {
	c.closed.Store(true)
	return c.r.Close()
}
func (c *xhttpServerConn) LocalAddr() net.Addr                { return dummyAddr("xhttp-server") }
func (c *xhttpServerConn) RemoteAddr() net.Addr               { return dummyAddr("xhttp-client") }
func (c *xhttpServerConn) SetDeadline(_ time.Time) error      { return nil }
func (c *xhttpServerConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *xhttpServerConn) SetWriteDeadline(_ time.Time) error { return nil }
