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
	Host           string
	Path           string
	Mode           string // "stream-one" (default), "stream-up", or "packet-up"
	MaxConns       int    // optional H2 pool cap (0 = disabled unless MaxReuse > 0)
	MaxReuse       int    // optional max streams per pooled H2 conn (0 = unlimited while healthy)
	IdleTimeoutSec int    // optional pooled H2 idle TTL in seconds (default 60s when pooled)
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
	case "stream-up", "streamup":
		return "stream-up"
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

type xhttpRoundTripper interface {
	RoundTrip(req *http.Request) (*http.Response, error)
}

type xhttpPoolEntry struct {
	cc          *http2.ClientConn
	raw         net.Conn
	used        int
	lastUsed    time.Time
	idleTimeout time.Duration
}

type xhttpH2Pool struct {
	mu      sync.Mutex
	buckets map[string][]*xhttpPoolEntry
	dialing map[string]bool
	cond    *sync.Cond
	once    sync.Once
}

var defaultXHTTPPool = &xhttpH2Pool{
	buckets: make(map[string][]*xhttpPoolEntry),
	dialing: make(map[string]bool),
}

func (p *xhttpH2Pool) startReaper() {
	p.once.Do(func() {
		go func() {
			tk := time.NewTicker(30 * time.Second)
			defer tk.Stop()
			for now := range tk.C {
				p.reapIdle(now)
			}
		}()
	})
}

func (p *xhttpH2Pool) reapIdle(now time.Time) {
	var toClose []*xhttpPoolEntry
	p.mu.Lock()
	for key, list := range p.buckets {
		kept := list[:0]
		for _, e := range list {
			idleTTL := e.idleTimeout
			if idleTTL <= 0 {
				idleTTL = 60 * time.Second
			}
			dead := e.cc == nil || e.cc.State().Closed || e.cc.State().Closing
			expired := now.Sub(e.lastUsed) > idleTTL
			if dead || expired {
				toClose = append(toClose, e)
				continue
			}
			kept = append(kept, e)
		}
		if len(kept) == 0 {
			delete(p.buckets, key)
		} else {
			p.buckets[key] = kept
		}
	}
	p.mu.Unlock()
	for _, e := range toClose {
		if e.cc != nil {
			_ = e.cc.Close()
		}
		if e.raw != nil {
			_ = e.raw.Close()
		}
	}
}

func (p *xhttpH2Pool) initCond() {
	if p.cond == nil {
		p.cond = sync.NewCond(&p.mu)
	}
}

func (p *xhttpH2Pool) acquire(ctx context.Context, key string, maxConns, maxReuse int, idleTimeout time.Duration, dialBase func(context.Context) (net.Conn, error)) (*xhttpPoolEntry, error) {
	p.startReaper()
	if maxConns <= 0 {
		maxConns = 1
	}
	if idleTimeout <= 0 {
		idleTimeout = 60 * time.Second
	}
	p.reapIdle(time.Now())
	for {
		p.mu.Lock()
		p.initCond()
		list := p.buckets[key]
		kept := list[:0]
		var picked *xhttpPoolEntry
		now := time.Now()
		for _, e := range list {
			if e.cc == nil || e.cc.State().Closed || e.cc.State().Closing {
				continue
			}
			if now.Sub(e.lastUsed) > idleTimeout {
				continue
			}
			if maxReuse > 0 && e.used >= maxReuse {
				continue
			}
			kept = append(kept, e)
			if picked == nil && e.cc.CanTakeNewRequest() {
				if e.used == 0 || picked == nil || e.used < picked.used {
					picked = e
				}
			}
		}
		p.buckets[key] = kept

		if picked != nil {
			picked.used++
			picked.lastUsed = time.Now()
			picked.idleTimeout = idleTimeout
			p.mu.Unlock()
			return picked, nil
		}

		// If below capacity and no concurrent dial is currently opening a slot, dial one now.
		if len(kept) < maxConns && !p.dialing[key] {
			p.dialing[key] = true
			p.mu.Unlock()

			raw, err := dialBase(ctx)
			if err != nil {
				p.mu.Lock()
				delete(p.dialing, key)
				p.cond.Broadcast()
				p.mu.Unlock()
				return nil, err
			}
			tr := &http2.Transport{AllowHTTP: true}
			cc, err := tr.NewClientConn(raw)
			if err != nil {
				_ = raw.Close()
				p.mu.Lock()
				delete(p.dialing, key)
				p.cond.Broadcast()
				p.mu.Unlock()
				return nil, fmt.Errorf("xhttp h2 pool handshake: %w", err)
			}
			entry := &xhttpPoolEntry{
				cc:          cc,
				raw:         raw,
				used:        1,
				lastUsed:    time.Now(),
				idleTimeout: idleTimeout,
			}
			p.mu.Lock()
			p.buckets[key] = append(p.buckets[key], entry)
			delete(p.dialing, key)
			p.cond.Broadcast()
			p.mu.Unlock()
			return entry, nil
		}

		// If another goroutine is dialing or all slots are saturated, wait briefly.
		if ctx.Err() != nil {
			p.mu.Unlock()
			return nil, ctx.Err()
		}
		waitDone := make(chan struct{})
		go func() {
			p.mu.Lock()
			p.cond.Wait()
			p.mu.Unlock()
			close(waitDone)
		}()
		p.mu.Unlock()
		select {
		case <-waitDone:
		case <-ctx.Done():
			p.mu.Lock()
			p.cond.Broadcast()
			p.mu.Unlock()
			return nil, ctx.Err()
		}
	}
}

func (p *xhttpH2Pool) evict(key string, entry *xhttpPoolEntry) {
	if entry == nil {
		return
	}
	p.mu.Lock()
	list := p.buckets[key]
	out := list[:0]
	for _, e := range list {
		if e != entry {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		delete(p.buckets, key)
	} else {
		p.buckets[key] = out
	}
	p.mu.Unlock()
	if entry.cc != nil {
		_ = entry.cc.Close()
	}
	if entry.raw != nil {
		_ = entry.raw.Close()
	}
}

// DialXHTTPPooled opens an XHTTP stream reusing pooled HTTP/2 ClientConns according to opts.MaxConns / opts.MaxReuse.
// When a pooled stream closes, only the HTTP/2 stream is terminated while the underlying connection remains reusable.
func DialXHTTPPooled(ctx context.Context, poolKey string, dialBase func(context.Context) (net.Conn, error), opts XHTTPOptions) (net.Conn, error) {
	idle := time.Duration(opts.IdleTimeoutSec) * time.Second
	if idle <= 0 {
		idle = 60 * time.Second
	}
	entry, err := defaultXHTTPPool.acquire(ctx, poolKey, opts.MaxConns, opts.MaxReuse, idle, dialBase)
	if err != nil {
		return nil, err
	}
	c, err := dialXHTTPWithRT(ctx, entry.raw, entry.cc, nil, opts, true)
	if err != nil {
		if entry.cc.State().Closed || entry.cc.State().Closing {
			defaultXHTTPPool.evict(poolKey, entry)
		}
		return nil, err
	}
	return c, nil
}

// DialXHTTP opens a pure-Go XHTTP (SplitHTTP) stream over a pre-dialed net.Conn.
// Supports "stream-one" (single bidirectional HTTP/2 POST), "stream-up"
// (persistent GET download paired with persistent streaming POST upload), and
// "packet-up" (persistent GET download paired with sequential POST chunk uploads).
func DialXHTTP(ctx context.Context, conn net.Conn, opts XHTTPOptions) (net.Conn, error) {
	tr := newXHTTPTransport(conn)
	return dialXHTTPWithRT(ctx, conn, tr, tr, opts, false)
}

func dialXHTTPWithRT(ctx context.Context, conn net.Conn, rt xhttpRoundTripper, tr *http2.Transport, opts XHTTPOptions, pooled bool) (net.Conn, error) {
	host := strings.TrimSpace(opts.Host)
	if host == "" {
		host = "localhost"
	}
	path := normalizeXHTTPPath(opts.Path)
	mode := normalizeXHTTPMode(opts.Mode)
	cleanupOnErr := func() {
		if !pooled && tr != nil {
			tr.CloseIdleConnections()
		}
	}

	if mode == "stream-up" {
		sid := newXHTTPSessionID()
		pad := randomXHTTPPadding()
		getURL := fmt.Sprintf("https://%s%s/%s?x_padding=%s", host, path, sid, url.QueryEscape(pad[:min(len(pad), 120)]))
		getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, getURL, nil)
		if err != nil {
			cleanupOnErr()
			return nil, err
		}
		getReq.Header.Set("X-Padding", pad)
		getReq.Header.Set("Cache-Control", "no-store")
		getReq.Header.Set("Accept", "application/octet-stream")

		getResp, err := rt.RoundTrip(getReq)
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("xhttp stream-up GET: %w", err)
		}
		if getResp.StatusCode != http.StatusOK {
			_ = getResp.Body.Close()
			cleanupOnErr()
			return nil, fmt.Errorf("xhttp stream-up GET unexpected status %d", getResp.StatusCode)
		}

		pr, pw := io.Pipe()
		padUp := randomXHTTPPadding()
		postURL := fmt.Sprintf("https://%s%s/%s?x_padding=%s", host, path, sid, url.QueryEscape(padUp[:min(len(padUp), 120)]))
		postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, postURL, pr)
		if err != nil {
			_ = pr.Close()
			_ = pw.Close()
			_ = getResp.Body.Close()
			cleanupOnErr()
			return nil, err
		}
		postReq.Header.Set("Content-Type", "application/octet-stream")
		postReq.Header.Set("Cache-Control", "no-store")
		postReq.Header.Set("X-Padding", padUp)

		postResp, err := rt.RoundTrip(postReq)
		if err != nil {
			_ = pr.Close()
			_ = pw.Close()
			_ = getResp.Body.Close()
			cleanupOnErr()
			return nil, fmt.Errorf("xhttp stream-up POST: %w", err)
		}
		if postResp.StatusCode != http.StatusOK && postResp.StatusCode != http.StatusNoContent {
			_ = postResp.Body.Close()
			_ = pr.Close()
			_ = pw.Close()
			_ = getResp.Body.Close()
			cleanupOnErr()
			return nil, fmt.Errorf("xhttp stream-up POST unexpected status %d", postResp.StatusCode)
		}
		return &xhttpStreamOneConn{
			raw:     conn,
			tr:      tr,
			pw:      pw,
			rc:      getResp.Body,
			extraRC: postResp.Body,
			pooled:  pooled,
		}, nil
	}

	if mode == "packet-up" {
		sid := newXHTTPSessionID()
		pad := randomXHTTPPadding()
		getURL := fmt.Sprintf("https://%s%s/%s?x_padding=%s", host, path, sid, url.QueryEscape(pad[:min(len(pad), 120)]))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, getURL, nil)
		if err != nil {
			cleanupOnErr()
			return nil, err
		}
		req.Header.Set("X-Padding", pad)
		req.Header.Set("Cache-Control", "no-store")
		req.Header.Set("Accept", "application/octet-stream")

		resp, err := rt.RoundTrip(req)
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("xhttp packet-up GET: %w", err)
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			cleanupOnErr()
			return nil, fmt.Errorf("xhttp packet-up GET unexpected status %d", resp.StatusCode)
		}
		return &xhttpPacketUpConn{
			ctx:    ctx,
			raw:    conn,
			rt:     rt,
			tr:     tr,
			host:   host,
			path:   path,
			sid:    sid,
			rc:     resp.Body,
			pooled: pooled,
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
		cleanupOnErr()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("X-Padding", pad)

	resp, err := rt.RoundTrip(req)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		cleanupOnErr()
		return nil, fmt.Errorf("xhttp stream-one POST: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = pr.Close()
		_ = pw.Close()
		cleanupOnErr()
		return nil, fmt.Errorf("xhttp stream-one POST unexpected status %d", resp.StatusCode)
	}
	return &xhttpStreamOneConn{
		raw:    conn,
		tr:     tr,
		pw:     pw,
		rc:     resp.Body,
		pooled: pooled,
	}, nil
}

type xhttpStreamOneConn struct {
	raw     net.Conn
	tr      *http2.Transport
	pw      *io.PipeWriter
	rc      io.ReadCloser
	extraRC io.ReadCloser
	pooled  bool
	closed  atomic.Bool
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
	if c.extraRC != nil {
		_ = c.extraRC.Close()
	}
	if c.pooled {
		return nil
	}
	if c.tr != nil {
		c.tr.CloseIdleConnections()
	}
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
	rt     xhttpRoundTripper
	tr     *http2.Transport
	host   string
	path   string
	sid    string
	rc     io.ReadCloser
	pooled bool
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
		resp, err := c.rt.RoundTrip(req)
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
	if c.pooled {
		return nil
	}
	if c.tr != nil {
		c.tr.CloseIdleConnections()
	}
	return c.raw.Close()
}

func (c *xhttpPacketUpConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *xhttpPacketUpConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *xhttpPacketUpConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *xhttpPacketUpConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *xhttpPacketUpConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

// NewXHTTPHandler returns an http.Handler supporting stream-one (POST /path),
// stream-up (GET /path/{sid} + persistent streaming POST /path/{sid}),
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

		// stream-up / packet-up download: GET {base}/{sid}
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

		// stream-up upload: persistent streaming POST {base}/{sid}
		if len(parts) == 1 && r.Method == http.MethodPost && parts[0] != "" {
			sid := parts[0]
			fl, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "streaming unsupported", http.StatusInternalServerError)
				return
			}
			sess := getOrCreate(sid)
			if sess.closed.Load() {
				http.Error(w, "session closed", http.StatusGone)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Padding", randomXHTTPPadding())
			w.WriteHeader(http.StatusOK)
			fl.Flush()

			_, err := io.Copy(sess.pw, r.Body)
			if err != nil && !errors.Is(err, io.ErrClosedPipe) {
				_ = sess.pw.CloseWithError(err)
			}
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
	c.wMu.Lock()
	c.closed.Store(true)
	c.wMu.Unlock()
	return c.r.Close()
}
func (c *xhttpServerConn) LocalAddr() net.Addr                { return dummyAddr("xhttp-server") }
func (c *xhttpServerConn) RemoteAddr() net.Addr               { return dummyAddr("xhttp-client") }
func (c *xhttpServerConn) SetDeadline(_ time.Time) error      { return nil }
func (c *xhttpServerConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *xhttpServerConn) SetWriteDeadline(_ time.Time) error { return nil }
