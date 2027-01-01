package mitm

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Options configures a pure-Go MITM & Rewrite Interceptor.
type Options struct {
	Enabled            bool
	CACertPath         string
	CAKeyPath          string
	AutoGenerateCA     bool
	Hostnames          []string // exact, "*.suffix", "*", and negative "-host" / "-*.suffix"
	SkipVerifyUpstream bool
	CaptureEnabled     bool
	CaptureSensitive   bool
	CaptureLimit       int
	MaxBodyBytes       int64
	Rules              []Rule
}

type hostPattern struct {
	raw      string
	neg      bool
	wildcard bool
	suffix   string // for "*.foo.com" -> ".foo.com"
	exact    string
}

// Interceptor performs selective TLS termination, HTTP/HTTPS rewrite, mock/redirect/reject,
// and ring-buffer request capture while dialing upstream through Kwik's normal outbound dialer.
type Interceptor struct {
	ca                 *RootCA
	enabled            atomic.Bool
	skipVerifyUpstream bool
	captureEnabled     bool
	captureSensitive   bool
	maxBodyBytes       int64
	patterns           []hostPattern
	rulesMu            sync.RWMutex
	rules              []Rule
	captures           *CaptureBuffer
}

// NewInterceptor compiles hostname patterns and rewrite rules and loads/generates the Root CA.
func NewInterceptor(opts Options) (*Interceptor, error) {
	autoGen := opts.AutoGenerateCA || (opts.CACertPath == "" && opts.CAKeyPath == "")
	ca, err := LoadOrGenerateCA(opts.CACertPath, opts.CAKeyPath, autoGen)
	if err != nil {
		return nil, err
	}
	pats := make([]hostPattern, 0, len(opts.Hostnames))
	for _, raw := range opts.Hostnames {
		s := strings.ToLower(strings.TrimSpace(raw))
		if s == "" {
			continue
		}
		hp := hostPattern{raw: s}
		if strings.HasPrefix(s, "-") {
			hp.neg = true
			s = strings.TrimSpace(s[1:])
		}
		if s == "*" {
			hp.wildcard = true
		} else if strings.HasPrefix(s, "*.") {
			hp.suffix = s[1:] // ".example.com"
		} else {
			hp.exact = strings.TrimSuffix(s, ".")
		}
		pats = append(pats, hp)
	}
	compiled := make([]Rule, len(opts.Rules))
	copy(compiled, opts.Rules)
	for i := range compiled {
		if err := compiled[i].Compile(); err != nil {
			return nil, err
		}
	}
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = 2 << 20
	}
	it := &Interceptor{
		ca:                 ca,
		skipVerifyUpstream: opts.SkipVerifyUpstream,
		captureEnabled:     opts.CaptureEnabled,
		captureSensitive:   opts.CaptureSensitive,
		maxBodyBytes:       maxBody,
		patterns:           pats,
		rules:              compiled,
		captures:           NewCaptureBuffer(opts.CaptureLimit, opts.CaptureSensitive),
	}
	it.enabled.Store(opts.Enabled)
	return it, nil
}

// SetEnabled toggles MITM interception at runtime without restart.
func (it *Interceptor) SetEnabled(v bool) { it.enabled.Store(v) }

// Enabled reports whether MITM interception is currently active.
func (it *Interceptor) Enabled() bool { return it.enabled.Load() }

// CertPEM returns the Root CA certificate in PEM format for installation on client devices.
func (it *Interceptor) CertPEM() []byte { return it.ca.CertPEM() }

// Captures returns up to limit recent capture entries (newest first).
func (it *Interceptor) Captures(limit int) []CaptureEntry { return it.captures.List(limit) }

// ClearCaptures empties the capture ring buffer.
func (it *Interceptor) ClearCaptures() { it.captures.Clear() }

// CapturesByConnID returns captured HTTP/HTTPS sub-requests for a parent connection ID.
func (it *Interceptor) CapturesByConnID(connID string) []CaptureEntry {
	if it == nil {
		return []CaptureEntry{}
	}
	return it.captures.ListByConnID(connID)
}

// SetOnCapture attaches a real-time callback invoked for every captured HTTP/HTTPS request.
func (it *Interceptor) SetOnCapture(fn func(CaptureEntry)) {
	if it != nil {
		it.captures.SetOnAdd(fn)
	}
}

// Rules returns a snapshot of the currently active MITM rewrite rules.
func (it *Interceptor) Rules() []Rule {
	it.rulesMu.RLock()
	defer it.rulesMu.RUnlock()
	out := make([]Rule, len(it.rules))
	copy(out, it.rules)
	return out
}

// AddRule compiles and appends a MITM rewrite rule at runtime without restart.
func (it *Interceptor) AddRule(r Rule) error {
	if err := r.Compile(); err != nil {
		return err
	}
	it.rulesMu.Lock()
	it.rules = append(it.rules, r)
	it.rulesMu.Unlock()
	return nil
}

// DeleteRule removes all MITM rewrite rules matching name. Returns number removed.
func (it *Interceptor) DeleteRule(name string) int {
	it.rulesMu.Lock()
	defer it.rulesMu.Unlock()
	kept := it.rules[:0]
	removed := 0
	for _, r := range it.rules {
		if r.Name == name {
			removed++
			continue
		}
		kept = append(kept, r)
	}
	it.rules = kept
	return removed
}

// ReplaceRules atomically replaces the compiled MITM rewrite ruleset.
func (it *Interceptor) ReplaceRules(rules []Rule) error {
	compiled := make([]Rule, len(rules))
	copy(compiled, rules)
	for i := range compiled {
		if err := compiled[i].Compile(); err != nil {
			return err
		}
	}
	it.rulesMu.Lock()
	it.rules = compiled
	it.rulesMu.Unlock()
	return nil
}

// Status returns runtime status metadata suitable for GET /mitm/status.
func (it *Interceptor) Status() map[string]any {
	rawHosts := make([]string, 0, len(it.patterns))
	for _, p := range it.patterns {
		rawHosts = append(rawHosts, p.raw)
	}
	it.rulesMu.RLock()
	rc := len(it.rules)
	it.rulesMu.RUnlock()
	return map[string]any{
		"enabled":         it.enabled.Load(),
		"ca_fingerprint":  it.ca.Fingerprint(),
		"hostnames":       rawHosts,
		"rules_count":     rc,
		"capture_enabled": it.captureEnabled,
		"captures_count":  it.captures.Len(),
	}
}

func (p hostPattern) matches(host string) bool {
	if p.wildcard {
		return true
	}
	if p.suffix != "" {
		return strings.HasSuffix(host, p.suffix) || host == strings.TrimPrefix(p.suffix, ".")
	}
	return host == p.exact
}

// ShouldIntercept evaluates exact, wildcard, and negative exclusion rules for host.
// Negative rules (-host / -*.suffix) always take precedence over positive matches.
func (it *Interceptor) ShouldIntercept(host string) bool {
	if it == nil || !it.enabled.Load() {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if host == "" {
		return false
	}
	matched := false
	for _, p := range it.patterns {
		if p.matches(host) {
			if p.neg {
				return false
			}
			matched = true
		}
	}
	return matched
}

// HandleHTTPS terminates TLS with a dynamically signed leaf cert and proxies HTTP/1.1 requests
// through Kwik's dialUpstream while applying rewrite rules and recording captures.
func (it *Interceptor) HandleHTTPS(clientConn net.Conn, targetAddr string, dialUpstream func(target string) (io.ReadWriteCloser, error)) error {
	return it.HandleHTTPSWithConnID("", clientConn, targetAddr, dialUpstream)
}

// HandleHTTPSWithConnID terminates TLS and correlates all sub-requests to parent connID.
func (it *Interceptor) HandleHTTPSWithConnID(connID string, clientConn net.Conn, targetAddr string, dialUpstream func(target string) (io.ReadWriteCloser, error)) error {
	host := targetAddr
	if h, _, err := net.SplitHostPort(targetAddr); err == nil {
		host = h
	}
	leaf, err := it.ca.GetLeafCert(host)
	if err != nil {
		return err
	}
	tlsClient := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		NextProtos:   []string{"http/1.1"},
	})
	_ = tlsClient.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tlsClient.Handshake(); err != nil {
		_ = tlsClient.Close()
		return err
	}
	_ = tlsClient.SetDeadline(time.Time{})
	defer func() {
		_ = tlsClient.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		_ = tlsClient.Close()
	}()

	br := bufio.NewReader(tlsClient)
	seq := 0
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return nil
		}
		seq++
		if req.Host == "" {
			req.Host = host
		}
		fullURL := "https://" + req.Host + req.URL.RequestURI()
		closeConn := req.Close
		resp, err := it.roundTrip(connID, seq, req, "https", fullURL, targetAddr, true, dialUpstream)
		if err != nil {
			msg := "MITM upstream error: " + err.Error()
			_, _ = fmt.Fprintf(tlsClient, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(msg), msg)
			return err
		}
		if closeConn {
			resp.Close = true
			resp.Header.Set("Connection", "close")
		}
		_ = resp.Write(tlsClient)
		_ = resp.Body.Close()
		if closeConn || resp.Close {
			return nil
		}
	}
}

// HandleHTTP intercepts a plain HTTP proxy request, applies rewrite rules & capture, and writes the response.
func (it *Interceptor) HandleHTTP(clientConn net.Conn, firstReq *http.Request, br *bufio.Reader, dialUpstream func(target string) (io.ReadWriteCloser, error)) error {
	return it.HandleHTTPWithConnID("", clientConn, firstReq, br, dialUpstream)
}

func (it *Interceptor) HandleHTTPWithConnID(connID string, clientConn net.Conn, firstReq *http.Request, br *bufio.Reader, dialUpstream func(target string) (io.ReadWriteCloser, error)) error {
	req := firstReq
	seq := 0
	for {
		seq++
		target := req.Host
		if !strings.Contains(target, ":") {
			target += ":80"
		}
		path := req.URL.RequestURI()
		if req.URL.Scheme != "" {
			path = req.URL.Path
			if req.URL.RawQuery != "" {
				path += "?" + req.URL.RawQuery
			}
		}
		fullURL := "http://" + req.Host + path
		closeConn := req.Close
		resp, err := it.roundTrip(connID, seq, req, "http", fullURL, target, false, dialUpstream)
		if err != nil {
			msg := "MITM upstream error: " + err.Error()
			_, _ = fmt.Fprintf(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(msg), msg)
			return err
		}
		if closeConn {
			resp.Close = true
			resp.Header.Set("Connection", "close")
		}
		_ = resp.Write(clientConn)
		_ = resp.Body.Close()
		if closeConn || resp.Close || br == nil {
			return nil
		}
		nextReq, err := http.ReadRequest(br)
		if err != nil {
			return nil
		}
		req = nextReq
	}
}

func (it *Interceptor) matchRule(method, fullURL string) *Rule {
	it.rulesMu.RLock()
	defer it.rulesMu.RUnlock()
	for i := range it.rules {
		if it.rules[i].Matches(method, fullURL) {
			cp := it.rules[i]
			return &cp
		}
	}
	return nil
}

func (it *Interceptor) roundTrip(connID string, seq int, req *http.Request, scheme, fullURL, targetAddr string, useTLS bool, dialUpstream func(target string) (io.ReadWriteCloser, error)) (*http.Response, error) {
	start := time.Now()
	rule := it.matchRule(req.Method, fullURL)
	rewritten := false
	ruleName := ""
	var diffs []RewriteDiff
	if rule != nil {
		ruleName = rule.Name
	}

	var reqBodyBytes []byte
	var reqTruncated bool
	if req.Body != nil && (it.captureEnabled || (rule != nil && len(rule.RequestBodyReplace) > 0)) {
		reqBodyBytes, reqTruncated, _ = readLimitedBody(req.Body, it.maxBodyBytes)
	}

	// Synthetic short-circuit actions (redirect / reject / mock)
	if rule != nil && rule.Action != "" {
		resp := buildSyntheticResponse(req, rule, fullURL)
		diffs = append(diffs, RewriteDiff{Target: "action", Before: req.Method + " " + fullURL, After: rule.Action, RuleName: ruleName})
		var respLen int64
		if it.captureEnabled {
			var respPrev string
			if resp.Body != nil {
				rb, _, _ := readLimitedBody(resp.Body, it.maxBodyBytes)
				respLen = int64(len(rb))
				resp.Body = io.NopCloser(bytes.NewReader(rb))
				if isTextLikeContentType(resp.Header.Get("Content-Type")) {
					respPrev = string(rb)
				}
			}
			it.captures.Add(CaptureEntry{
				ConnID:          connID,
				Seq:             seq,
				Method:          req.Method,
				URL:             fullURL,
				Host:            req.Host,
				Status:          resp.StatusCode,
				DurationMS:      time.Since(start).Milliseconds(),
				ReqBytes:        int64(len(reqBodyBytes)),
				RespBytes:       respLen,
				Rewritten:       true,
				RuleName:        ruleName,
				RewriteDiffs:    diffs,
				ReqHeaders:      flattenHeaders(req.Header, it.captureSensitive),
				RespHeaders:     flattenHeaders(resp.Header, it.captureSensitive),
				ReqBodyPreview:  string(reqBodyBytes),
				RespBodyPreview: respPrev,
			})
		}
		return resp, nil
	}

	// Apply URL / Request Header / Request Body rewrites
	outReq := req.Clone(req.Context())
	outReq.RequestURI = ""
	outReq.URL.Scheme = ""
	outReq.URL.Host = ""
	if rule != nil {
		if rule.URLRewrite != "" {
			newURL := rule.re.ReplaceAllString(fullURL, rule.URLRewrite)
			if parsed, perr := http.NewRequest(req.Method, newURL, nil); perr == nil {
				outReq.URL.Path = parsed.URL.Path
				outReq.URL.RawQuery = parsed.URL.RawQuery
				if parsed.Host != "" {
					outReq.Host = parsed.Host
					targetAddr = parsed.Host
					if !strings.Contains(targetAddr, ":") {
						if parsed.URL.Scheme == "https" || useTLS {
							targetAddr += ":443"
						} else {
							targetAddr += ":80"
						}
					}
				}
				rewritten = true
				diffs = append(diffs, RewriteDiff{Target: "url", Before: fullURL, After: newURL, RuleName: ruleName})
			}
		}
		if hDiffs, changed := applyHeaderOpsWithDiff(outReq.Header, rule.RequestHeaders, outReq, "req", ruleName); changed {
			rewritten = true
			diffs = append(diffs, hDiffs...)
		}
		if len(rule.RequestBodyReplace) > 0 && !reqTruncated && len(reqBodyBytes) > 0 {
			if nb, changed := applyBodyReplacements(reqBodyBytes, rule.RequestBodyReplace); changed {
				reqBodyBytes = nb
				rewritten = true
				diffs = append(diffs, RewriteDiff{Target: "req.body", Before: "(modified)", After: fmt.Sprintf("%d bytes", len(nb)), RuleName: ruleName})
			}
		}
		if len(rule.ResponseBodyReplace) > 0 {
			outReq.Header.Set("Accept-Encoding", "gzip, deflate, br")
		}
	}
	if req.Body != nil && (it.captureEnabled || (rule != nil && len(rule.RequestBodyReplace) > 0)) {
		outReq.Body = io.NopCloser(bytes.NewReader(reqBodyBytes))
		outReq.ContentLength = int64(len(reqBodyBytes))
		outReq.Header.Set("Content-Length", strconv.Itoa(len(reqBodyBytes)))
	}
	outReq.Close = true
	outReq.Header.Set("Connection", "close")

	upStart := time.Now()
	upRaw, err := dialUpstream(targetAddr)
	if err != nil {
		return nil, err
	}
	var upConn io.ReadWriteCloser = upRaw
	if useTLS {
		sni := outReq.Host
		if h, _, serr := net.SplitHostPort(sni); serr == nil {
			sni = h
		}
		tc := tls.Client(&rwcNetConn{ReadWriteCloser: upRaw}, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: it.skipVerifyUpstream,
			NextProtos:         []string{"http/1.1"},
		})
		if herr := tc.Handshake(); herr != nil {
			_ = upRaw.Close()
			return nil, herr
		}
		upConn = tc
	}
	defer upConn.Close()
	upstreamMS := time.Since(upStart).Milliseconds()

	if err := outReq.Write(upConn); err != nil {
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(upConn), outReq)
	if err != nil {
		return nil, err
	}
	ttfbMS := time.Since(start).Milliseconds()

	if rule != nil {
		if hDiffs, changed := applyHeaderOpsWithDiff(resp.Header, rule.ResponseHeaders, outReq, "resp", ruleName); changed {
			rewritten = true
			diffs = append(diffs, hDiffs...)
		}
	}

	var respBodyBytes []byte
	var respBytes int64
	needReadResp := it.captureEnabled || (rule != nil && len(rule.ResponseBodyReplace) > 0 && isTextLikeContentType(resp.Header.Get("Content-Type")))
	if needReadResp && resp.Body != nil {
		rawResp, respTrunc, rerr := readLimitedBody(resp.Body, it.maxBodyBytes)
		if rerr != nil {
			return nil, fmt.Errorf("read upstream body: %w", rerr)
		}
		respBytes = int64(len(rawResp))
		decoded := rawResp
		wasCompressed := false
		if g, ok, gerr := maybeDecompress(rawResp, resp.Header.Get("Content-Encoding")); gerr == nil && ok {
			decoded = g
			wasCompressed = true
		}
		if rule != nil && len(rule.ResponseBodyReplace) > 0 && !respTrunc && isTextLikeContentType(resp.Header.Get("Content-Type")) {
			if nb, changed := applyBodyReplacements(decoded, rule.ResponseBodyReplace); changed {
				decoded = nb
				rewritten = true
				diffs = append(diffs, RewriteDiff{Target: "resp.body", Before: "(modified)", After: fmt.Sprintf("%d bytes", len(nb)), RuleName: ruleName})
				resp.Header.Del("Content-Encoding")
				resp.Header.Del("Transfer-Encoding")
				resp.TransferEncoding = nil
				resp.Header.Set("Content-Length", strconv.Itoa(len(decoded)))
				resp.ContentLength = int64(len(decoded))
				resp.Body = io.NopCloser(bytes.NewReader(decoded))
			} else if wasCompressed {
				resp.Body = io.NopCloser(bytes.NewReader(rawResp))
			} else {
				resp.Body = io.NopCloser(bytes.NewReader(decoded))
			}
		} else {
			resp.Body = io.NopCloser(bytes.NewReader(rawResp))
		}
		if isTextLikeContentType(resp.Header.Get("Content-Type")) {
			respBodyBytes = decoded
		}
	}

	if it.captureEnabled {
		it.captures.Add(CaptureEntry{
			ConnID:          connID,
			Seq:             seq,
			Method:          req.Method,
			URL:             fullURL,
			Host:            req.Host,
			Status:          resp.StatusCode,
			DurationMS:      time.Since(start).Milliseconds(),
			TTFBMS:          ttfbMS,
			UpstreamMS:      upstreamMS,
			ReqBytes:        int64(len(reqBodyBytes)),
			RespBytes:       respBytes,
			Rewritten:       rewritten,
			RuleName:        ruleName,
			RewriteDiffs:    diffs,
			ReqHeaders:      flattenHeaders(req.Header, it.captureSensitive),
			RespHeaders:     flattenHeaders(resp.Header, it.captureSensitive),
			ReqBodyPreview:  string(reqBodyBytes),
			RespBodyPreview: string(respBodyBytes),
		})
	}
	return resp, nil
}

// rwcNetConn adapts an io.ReadWriteCloser (e.g. KPP/REALITY/QUIC stream) into a net.Conn for tls.Client.
type rwcNetConn struct {
	io.ReadWriteCloser
}

func (c *rwcNetConn) LocalAddr() net.Addr                { return dummyAddr{} }
func (c *rwcNetConn) RemoteAddr() net.Addr               { return dummyAddr{} }
func (c *rwcNetConn) SetDeadline(t time.Time) error      { return nil }
func (c *rwcNetConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *rwcNetConn) SetWriteDeadline(t time.Time) error { return nil }

type dummyAddr struct{}

func (dummyAddr) Network() string { return "kwik" }
func (dummyAddr) String() string  { return "kwik" }
