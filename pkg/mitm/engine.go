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

	"github.com/psprt/kwik/pkg/dlp"
	"github.com/psprt/kwik/pkg/llm"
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
	cassette           *Cassette
	dlpScanner         *dlp.Scanner
	llmObserver        *llm.Observer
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
		cassette:           NewCassette(),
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

// Cassette returns the deterministic HTTP/LLM record & replay controller.
func (it *Interceptor) Cassette() *Cassette {
	if it == nil {
		return nil
	}
	return it.cassette
}

// SetDLP attaches an egress secret/PII scanner to the interceptor.
func (it *Interceptor) SetDLP(s *dlp.Scanner) {
	if it == nil {
		return
	}
	it.rulesMu.Lock()
	it.dlpScanner = s
	it.rulesMu.Unlock()
}

// DLP returns the attached egress DLP scanner, if any.
func (it *Interceptor) DLP() *dlp.Scanner {
	if it == nil {
		return nil
	}
	it.rulesMu.RLock()
	defer it.rulesMu.RUnlock()
	return it.dlpScanner
}

// SetLLM attaches a semantic LLM API observer to the interceptor.
func (it *Interceptor) SetLLM(o *llm.Observer) {
	if it == nil {
		return
	}
	it.rulesMu.Lock()
	it.llmObserver = o
	it.rulesMu.Unlock()
}

// LLM returns the attached semantic LLM API observer, if any.
func (it *Interceptor) LLM() *llm.Observer {
	if it == nil {
		return nil
	}
	it.rulesMu.RLock()
	defer it.rulesMu.RUnlock()
	return it.llmObserver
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
	dlpOn := it.dlpScanner != nil && it.dlpScanner.Enabled()
	llmOn := it.llmObserver != nil && it.llmObserver.Enabled()
	it.rulesMu.RUnlock()
	return map[string]any{
		"enabled":         it.enabled.Load(),
		"ca_fingerprint":  it.ca.Fingerprint(),
		"hostnames":       rawHosts,
		"rules_count":     rc,
		"capture_enabled": it.captureEnabled,
		"captures_count":  it.captures.Len(),
		"dlp_enabled":     dlpOn,
		"llm_enabled":     llmOn,
		"cassette":        it.cassette.Status(),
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

	dlpSc := it.DLP()
	llmObs := it.LLM()
	var llmProv llm.Provider = llm.ProviderUnknown
	if llmObs != nil && llmObs.Enabled() {
		llmProv = llmObs.DetectProvider(req.Host, req.URL.RequestURI())
	}
	casMode := it.cassette.Mode()
	needReadReq := it.captureEnabled ||
		(rule != nil && len(rule.RequestBodyReplace) > 0) ||
		(dlpSc != nil && dlpSc.Enabled()) ||
		(llmProv != llm.ProviderUnknown) ||
		(casMode != CassetteOff)

	var reqBodyBytes []byte
	var reqTruncated bool
	if req.Body != nil && needReadReq {
		reqBodyBytes, reqTruncated, _ = readLimitedBody(req.Body, it.maxBodyBytes)
	}

	// Egress DLP scan (audit / redact / block secrets & PII before leaving device or hitting cassettes).
	if dlpSc != nil && dlpSc.Enabled() && !reqTruncated && len(reqBodyBytes) > 0 {
		dres := dlpSc.ScanRequest(req.Host, req.Method, req.URL.RequestURI(), reqBodyBytes)
		if dres.Blocked {
			blkBody := dlp.MarshalBlockJSON(dres)
			hdr := make(http.Header)
			hdr.Set("Content-Type", "application/json; charset=utf-8")
			hdr.Set("Content-Length", strconv.Itoa(len(blkBody)))
			hdr.Set("X-Kwik-DLP", "blocked")
			diffs = append(diffs, RewriteDiff{Target: "dlp", Before: "egress", After: "blocked", RuleName: "dlp"})
			resp := &http.Response{
				StatusCode:    http.StatusForbidden,
				Status:        "403 Forbidden",
				Proto:         "HTTP/1.1",
				ProtoMajor:    1,
				ProtoMinor:    1,
				Header:        hdr,
				ContentLength: int64(len(blkBody)),
				Body:          io.NopCloser(bytes.NewReader(blkBody)),
				Request:       req,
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
					ReqBytes:        int64(len(reqBodyBytes)),
					RespBytes:       int64(len(blkBody)),
					Rewritten:       true,
					RuleName:        "dlp-block",
					RewriteDiffs:    diffs,
					ReqHeaders:      flattenHeaders(req.Header, it.captureSensitive),
					RespHeaders:     flattenHeaders(resp.Header, it.captureSensitive),
					RespBodyPreview: string(blkBody),
				})
			}
			return resp, nil
		}
		if dres.Redacted {
			reqBodyBytes = dres.Body
			rewritten = true
			diffs = append(diffs, RewriteDiff{Target: "dlp", Before: "(sensitive)", After: "redacted", RuleName: "dlp"})
		}
	}

	// Deterministic Cassette Replay check (short-circuits upstream dial on hit).
	if casMode == CassetteReplay {
		if ent, ok := it.cassette.Lookup(req.Method, fullURL, reqBodyBytes); ok {
			hdr := make(http.Header)
			for k, v := range ent.Headers {
				hdr.Set(k, v)
			}
			bodyBytes := []byte(ent.Body)
			hdr.Set("X-Kwik-Cassette", "replay")
			hdr.Set("Content-Length", strconv.Itoa(len(bodyBytes)))
			resp := &http.Response{
				StatusCode:    ent.Status,
				Status:        fmt.Sprintf("%d %s", ent.Status, http.StatusText(ent.Status)),
				Proto:         "HTTP/1.1",
				ProtoMajor:    1,
				ProtoMinor:    1,
				Header:        hdr,
				ContentLength: int64(len(bodyBytes)),
				Body:          io.NopCloser(bytes.NewReader(bodyBytes)),
				Request:       req,
			}
			diffs = append(diffs, RewriteDiff{Target: "cassette", Before: "upstream", After: "replay", RuleName: "cassette"})
			if it.captureEnabled {
				it.captures.Add(CaptureEntry{
					ConnID:          connID,
					Seq:             seq,
					Method:          req.Method,
					URL:             fullURL,
					Host:            req.Host,
					Status:          resp.StatusCode,
					DurationMS:      time.Since(start).Milliseconds(),
					ReqBytes:        int64(len(reqBodyBytes)),
					RespBytes:       int64(len(bodyBytes)),
					Rewritten:       true,
					RuleName:        "cassette-replay",
					RewriteDiffs:    diffs,
					ReqHeaders:      flattenHeaders(req.Header, it.captureSensitive),
					RespHeaders:     flattenHeaders(resp.Header, it.captureSensitive),
					ReqBodyPreview:  string(reqBodyBytes),
					RespBodyPreview: ent.Body,
				})
			}
			return resp, nil
		}
	}

	var llmModel string
	var llmStream bool
	if llmProv != llm.ProviderUnknown {
		llmModel, llmStream = llm.ParseRequestMeta(reqBodyBytes)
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
	if req.Body != nil && needReadReq {
		outReq.Body = io.NopCloser(bytes.NewReader(reqBodyBytes))
		outReq.ContentLength = int64(len(reqBodyBytes))
		outReq.Header.Set("Content-Length", strconv.Itoa(len(reqBodyBytes)))
	}
	outReq.Close = true
	outReq.Header.Set("Connection", "close")

	maxAttempts := 1
	if llmProv != llm.ProviderUnknown && !reqTruncated {
		if foOn, foRetries := llmObs.FailoverPolicy(); foOn && foRetries > 0 {
			maxAttempts = 1 + foRetries
		}
	}

	var (
		upConn     io.ReadWriteCloser
		resp       *http.Response
		upstreamMS int64
		retried    int
		err        error
	)
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			retried++
			if upConn != nil {
				_ = upConn.Close()
				upConn = nil
			}
			if req.Body != nil && needReadReq {
				outReq.Body = io.NopCloser(bytes.NewReader(reqBodyBytes))
				outReq.ContentLength = int64(len(reqBodyBytes))
			}
		}
		upStart := time.Now()
		var upRaw io.ReadWriteCloser
		upRaw, err = dialUpstream(targetAddr)
		if err != nil {
			if attempt+1 < maxAttempts {
				continue
			}
			return nil, err
		}
		upConn = upRaw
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
				upConn = nil
				err = herr
				if attempt+1 < maxAttempts {
					continue
				}
				return nil, herr
			}
			upConn = tc
		}
		upstreamMS = time.Since(upStart).Milliseconds()

		if err = outReq.Write(upConn); err != nil {
			_ = upConn.Close()
			upConn = nil
			if attempt+1 < maxAttempts {
				continue
			}
			return nil, err
		}
		resp, err = http.ReadResponse(bufio.NewReader(upConn), outReq)
		if err != nil {
			_ = upConn.Close()
			upConn = nil
			if attempt+1 < maxAttempts {
				continue
			}
			return nil, err
		}
		if attempt+1 < maxAttempts && llm.IsFailoverStatus(resp.StatusCode) {
			_ = resp.Body.Close()
			_ = upConn.Close()
			upConn = nil
			continue
		}
		break
	}
	ttfbMS := time.Since(start).Milliseconds()

	if rule != nil {
		if hDiffs, changed := applyHeaderOpsWithDiff(resp.Header, rule.ResponseHeaders, outReq, "resp", ruleName); changed {
			rewritten = true
			diffs = append(diffs, hDiffs...)
		}
	}

	isSSE := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	var respBodyBytes []byte
	var respBytes int64
	needReadResp := it.captureEnabled ||
		casMode == CassetteRecord ||
		(rule != nil && len(rule.ResponseBodyReplace) > 0 && isTextLikeContentType(resp.Header.Get("Content-Type"))) ||
		(llmProv != llm.ProviderUnknown && !isSSE && !llmStream)

	if !needReadResp && llmProv != llm.ProviderUnknown && (isSSE || llmStream) && resp.Body != nil {
		// Stream directly to caller so TTFT stays real-time; close upConn when stream ends.
		baseCall := llm.Call{
			Provider: llmProv,
			Host:     req.Host,
			Path:     req.URL.RequestURI(),
			Model:    llmModel,
			Stream:   true,
			Status:   resp.StatusCode,
			Retried:  retried,
		}
		resp.Body = llmObs.WrapStream(&closeWithConn{ReadCloser: resp.Body, conn: upConn}, baseCall, start)
		return resp, nil
	}
	defer upConn.Close()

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
		if isTextLikeContentType(resp.Header.Get("Content-Type")) || isSSE {
			respBodyBytes = decoded
		}
		if casMode == CassetteRecord && !respTrunc {
			it.cassette.Record(req.Method, fullURL, reqBodyBytes, resp.StatusCode, flattenHeaders(resp.Header, true), decoded)
		}
		if llmProv != llm.ProviderUnknown {
			m, pt, ct := llm.ParseResponseUsage(llmProv, decoded)
			if llmModel == "" && m != "" {
				llmModel = m
			}
			llmObs.Record(llm.Call{
				Provider:         llmProv,
				Host:             req.Host,
				Path:             req.URL.RequestURI(),
				Model:            llmModel,
				Stream:           llmStream || isSSE,
				Status:           resp.StatusCode,
				PromptTokens:     pt,
				CompletionTokens: ct,
				TTFTMs:           float64(ttfbMS),
				DurationMs:       float64(time.Since(start).Microseconds()) / 1000.0,
				Retried:          retried,
			})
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

type closeWithConn struct {
	io.ReadCloser
	conn io.ReadWriteCloser
	once sync.Once
}

func (c *closeWithConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.ReadCloser.Close()
		if c.conn != nil {
			_ = c.conn.Close()
		}
	})
	return err
}
