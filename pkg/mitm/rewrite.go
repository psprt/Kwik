package mitm

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/andybalholm/brotli"
)

// 1x1 transparent PNG used by "reject-img" and 1x1 transparent GIF used by "reject-tinygif".
var transparent1x1PNG, _ = base64.StdEncoding.DecodeString(
	"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=",
)

var transparent1x1GIF, _ = base64.StdEncoding.DecodeString(
	"R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7",
)

// RewriteDiff records a single URL, header, status, or body mutation performed by MITM.
type RewriteDiff struct {
	Target   string `json:"target"`
	Before   string `json:"before,omitempty"`
	After    string `json:"after,omitempty"`
	RuleName string `json:"rule_name,omitempty"`
}

// HeaderOp describes a single HTTP header mutation.
type HeaderOp struct {
	Op      string `json:"op"`                // "set", "add", "del", "replace"
	Name    string `json:"name"`
	Value   string `json:"value,omitempty"`
	Pattern string `json:"pattern,omitempty"` // regex pattern used when op == "replace"
	re      *regexp.Regexp
}

// BodyReplace describes a literal or regex replacement applied to text/JSON/JS/XML bodies.
type BodyReplace struct {
	Pattern string `json:"pattern"`
	Replace string `json:"replace"`
	Regex   bool   `json:"regex,omitempty"`
	re      *regexp.Regexp
}

// Rule configures URL/Header/Body rewrite, redirect, reject, or mock/map-local behavior.
type Rule struct {
	Name                string            `json:"name,omitempty"`
	MatchURL            string            `json:"match_url"`
	Methods             []string          `json:"methods,omitempty"`
	Action              string            `json:"action,omitempty"` // "", "redirect", "reject", "reject-200", "reject-img", "reject-dict", "reject-array", "mock"
	RedirectURL         string            `json:"redirect_url,omitempty"`
	StatusCode          int               `json:"status_code,omitempty"`
	URLRewrite          string            `json:"url_rewrite,omitempty"`
	MockStatus          int               `json:"mock_status,omitempty"`
	MockHeaders         map[string]string `json:"mock_headers,omitempty"`
	MockBody            string            `json:"mock_body,omitempty"`
	LocalFile           string            `json:"local_file,omitempty"`
	RequestHeaders      []HeaderOp        `json:"request_headers,omitempty"`
	ResponseHeaders     []HeaderOp        `json:"response_headers,omitempty"`
	RequestBodyReplace  []BodyReplace     `json:"request_body_replace,omitempty"`
	ResponseBodyReplace []BodyReplace     `json:"response_body_replace,omitempty"`

	re        *regexp.Regexp
	methodSet map[string]bool
}

func (r *Rule) Compile() error {
	if strings.TrimSpace(r.MatchURL) == "" {
		return fmt.Errorf("mitm rule %q: match_url is required", r.Name)
	}
	re, err := regexp.Compile(r.MatchURL)
	if err != nil {
		return fmt.Errorf("mitm rule %q: invalid match_url %q: %w", r.Name, r.MatchURL, err)
	}
	r.re = re
	if len(r.Methods) > 0 {
		r.methodSet = make(map[string]bool, len(r.Methods))
		for _, m := range r.Methods {
			m = strings.ToUpper(strings.TrimSpace(m))
			if m != "" {
				r.methodSet[m] = true
			}
		}
	}
	r.Action = strings.ToLower(strings.TrimSpace(r.Action))
	switch r.Action {
	case "", "redirect", "reject", "reject-200", "reject-img", "reject-tinygif", "reject-dict", "reject-array", "mock":
	default:
		return fmt.Errorf("mitm rule %q: unsupported action %q", r.Name, r.Action)
	}
	if r.Action == "redirect" && strings.TrimSpace(r.RedirectURL) == "" {
		return fmt.Errorf("mitm rule %q: redirect_url required for action=redirect", r.Name)
	}
	for i := range r.RequestHeaders {
		if err := r.RequestHeaders[i].compile(); err != nil {
			return fmt.Errorf("mitm rule %q request_headers[%d]: %w", r.Name, i, err)
		}
	}
	for i := range r.ResponseHeaders {
		if err := r.ResponseHeaders[i].compile(); err != nil {
			return fmt.Errorf("mitm rule %q response_headers[%d]: %w", r.Name, i, err)
		}
	}
	for i := range r.RequestBodyReplace {
		if err := r.RequestBodyReplace[i].compile(); err != nil {
			return fmt.Errorf("mitm rule %q request_body_replace[%d]: %w", r.Name, i, err)
		}
	}
	for i := range r.ResponseBodyReplace {
		if err := r.ResponseBodyReplace[i].compile(); err != nil {
			return fmt.Errorf("mitm rule %q response_body_replace[%d]: %w", r.Name, i, err)
		}
	}
	return nil
}

func (h *HeaderOp) compile() error {
	h.Op = strings.ToLower(strings.TrimSpace(h.Op))
	if strings.TrimSpace(h.Name) == "" {
		return fmt.Errorf("header name is required")
	}
	switch h.Op {
	case "set", "add", "del":
	case "replace":
		re, err := regexp.Compile(h.Pattern)
		if err != nil {
			return fmt.Errorf("invalid replace pattern %q: %w", h.Pattern, err)
		}
		h.re = re
	default:
		return fmt.Errorf("unsupported header op %q (expected set/add/del/replace)", h.Op)
	}
	return nil
}

func (b *BodyReplace) compile() error {
	if b.Pattern == "" {
		return fmt.Errorf("body replace pattern is required")
	}
	if b.Regex {
		re, err := regexp.Compile(b.Pattern)
		if err != nil {
			return fmt.Errorf("invalid body replace regex %q: %w", b.Pattern, err)
		}
		b.re = re
	}
	return nil
}

func (r *Rule) Matches(method, fullURL string) bool {
	if len(r.methodSet) > 0 && !r.methodSet[strings.ToUpper(method)] {
		return false
	}
	return r.re != nil && r.re.MatchString(fullURL)
}

func expandVars(val string, req *http.Request) string {
	if !strings.ContainsRune(val, '$') || req == nil {
		return val
	}
	repl := strings.NewReplacer(
		"$host", req.Host,
		"$path", req.URL.Path,
		"$method", req.Method,
	)
	return repl.Replace(val)
}

func applyHeaderOpsWithDiff(hdr http.Header, ops []HeaderOp, req *http.Request, scope, ruleName string) ([]RewriteDiff, bool) {
	changed := false
	var diffs []RewriteDiff
	for _, op := range ops {
		before := strings.Join(hdr.Values(op.Name), ", ")
		switch op.Op {
		case "set":
			after := expandVars(op.Value, req)
			hdr.Set(op.Name, after)
			changed = true
			diffs = append(diffs, RewriteDiff{Target: scope + ".header:" + op.Name, Before: before, After: after, RuleName: ruleName})
		case "add":
			val := expandVars(op.Value, req)
			hdr.Add(op.Name, val)
			changed = true
			diffs = append(diffs, RewriteDiff{Target: scope + ".header:" + op.Name, Before: before, After: strings.Join(hdr.Values(op.Name), ", "), RuleName: ruleName})
		case "del":
			if hdr.Get(op.Name) != "" {
				changed = true
				diffs = append(diffs, RewriteDiff{Target: scope + ".header:" + op.Name, Before: before, After: "", RuleName: ruleName})
			}
			hdr.Del(op.Name)
		case "replace":
			vals := hdr.Values(op.Name)
			if len(vals) > 0 && op.re != nil {
				for i, v := range vals {
					nv := op.re.ReplaceAllString(v, expandVars(op.Value, req))
					if nv != v {
						vals[i] = nv
						changed = true
					}
				}
				hdr[http.CanonicalHeaderKey(op.Name)] = vals
				if changed {
					diffs = append(diffs, RewriteDiff{Target: scope + ".header:" + op.Name, Before: before, After: strings.Join(vals, ", "), RuleName: ruleName})
				}
			}
		}
	}
	return diffs, changed
}

func applyHeaderOps(hdr http.Header, ops []HeaderOp, req *http.Request) bool {
	_, changed := applyHeaderOpsWithDiff(hdr, ops, req, "", "")
	return changed
}

func isTextLikeContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if ct == "" {
		return true
	}
	return strings.HasPrefix(ct, "text/") ||
		strings.Contains(ct, "json") ||
		strings.Contains(ct, "javascript") ||
		strings.Contains(ct, "ecmascript") ||
		strings.Contains(ct, "xml") ||
		strings.Contains(ct, "x-www-form-urlencoded")
}

func applyBodyReplacements(data []byte, rules []BodyReplace) ([]byte, bool) {
	if len(rules) == 0 || len(data) == 0 {
		return data, false
	}
	cur := data
	changed := false
	for _, br := range rules {
		var next []byte
		if br.Regex && br.re != nil {
			next = br.re.ReplaceAll(cur, []byte(br.Replace))
		} else {
			next = bytes.ReplaceAll(cur, []byte(br.Pattern), []byte(br.Replace))
		}
		if !bytes.Equal(next, cur) {
			changed = true
			cur = next
		}
	}
	return cur, changed
}

func readLimitedBody(rc io.ReadCloser, maxBytes int64) ([]byte, bool, error) {
	if rc == nil {
		return nil, false, nil
	}
	defer rc.Close()
	if maxBytes <= 0 {
		maxBytes = 2 << 20
	}
	raw, err := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(raw)) > maxBytes {
		return raw[:maxBytes], true, nil
	}
	return raw, false, nil
}

func maybeDecompress(data []byte, contentEncoding string) ([]byte, bool, error) {
	enc := strings.ToLower(strings.TrimSpace(contentEncoding))
	switch enc {
	case "gzip":
		gr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return data, false, err
		}
		defer gr.Close()
		out, err := io.ReadAll(gr)
		return out, err == nil, err
	case "br":
		out, err := io.ReadAll(brotli.NewReader(bytes.NewReader(data)))
		return out, err == nil, err
	case "deflate":
		fr := flate.NewReader(bytes.NewReader(data))
		defer fr.Close()
		out, err := io.ReadAll(fr)
		return out, err == nil, err
	default:
		return data, false, nil
	}
}

func maybeGunzip(data []byte, contentEncoding string) ([]byte, bool, error) {
	return maybeDecompress(data, contentEncoding)
}

func buildSyntheticResponse(req *http.Request, r *Rule, fullURL string) *http.Response {
	h := make(http.Header)
	h.Set("Connection", "close")
	status := http.StatusOK
	var body []byte

	switch r.Action {
	case "redirect":
		status = r.StatusCode
		if status < 300 || status >= 400 {
			status = http.StatusFound
		}
		loc := r.re.ReplaceAllString(fullURL, r.RedirectURL)
		h.Set("Location", loc)
	case "reject":
		status = http.StatusForbidden
		if r.StatusCode >= 100 && r.StatusCode < 600 {
			status = r.StatusCode
		}
	case "reject-200":
		status = http.StatusOK
	case "reject-img":
		status = http.StatusOK
		h.Set("Content-Type", "image/png")
		body = transparent1x1PNG
	case "reject-tinygif":
		status = http.StatusOK
		h.Set("Content-Type", "image/gif")
		body = transparent1x1GIF
	case "reject-dict":
		status = http.StatusOK
		h.Set("Content-Type", "application/json; charset=utf-8")
		body = []byte("{}")
	case "reject-array":
		status = http.StatusOK
		h.Set("Content-Type", "application/json; charset=utf-8")
		body = []byte("[]")
	case "mock":
		status = r.MockStatus
		if status == 0 {
			status = http.StatusOK
		}
		for k, v := range r.MockHeaders {
			h.Set(k, v)
		}
		if r.LocalFile != "" {
			if data, err := os.ReadFile(r.LocalFile); err == nil {
				body = data
				if h.Get("Content-Type") == "" {
					if ct := mime.TypeByExtension(filepath.Ext(r.LocalFile)); ct != "" {
						h.Set("Content-Type", ct)
					}
				}
			} else {
				status = http.StatusNotFound
				body = []byte("mock local_file not found")
			}
		} else {
			body = []byte(r.MockBody)
		}
	}

	applyHeaderOps(h, r.ResponseHeaders, req)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	return &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        h,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}
