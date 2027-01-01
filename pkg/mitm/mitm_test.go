package mitm

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestCAAndHostExclusion(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")
	ca, err := GenerateCA(certPath, keyPath, "Test Kwik CA")
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadCA(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if ca.Fingerprint() != reloaded.Fingerprint() {
		t.Fatal("reloaded CA fingerprint mismatch")
	}
	leaf1, err := reloaded.GetLeafCert("api.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	leaf2, err := reloaded.GetLeafCert("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if leaf1 != leaf2 {
		t.Fatal("expected cached leaf certificate pointer reuse")
	}

	it, err := NewInterceptor(Options{
		Enabled:        true,
		CACertPath:     certPath,
		CAKeyPath:      keyPath,
		Hostnames:      []string{"*.example.com", "-auth.example.com", "-*.bank.example.com"},
		CaptureEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !it.ShouldIntercept("api.example.com") || !it.ShouldIntercept("example.com") {
		t.Fatal("expected example.com and api.example.com intercepted")
	}
	if it.ShouldIntercept("auth.example.com") || it.ShouldIntercept("login.bank.example.com") {
		t.Fatal("negative exclusion rule must always win")
	}
	if it.ShouldIntercept("other.org") {
		t.Fatal("non-matching host should not be intercepted")
	}
	it.SetEnabled(false)
	if it.ShouldIntercept("api.example.com") {
		t.Fatal("disabled interceptor must not match")
	}
}

func TestHTTPSRewriteRedirectMockGzipAndCapture(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			if r.Header.Get("X-Injected") != "host:"+r.Host {
				http.Error(w, "missing injected header", http.StatusBadRequest)
				return
			}
			if r.Header.Get("X-Remove-Me") != "" {
				http.Error(w, "header was not deleted", http.StatusBadRequest)
				return
			}
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			_, _ = gz.Write([]byte(`{"msg":"hello old-val"}`))
			_ = gz.Close()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("X-Resp-Tag", "v1-beta")
			_, _ = w.Write(buf.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "https://")

	it, err := NewInterceptor(Options{
		Enabled:            true,
		AutoGenerateCA:     true,
		Hostnames:          []string{"*"},
		SkipVerifyUpstream: true,
		CaptureEnabled:     true,
		CaptureSensitive:   false,
		Rules: []Rule{
			{
				Name:     "rewrite-echo",
				MatchURL: `^https://[^/]+/echo`,
				RequestHeaders: []HeaderOp{
					{Op: "set", Name: "X-Injected", Value: "host:$host"},
					{Op: "del", Name: "X-Remove-Me"},
				},
				ResponseHeaders: []HeaderOp{
					{Op: "replace", Name: "X-Resp-Tag", Pattern: `v1-`, Value: "v2-"},
					{Op: "add", Name: "X-Kwik-MITM", Value: "ok"},
				},
				ResponseBodyReplace: []BodyReplace{
					{Pattern: "old-val", Replace: "new-val"},
				},
			},
			{
				Name:        "redirect-old",
				MatchURL:    `^https://[^/]+/old/(.*)$`,
				Action:      "redirect",
				RedirectURL: "https://new.example/$1",
				StatusCode:  302,
			},
			{
				Name:     "reject-ad-dict",
				MatchURL: `^https://[^/]+/ads/config`,
				Action:   "reject-dict",
			},
			{
				Name:     "reject-pixel",
				MatchURL: `^https://[^/]+/ads/pixel\.png`,
				Action:   "reject-img",
			},
			{
				Name:        "mock-api",
				MatchURL:    `^https://[^/]+/mock`,
				Action:      "mock",
				MockStatus:  201,
				MockHeaders: map[string]string{"Content-Type": "application/json"},
				MockBody:    `{"mocked":true}`,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(it.CertPEM()) {
		t.Fatal("failed to parse generated Root CA")
	}

	doMITM := func(method, path string, hdr http.Header) (*http.Response, []byte) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			sSide, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			defer sSide.Close()
			_ = it.HandleHTTPS(sSide, "test.local:443", func(_ string) (io.ReadWriteCloser, error) {
				return net.Dial("tcp", upAddr)
			})
		}()
		cSide, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		tlsClient := tls.Client(cSide, &tls.Config{RootCAs: pool, ServerName: "test.local"})
		if err := tlsClient.Handshake(); err != nil {
			t.Fatalf("client TLS handshake failed: %v", err)
		}
		defer tlsClient.Close()
		req, _ := http.NewRequest(method, "https://test.local"+path, nil)
		req.Close = true
		for k, v := range hdr {
			req.Header[k] = v
		}
		if err := req.Write(tlsClient); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(tlsClient), req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, body
	}

	// 1. Gzipped response body rewrite + request/response header ops + sensitive redaction
	resp, body := doMITM("GET", "/echo", http.Header{
		"X-Remove-Me":   {"bye"},
		"Authorization": {"Bearer super-secret-tok"},
	})
	if resp.StatusCode != 200 || string(body) != `{"msg":"hello new-val"}` {
		t.Fatalf("gzip rewrite mismatch: status=%d body=%q", resp.StatusCode, string(body))
	}
	if resp.Header.Get("X-Resp-Tag") != "v2-beta" || resp.Header.Get("X-Kwik-MITM") != "ok" {
		t.Fatalf("response headers mismatch: %+v", resp.Header)
	}

	// 2. 302 Redirect with $1 capture
	rRedir, _ := doMITM("GET", "/old/page?a=1", nil)
	if rRedir.StatusCode != 302 || rRedir.Header.Get("Location") != "https://new.example/page?a=1" {
		t.Fatalf("redirect mismatch: status=%d loc=%q", rRedir.StatusCode, rRedir.Header.Get("Location"))
	}

	// 3. reject-dict & reject-img
	rDict, dictBody := doMITM("GET", "/ads/config", nil)
	if rDict.StatusCode != 200 || string(dictBody) != "{}" {
		t.Fatalf("reject-dict mismatch: %d %q", rDict.StatusCode, string(dictBody))
	}
	rImg, imgBody := doMITM("GET", "/ads/pixel.png", nil)
	if rImg.StatusCode != 200 || rImg.Header.Get("Content-Type") != "image/png" || len(imgBody) == 0 {
		t.Fatalf("reject-img mismatch: %d %q len=%d", rImg.StatusCode, rImg.Header.Get("Content-Type"), len(imgBody))
	}

	// 4. Mock
	rMock, mockBody := doMITM("GET", "/mock", nil)
	if rMock.StatusCode != 201 || string(mockBody) != `{"mocked":true}` {
		t.Fatalf("mock mismatch: %d %q", rMock.StatusCode, string(mockBody))
	}

	// 5. Capture buffer records all 5 and redacts Authorization header
	caps := it.Captures(10)
	if len(caps) != 5 {
		t.Fatalf("expected 5 captures, got %d", len(caps))
	}
	foundEcho := false
	for _, c := range caps {
		if c.RuleName == "rewrite-echo" {
			foundEcho = true
			if c.ReqHeaders["Authorization"] != "[redacted]" {
				t.Fatalf("expected Authorization redacted, got %q", c.ReqHeaders["Authorization"])
			}
			if !c.Rewritten || !strings.Contains(c.RespBodyPreview, "new-val") {
				t.Fatalf("unexpected echo capture: %+v", c)
			}
		}
	}
	if !foundEcho {
		t.Fatal("rewrite-echo capture not found")
	}
}
