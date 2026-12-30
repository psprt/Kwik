package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/kpp"
)

func TestRealityAuthorizedAndDecoyPassthrough(t *testing.T) {
	decoy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Real-Site", "cloudflare-decoy")
		_, _ = w.Write([]byte("real-decoy-https-body"))
	}))
	defer decoy.Close()
	decoyAddr := strings.TrimPrefix(decoy.URL, "https://")

	kp, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatal(err)
	}
	privBytes, _ := hex.DecodeString(kp.PrivateKey)
	allowedSIDs := ParseShortIDs([]string{kp.ShortID})
	cert, err := GenerateEphemeralCert("decoy.example")
	if err != nil {
		t.Fatal(err)
	}
	replay := kpp.NewReplayCache(2 * time.Minute)
	pskHex, _ := kpp.GeneratePSK()
	psk, _ := kpp.ParsePSK(pskHex)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				tlsConn, ok, err := RealityAccept(raw, privBytes, allowedSIDs, replay, cert, decoyAddr)
				if !ok || err != nil {
					return
				}
				defer tlsConn.Close()
				peek, keys, err := kpp.ServerHandshake(tlsConn, psk, replay)
				if err != nil || keys == nil {
					return
				}
				ms := kpp.NewMuxSession(peek, keys, false)
				ms.OnOpenTCP = func(_ uint32, _ string, st *kpp.MuxStream) {
					defer st.Close()
					_, _ = io.Copy(st, st)
				}
				ms.Start()
				<-ms.Done()
			}(c)
		}
	}()

	// 1. Authorized REALITY uTLS Chrome client succeeds
	ctx := context.Background()
	cConn, err := DialUTLS(ctx, ln.Addr().String(), UTLSOptions{
		ServerName:  "decoy.example",
		Fingerprint: "chrome",
		RealityPub:  kp.PublicKey,
		ShortID:     kp.ShortID,
	})
	if err != nil {
		t.Fatalf("REALITY client dial failed: %v", err)
	}
	keys, err := kpp.ClientHandshake(cConn, psk)
	if err != nil {
		t.Fatalf("KPP handshake over REALITY failed: %v", err)
	}
	ms := kpp.NewMuxSession(cConn, keys, true)
	ms.Start()
	defer ms.Close()
	st, err := ms.OpenTCP("echo:1234")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write([]byte("reality-chrome-ok"))
	got := make([]byte, 17)
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "reality-chrome-ok" {
		t.Fatalf("unexpected echo: %q", string(got))
	}

	// 2. Unauthorized HTTPS scanner hits same port -> talks DIRECTLY to decoy TLS server!
	hc := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	resp, err := hc.Get("https://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatalf("decoy passthrough failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.Header.Get("X-Real-Site") != "cloudflare-decoy" || string(body) != "real-decoy-https-body" {
		t.Fatalf("scanner did not reach real decoy: hdr=%q body=%q", resp.Header.Get("X-Real-Site"), string(body))
	}
}

func TestQUICTransportStreamsAndDatagrams(t *testing.T) {
	pskHex, _ := kpp.GeneratePSK()
	psk, _ := kpp.ParsePSK(pskHex)
	replay := kpp.NewReplayCache(2 * time.Minute)
	cert, err := GenerateEphemeralCert("localhost")
	if err != nil {
		t.Fatal(err)
	}
	qLn, err := ListenQUIC("127.0.0.1:0", cert, []string{"h3"})
	if err != nil {
		t.Fatal(err)
	}
	defer qLn.Close()

	go func() {
		qConn, err := qLn.Accept(context.Background())
		if err != nil {
			return
		}
		qs, err := AcceptQUICSession(context.Background(), qConn, psk, replay)
		if err != nil {
			return
		}
		qs.OnOpenTCP = func(_ string, st io.ReadWriteCloser) {
			defer st.Close()
			_, _ = io.Copy(st, st)
		}
		qs.OnOpenUDP = func(u *QUICUDPSession) {
			defer u.Close()
			pkt, err := u.RecvFrom()
			if err != nil {
				return
			}
			_ = u.SendTo(pkt.Addr, append([]byte("q:"), pkt.Data...))
		}
		qs.Serve()
	}()

	qs, err := DialQUICSession(context.Background(), qLn.Addr().String(), psk, QUICOptions{
		ServerName: "localhost",
		Insecure:   true,
	})
	if err != nil {
		t.Fatalf("QUIC dial failed: %v", err)
	}
	defer qs.Close()

	st, err := qs.OpenTCP("target.local:80")
	if err != nil {
		t.Fatal(err)
	}
	msg := bytes.Repeat([]byte("quic-h3-stream-"), 100)
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msg, got) {
		t.Fatal("QUIC stream echo mismatch")
	}

	u, err := qs.OpenUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if err := u.SendTo("1.1.1.1:53", []byte("dns-q")); err != nil {
		t.Fatal(err)
	}
	resp, err := u.RecvFrom()
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Data) != "q:dns-q" {
		t.Fatalf("unexpected QUIC datagram echo: %+v", resp)
	}
}
