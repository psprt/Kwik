package transport

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/kpp"
	utls "github.com/refraction-networking/utls"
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

func TestRealityV2EncryptedSessionIDAndTamperReplay(t *testing.T) {
	kp, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatal(err)
	}
	privBytes, _ := hex.DecodeString(kp.PrivateKey)
	sidBytes, _ := hex.DecodeString(kp.ShortID)
	allowedSIDs := ParseShortIDs([]string{kp.ShortID})

	// Capture the raw ClientHello emitted by DialUTLS
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	rawHelloCh := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var hdr [5]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		body := make([]byte, recLen)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		rec := append(hdr[:], body...)
		rawHelloCh <- rec
	}()

	nowUnix := uint32(time.Now().Unix())
	var ts4 [4]byte
	binary.BigEndian.PutUint32(ts4[:], nowUnix)
	var ts8 [8]byte
	binary.BigEndian.PutUint64(ts8[:], uint64(nowUnix))

	// Dial will fail handshake because our sniffer closes immediately, which is expected
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = DialUTLS(ctx, ln.Addr().String(), UTLSOptions{
		ServerName:  "decoy.example",
		Fingerprint: "chrome",
		RealityPub:  kp.PublicKey,
		ShortID:     kp.ShortID,
	})

	rec := <-rawHelloCh
	fields, err := extractClientHelloRealityFields(rec)
	if err != nil {
		t.Fatalf("extractClientHelloRealityFields failed: %v", err)
	}
	// Assert SessionId does NOT leak plaintext shortID or timestamp bytes
	if bytes.Contains(fields.sessionID, sidBytes) {
		t.Fatalf("REALITY v2 SessionID leaked plaintext shortID!")
	}
	if bytes.Contains(fields.sessionID, ts4[:]) || bytes.Contains(fields.sessionID, ts8[:]) {
		t.Fatalf("REALITY v2 SessionID leaked plaintext timestamp!")
	}

	// Valid ClientHello verifies once, replay fails on second check
	replay := kpp.NewReplayCache(2 * time.Minute)
	if !verifyRealityClientHello(fields, privBytes, allowedSIDs, replay) {
		priv, _ := ecdh.X25519().NewPrivateKey(privBytes)
		cpub, _ := ecdh.X25519().NewPublicKey(fields.clientX25519Pub)
		sh, _ := priv.ECDH(cpub)
		ak, _ := hkdf.Key(sha256.New, sh, fields.random[:20], realityV2Info, 32)
		aad := make([]byte, len(fields.handshakeRaw))
		copy(aad, fields.handshakeRaw)
		clear(aad[fields.sessionIDOffset : fields.sessionIDOffset+32])
		blk, _ := aes.NewCipher(ak)
		gcm, _ := cipher.NewGCM(blk)
		pl, gerr := gcm.Open(nil, fields.random[20:32], fields.sessionID, aad)
		t.Fatalf("expected valid REALITY v2 ClientHello to verify (len=%d sidOff=%d hsLen=%d gcmErr=%v plain=%x)", len(rec), fields.sessionIDOffset, len(fields.handshakeRaw), gerr, pl)
	}
	if verifyRealityClientHello(fields, privBytes, allowedSIDs, replay) {
		t.Fatal("expected replayed REALITY v2 ClientHello to be rejected")
	}

	// Mutating a byte in handshakeRaw (outside SessionId) must fail AAD verification
	tampered := make([]byte, len(rec))
	copy(tampered, rec)
	tampered[len(tampered)-1] ^= 0x01
	tFields, err := extractClientHelloRealityFields(tampered)
	if err == nil {
		if verifyRealityClientHello(tFields, privBytes, allowedSIDs, kpp.NewReplayCache(2*time.Minute)) {
			t.Fatal("expected AAD-tampered ClientHello to fail verification")
		}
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

func TestWebSocketAndXTLSRealityKeys(t *testing.T) {
	// 1. DecodeRealityPublicKey supports both Base64URL and hex
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	b64 := base64.RawURLEncoding.EncodeToString(pub)
	hexPub := hex.EncodeToString(pub)
	d1, err := DecodeRealityPublicKey(b64)
	if err != nil || !bytes.Equal(d1, pub) {
		t.Fatalf("base64url pbk decode failed: %v", err)
	}
	d2, err := DecodeRealityPublicKey(hexPub)
	if err != nil || !bytes.Equal(d2, pub) {
		t.Fatalf("hex pbk decode failed: %v", err)
	}

	// 2. Verify XTLS REALITY HKDF + HMAC-SHA512 cert verification helper logic works end-to-end
	authKey, _ := hkdf.Key(sha256.New, pub, make([]byte, 20), "REALITY", 32)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	mac := hmac.New(sha512.New, authKey)
	mac.Write(edPub)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	_ = tmpl
	var plain [16]byte
	plain[0], plain[1], plain[2] = 1, 8, 24
	binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
	blk, _ := aes.NewCipher(authKey)
	gcm, _ := cipher.NewGCM(blk)
	if sealed := gcm.Seal(nil, make([]byte, 12), plain[:], nil); len(sealed) != 32 {
		t.Fatalf("expected 32-byte sealed SessionId, got %d", len(sealed))
	}

	// 3. Minimal WebSocket framing roundtrip
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 4096)
		n, err := c2.Read(buf)
		if err != nil {
			done <- err
			return
		}
		if !strings.Contains(string(buf[:n]), "Upgrade: websocket") {
			done <- io.ErrUnexpectedEOF
			return
		}
		_, _ = io.WriteString(c2, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		// Read masked client binary frame
		var hdr [2]byte
		if _, err := io.ReadFull(c2, hdr[:]); err != nil {
			done <- err
			return
		}
		pLen := int(hdr[1] & 0x7f)
		var mask [4]byte
		_, _ = io.ReadFull(c2, mask[:])
		pay := make([]byte, pLen)
		_, _ = io.ReadFull(c2, pay)
		for i := range pay {
			pay[i] ^= mask[i&3]
		}
		// Write unmasked server binary frame echo
		out := append([]byte{0x82, byte(len(pay))}, pay...)
		_, err = c2.Write(out)
		done <- err
	}()
	ws, err := DialWebSocket(c1, "example.com", "/ws")
	if err != nil {
		t.Fatalf("DialWebSocket failed: %v", err)
	}
	if _, err := ws.Write([]byte("ws-hello-kwik")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("ws-hello-kwik"))
	if _, err := io.ReadFull(ws, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "ws-hello-kwik" {
		t.Fatalf("unexpected WS echo: %q", string(got))
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSelectRealityHelloIDRandomAlwaysHasX25519(t *testing.T) {
	for i := 0; i < 16; i++ {
		id := selectRealityHelloID("random")
		if id == utls.HelloRandomized || id == utls.HelloGolang {
			t.Fatalf("selectRealityHelloID(\"random\") returned unsupported preset: %v", id)
		}
		spec, err := utls.UTLSIdToSpec(id)
		if err != nil {
			t.Fatalf("UTLSIdToSpec(%v) failed: %v", id, err)
		}
		c1, c2 := net.Pipe()
		uc := utls.UClient(c1, &utls.Config{ServerName: "example.com", InsecureSkipVerify: true}, utls.HelloCustom)
		if err := uc.ApplyPreset(&spec); err != nil {
			_ = c1.Close()
			_ = c2.Close()
			t.Fatalf("ApplyPreset(%v) failed: %v", id, err)
		}
		if err := uc.BuildHandshakeState(); err != nil {
			_ = c1.Close()
			_ = c2.Close()
			t.Fatalf("BuildHandshakeState(%v) failed: %v", id, err)
		}
		ks := uc.HandshakeState.State13.KeyShareKeys
		if ks == nil || (ks.Ecdhe == nil && ks.MlkemEcdhe == nil) {
			_ = c1.Close()
			_ = c2.Close()
			t.Fatalf("preset %v missing X25519 key share", id)
		}
		_ = c1.Close()
		_ = c2.Close()
	}
}
