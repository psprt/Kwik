package outbound

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/sub"
	"github.com/psprt/kwik/pkg/transport"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/net/http2"
)

func selfSignedTLSConfig(t *testing.T, protos []string) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   protos,
	}
}

func TestVLESSVisionAndStandardInterop(t *testing.T) {
	uuidStr := "11111111-2222-3333-4444-555555555555"
	wantUUID, err := ParseUUID(uuidStr)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()

		// Read VLESS v0 request header: ver(1) + uuid(16) + addonsLen(1) + addons + cmd(1) + port(2) + atyp(1) + addr
		var h [18]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			t.Errorf("read vless header: %v", err)
			return
		}
		if h[0] != vlessVersion || !bytes.Equal(h[1:17], wantUUID[:]) {
			t.Errorf("unexpected vless version or uuid")
			return
		}
		addons := make([]byte, h[17])
		if _, err := io.ReadFull(c, addons); err != nil {
			t.Errorf("read addons: %v", err)
			return
		}
		if !bytes.Contains(addons, []byte("xtls-rprx-vision")) {
			t.Errorf("expected xtls-rprx-vision in addons, got %x", addons)
			return
		}
		// Skip cmd(1) + port(2) + atyp(1) + domain
		var meta [4]byte
		if _, err := io.ReadFull(c, meta[:]); err != nil {
			t.Errorf("read cmd/port/atyp: %v", err)
			return
		}
		if meta[3] == vlessAddrDomain {
			var dl [1]byte
			_, _ = io.ReadFull(c, dl[:])
			_, _ = io.CopyN(io.Discard, c, int64(dl[0]))
		}

		// Read first Vision-padded client block (TLS handshake record 0x16 0x03 ...).
		var vhdr [21]byte
		if _, err := io.ReadFull(c, vhdr[:]); err != nil {
			t.Errorf("read vision header: %v", err)
			return
		}
		if !bytes.Equal(vhdr[:16], wantUUID[:]) {
			t.Errorf("vision uuid mismatch")
			return
		}
		cmd := vhdr[16]
		clen := binary.BigEndian.Uint16(vhdr[17:19])
		plen := binary.BigEndian.Uint16(vhdr[19:21])
		if cmd != visionCmdPaddingContinue {
			t.Errorf("expected padding continue cmd 0x00, got 0x%02x", cmd)
		}
		payload := make([]byte, clen)
		if _, err := io.ReadFull(c, payload); err != nil {
			t.Errorf("read vision payload: %v", err)
			return
		}
		_, _ = io.CopyN(io.Discard, c, int64(plen))

		// Second client block is TLS app data (0x17 0x03) -> transitions to direct copy (0x02).
		var vhdr2 [5]byte
		if _, err := io.ReadFull(c, vhdr2[:]); err != nil {
			t.Errorf("read vision block2: %v", err)
			return
		}
		if vhdr2[0] != visionCmdPaddingDirect {
			t.Errorf("expected direct copy cmd 0x02, got 0x%02x", vhdr2[0])
		}
		clen2 := binary.BigEndian.Uint16(vhdr2[1:3])
		plen2 := binary.BigEndian.Uint16(vhdr2[3:5])
		appData := make([]byte, clen2)
		_, _ = io.ReadFull(c, appData)
		_, _ = io.CopyN(io.Discard, c, int64(plen2))

		// After 0x02, subsequent writes arrive raw (unframed).
		rawTail := make([]byte, 5)
		if _, err := io.ReadFull(c, rawTail); err != nil {
			t.Errorf("read raw tail after direct copy: %v", err)
			return
		}

		// Respond with VLESS resp header [0,0] + Vision-padded block (0x02) + raw trailing bytes.
		var resp bytes.Buffer
		resp.Write([]byte{0x00, 0x00})
		resp.Write(wantUUID[:])
		resp.WriteByte(visionCmdPaddingDirect)
		_ = binary.Write(&resp, binary.BigEndian, uint16(len(appData)))
		_ = binary.Write(&resp, binary.BigEndian, uint16(37)) // random padding bytes
		resp.Write(appData)
		resp.Write(bytes.Repeat([]byte{0xaa}, 37))
		resp.Write(rawTail)
		_, _ = c.Write(resp.Bytes())
	}()

	ob, err := NewVLESSOutbound(VLESSOptions{
		Tag:    "vless-vision",
		Server: ln.Addr().String(),
		UUID:   uuidStr,
		Flow:   "xtls-rprx-vision",
		Outer:  transport.OuterOptions{Transport: "tcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := ob.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	hello := []byte{0x16, 0x03, 0x03, 0x00, 0x04, 't', 'e', 's', 't'}
	if _, err := conn.Write(hello); err != nil {
		t.Fatal(err)
	}
	app := []byte{0x17, 0x03, 0x03, 0x00, 0x04, 'a', 'p', 'p', '1'}
	if _, err := conn.Write(app); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("HELLO")); err != nil {
		t.Fatal(err)
	}

	want := append(append([]byte{}, app...), []byte("HELLO")...)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read vision response: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("vision round-trip mismatch: got %x want %x", got, want)
	}

	// Verify UDP bounds guard rejects oversized datagrams.
	uh, err := ob.OpenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer uh.Close()
	if err := uh.SendTo("1.1.1.1:53", make([]byte, 70000)); err == nil {
		t.Fatal("expected error for UDP payload > 65535 bytes")
	}
	wg.Wait()
}

func TestXHTTPStreamOnePacketUpAndURIRoundTrip(t *testing.T) {
	// URI parse verification for XHTTP / SplitHTTP incl. mux params
	node, err := sub.ParseURI("vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=tls&sni=example.com&path=/api/v1/stream&mode=stream-up&max_conns=2&max_reuse=16&fp=chrome#xhttp-node")
	if err != nil {
		t.Fatalf("ParseURI xhttp failed: %v", err)
	}
	obCfg, err := node.ToOutbound("xhttp-test")
	if err != nil {
		t.Fatalf("ToOutbound xhttp failed: %v", err)
	}
	if obCfg.Transport != "xhttp+utls" || obCfg.XHTTPMode != "stream-up" || obCfg.XHTTPPath != "/api/v1/stream" || obCfg.XHTTPMaxConns != 2 || obCfg.XHTTPMaxReuse != 16 {
		t.Fatalf("unexpected xhttp outbound config: %+v", obCfg)
	}

	tlsCfg := selfSignedTLSConfig(t, []string{"h2"})
	handler := transport.NewXHTTPHandler("/split", func(c net.Conn) {
		defer c.Close()
		_, _ = io.Copy(c, c)
	})
	srv := &http.Server{Handler: handler}
	_ = http2.ConfigureServer(srv, &http2.Server{})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	for _, mode := range []string{"stream-one", "stream-up", "packet-up"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := transport.DialOuterStream(ctx, ln.Addr().String(), transport.OuterOptions{
				Transport:  "xhttp+tls",
				ServerName: "127.0.0.1",
				Insecure:   true,
				XHTTPMode:  mode,
				XHTTPPath:  "/split",
			})
			if err != nil {
				t.Fatalf("dial xhttp %s: %v", mode, err)
			}
			defer conn.Close()

			payload := bytes.Repeat([]byte("KwikXHTTP-"), 4000) // > 32 KiB to exercise chunking
			errCh := make(chan error, 1)
			go func() {
				_, werr := conn.Write(payload)
				errCh <- werr
			}()
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("read xhttp %s: %v", mode, err)
			}
			if werr := <-errCh; werr != nil {
				t.Fatalf("write xhttp %s: %v", mode, werr)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("xhttp %s echo mismatch (got %d want %d)", mode, len(got), len(payload))
			}
		})
	}

	// Verify multiplexed H2 connection reuse: 4 concurrent streams share 1 TLS/TCP accept.
	t.Run("h2-mux-reuse", func(t *testing.T) {
		muxLnRaw, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer muxLnRaw.Close()
		var accepts int
		var aMu sync.Mutex
		cl := &countingListener{Listener: muxLnRaw, onAccept: func() {
			aMu.Lock()
			accepts++
			aMu.Unlock()
		}}
		muxSrv := &http.Server{Handler: handler}
		_ = http2.ConfigureServer(muxSrv, &http2.Server{})
		go func() { _ = muxSrv.Serve(cl) }()
		defer muxSrv.Close()

		var wg sync.WaitGroup
		errs := make(chan error, 4)
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				c, err := transport.DialOuterStream(ctx, cl.Addr().String(), transport.OuterOptions{
					Transport:     "xhttp+tls",
					ServerName:    "127.0.0.1",
					Insecure:      true,
					XHTTPMode:     "stream-up",
					XHTTPPath:     "/split",
					XHTTPMaxConns: 1,
					XHTTPMaxReuse: 8,
				})
				if err != nil {
					errs <- err
					return
				}
				defer c.Close()
				msg := []byte("mux-stream-ok-" + string(rune('0'+idx)))
				if _, err := c.Write(msg); err != nil {
					errs <- err
					return
				}
				buf := make([]byte, len(msg))
				if _, err := io.ReadFull(c, buf); err != nil {
					errs <- err
					return
				}
				if !bytes.Equal(buf, msg) {
					errs <- io.ErrUnexpectedEOF
				}
			}(i)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("h2-mux stream error: %v", err)
		}
		aMu.Lock()
		gotAccepts := accepts
		aMu.Unlock()
		if gotAccepts != 1 {
			t.Fatalf("expected 1 pooled TLS/TCP accept for 4 concurrent XHTTP streams, got %d", gotAccepts)
		}
	})
}

type countingListener struct {
	net.Listener
	onAccept func()
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil && l.onAccept != nil {
		l.onAccept()
	}
	return c, err
}

func TestGRPCUnknownFieldAndHTTPUpgradeEarlyData(t *testing.T) {
	// 1. gRPC frame decoder skips unknown protobuf fields cleanly.
	raw := transport.EncodeGRPCDataFrame([]byte("kwik-grpc"))
	// Inject protobuf field 2 (wire type 0, varint=42) after field 1.
	extra := []byte{0x10, 0x2a}
	origLen := binary.BigEndian.Uint32(raw[1:5])
	patched := make([]byte, 0, len(raw)+len(extra))
	patched = append(patched, raw[0])
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], origLen+uint32(len(extra)))
	patched = append(patched, lb[:]...)
	patched = append(patched, raw[5:]...)
	patched = append(patched, extra...)
	decoded, err := transport.DecodeGRPCDataFrame(bytes.NewReader(patched))
	if err != nil || string(decoded) != "kwik-grpc" {
		t.Fatalf("DecodeGRPCDataFrame unknown field skip failed: %q err=%v", decoded, err)
	}

	// 2. HTTPUpgrade preserves piggybacked early bytes sent in the same packet as 101 response.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		buf := make([]byte, 1024)
		_, _ = c2.Read(buf)
		_, _ = io.WriteString(c2, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nEARLY-BYTES")
	}()
	up, err := transport.DialHTTPUpgrade(c1, "example.com", "/up")
	if err != nil {
		t.Fatalf("DialHTTPUpgrade: %v", err)
	}
	early := make([]byte, len("EARLY-BYTES"))
	if _, err := io.ReadFull(up, early); err != nil || string(early) != "EARLY-BYTES" {
		t.Fatalf("expected early bytes, got %q err=%v", early, err)
	}
}

func TestNaiveProxyPaddingNegotiationInterop(t *testing.T) {
	tlsCfg := selfSignedTLSConfig(t, []string{"h2"})
	var gotAuth, gotPad string
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			gotAuth = r.Header.Get("Proxy-Authorization")
			gotPad = r.Header.Get("Padding")
			fl, _ := w.(http.Flusher)
			w.Header().Set("Padding-Type-Response", "1")
			w.WriteHeader(http.StatusOK)
			fl.Flush()
			buf := make([]byte, 4096)
			for {
				n, err := r.Body.Read(buf)
				if n > 0 {
					if _, werr := w.Write(buf[:n]); werr != nil {
						return
					}
					fl.Flush()
				}
				if err != nil {
					return
				}
			}
		}),
	}
	_ = http2.ConfigureServer(srv, &http2.Server{})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	ob, err := NewNaiveOutbound(NaiveOptions{
		Tag:        "naive-test",
		Server:     ln.Addr().String(),
		ServerName: "127.0.0.1",
		Username:   "user",
		Password:   "pass",
		Insecure:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()

	st, err := ob.DialTCP(context.Background(), "example.com:443")
	if err != nil {
		t.Fatalf("naive DialTCP: %v", err)
	}
	defer st.Close()
	msg := []byte("naive-h2-echo-check")
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("naive echo mismatch: got %q want %q", got, msg)
	}
	if !strings.HasPrefix(gotAuth, "Basic ") || len(gotPad) < 16 {
		t.Fatalf("unexpected naive headers: auth=%q pad=%q", gotAuth, gotPad)
	}
}

func TestMASQUEVarintCapsuleAndH3Interop(t *testing.T) {
	// 1. RFC 9000 varint round-trip across 1, 2, 4, and 8-byte boundaries.
	for _, val := range []uint64{0, 63, 64, 16383, 16384, 1073741823, 1073741824, 9000000000} {
		enc, err := appendQUICVarint(nil, val)
		if err != nil {
			t.Fatalf("appendQUICVarint(%d): %v", val, err)
		}
		dec, err := readQUICVarint(bytes.NewReader(enc))
		if err != nil || dec != val {
			t.Fatalf("readQUICVarint(%d) -> %d err=%v", val, dec, err)
		}
	}

	// 2. Unknown capsule skipping + multi-byte varint payload in RecvFrom.
	var stream bytes.Buffer
	// Unknown capsule type 0x17 with 5-byte payload
	b, _ := appendQUICVarint(nil, 0x17)
	b, _ = appendQUICVarint(b, 5)
	b = append(b, []byte("skip!")...)
	stream.Write(b)
	// Valid DATAGRAM capsule (type 0x00) with > 63 byte payload (2-byte varint length!)
	dgram := bytes.Repeat([]byte("M"), 120)
	b, _ = appendQUICVarint(nil, 0x00)
	b, _ = appendQUICVarint(b, uint64(1+len(dgram)))
	b = append(b, 0x00)
	b = append(b, dgram...)
	stream.Write(b)

	u := &masqueUDP{r: io.NopCloser(&stream), target: "1.1.1.1:53"}
	tgt, got, err := u.RecvFrom()
	if err != nil || tgt != "1.1.1.1:53" || !bytes.Equal(got, dgram) {
		t.Fatalf("masque RecvFrom failed: tgt=%q len=%d err=%v", tgt, len(got), err)
	}

	// 3. HTTP/3 CONNECT-UDP / CONNECT loopback sanity check.
	tlsCfg := selfSignedTLSConfig(t, []string{"h3"})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	h3Srv := &http3.Server{
		TLSConfig:  tlsCfg,
		QUICConfig: &quic.Config{EnableDatagrams: true},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				fl, _ := w.(http.Flusher)
				w.WriteHeader(http.StatusOK)
				fl.Flush()
				buf := make([]byte, 4096)
				for {
					n, err := r.Body.Read(buf)
					if n > 0 {
						if _, werr := w.Write(buf[:n]); werr != nil {
							return
						}
						fl.Flush()
					}
					if err != nil {
						return
					}
				}
			}
			http.Error(w, "bad method", http.StatusMethodNotAllowed)
		}),
	}
	go func() { _ = h3Srv.Serve(pc) }()
	defer h3Srv.Close()

	ob, err := NewMASQUEOutbound(MASQUEOptions{
		Tag:        "masque-h3",
		Server:     pc.LocalAddr().String(),
		ServerName: "127.0.0.1",
		Insecure:   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := ob.DialTCP(ctx, "example.com:443")
	if err != nil {
		t.Fatalf("masque DialTCP: %v", err)
	}
	defer st.Close()
	payload := []byte("masque-h3-tcp-ok")
	if _, err := st.Write(payload); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(st, echo); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(echo, payload) {
		t.Fatalf("masque echo mismatch: got %q want %q", echo, payload)
	}
}

func TestWireGuardHandshakeDeadlineAndAntiReplay(t *testing.T) {
	genKeypair := func() ([32]byte, [32]byte) {
		var priv, pub [32]byte
		_, _ = rand.Read(priv[:])
		priv[0] &= 248
		priv[31] &= 127
		priv[31] |= 64
		curve25519.ScalarBaseMult(&pub, &priv)
		return priv, pub
	}
	cliPriv, cliPub := genKeypair()
	srvPriv, srvPub := genKeypair()
	var psk [32]byte
	_, _ = rand.Read(psk[:])

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	var srvSend, srvRecv interface {
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
	}
	errCh := make(chan error, 1)
	go func() {
		var buf [2048]byte
		n, addr, err := pc.ReadFrom(buf[:])
		if err != nil {
			errCh <- err
			return
		}
		if n != 148 || buf[0] != wgMsgInitiation {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		cliIdx := binary.LittleEndian.Uint32(buf[4:8])
		var cliEph [32]byte
		copy(cliEph[:], buf[8:40])

		ck := wgHash([]byte(wgConstruction))
		hash := wgHash(ck[:], []byte(wgIdentifier))
		hash = wgHash(hash[:], srvPub[:])
		hash = wgHash(hash[:], cliEph[:])
		ck, _ = wgKDF2(ck[:], cliEph[:])
		ss1, _ := curve25519.X25519(srvPriv[:], cliEph[:])
		var key [32]byte
		ck, key = wgKDF2(ck[:], ss1)
		aead1, _ := chacha20poly1305.New(key[:])
		var zn [12]byte
		gotStatic, err := aead1.Open(nil, zn[:], buf[40:88], hash[:])
		if err != nil || !bytes.Equal(gotStatic, cliPub[:]) {
			errCh <- err
			return
		}
		hash = wgHash(hash[:], buf[40:88])
		ss2, _ := curve25519.X25519(srvPriv[:], cliPub[:])
		ck, key = wgKDF2(ck[:], ss2)
		aead2, _ := chacha20poly1305.New(key[:])
		if _, err := aead2.Open(nil, zn[:], buf[88:116], hash[:]); err != nil {
			errCh <- err
			return
		}
		hash = wgHash(hash[:], buf[88:116])

		// Build WireGuard Noise_IKpsk2 response.
		srvEphPriv, srvEphPub := genKeypair()
		var resp [92]byte
		resp[0] = wgMsgResponse
		srvIdx := uint32(0x12345678)
		binary.LittleEndian.PutUint32(resp[4:8], srvIdx)
		binary.LittleEndian.PutUint32(resp[8:12], cliIdx)
		copy(resp[12:44], srvEphPub[:])
		ck, _ = wgKDF2(ck[:], srvEphPub[:])
		hash = wgHash(hash[:], srvEphPub[:])
		ssEE, _ := curve25519.X25519(srvEphPriv[:], cliEph[:])
		ck, _ = wgKDF2(ck[:], ssEE)
		ssSE, _ := curve25519.X25519(srvEphPriv[:], cliPub[:])
		ck, _ = wgKDF2(ck[:], ssSE)
		var tau [32]byte
		ck, tau, key = wgKDF3(ck[:], psk[:])
		hash = wgHash(hash[:], tau[:])
		aead3, _ := chacha20poly1305.New(key[:])
		emptyEnc := aead3.Seal(nil, zn[:], nil, hash[:])
		copy(resp[44:60], emptyEnc)

		recvK, sendK := wgKDF2(ck[:], nil)
		srvRecv, _ = chacha20poly1305.New(recvK[:])
		srvSend, _ = chacha20poly1305.New(sendK[:])
		_, _ = pc.WriteTo(resp[:], addr)

		// Read one encrypted transport packet from client and echo it back.
		n, addr, err = pc.ReadFrom(buf[:])
		if err != nil {
			errCh <- err
			return
		}
		var rn [12]byte
		copy(rn[4:12], buf[8:16])
		plain, err := srvRecv.Open(nil, rn[:], buf[16:n], nil)
		if err != nil {
			errCh <- err
			return
		}
		out := make([]byte, 16, 16+len(plain)+16)
		out[0] = wgMsgTransport
		binary.LittleEndian.PutUint32(out[4:8], cliIdx)
		binary.LittleEndian.PutUint64(out[8:16], 1)
		var sn [12]byte
		binary.LittleEndian.PutUint64(sn[4:12], 1)
		out = srvSend.Seal(out, sn[:], plain, nil)
		_, _ = pc.WriteTo(out, addr)
		errCh <- nil
	}()

	wgOb, err := NewWireGuardOutbound(WireGuardOptions{
		Tag:           "wg-test",
		Server:        pc.LocalAddr().String(),
		PrivateKey:    base64.StdEncoding.EncodeToString(cliPriv[:]),
		PeerPublicKey: base64.StdEncoding.EncodeToString(srvPub[:]),
		PreSharedKey:  base64.StdEncoding.EncodeToString(psk[:]),
		Reserved:      []uint8{0x01, 0x02, 0x03},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer wgOb.Close()

	// Use a short handshake deadline to prove post-handshake Read clears the deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	uh, err := wgOb.OpenUDP(ctx)
	if err != nil {
		t.Fatalf("wireguard handshake: %v", err)
	}
	defer uh.Close()
	time.Sleep(250 * time.Millisecond)

	msg := []byte("wireguard-noise-ikpsk2-payload")
	if err := uh.SendTo("peer", msg); err != nil {
		t.Fatalf("wireguard SendTo: %v", err)
	}
	_, got, err := uh.RecvFrom()
	if err != nil {
		t.Fatalf("wireguard RecvFrom after handshake deadline elapsed: %v", err)
	}
	if !bytes.HasPrefix(got, msg) {
		t.Fatalf("wireguard payload mismatch: got %q want prefix %q", got, msg)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("wireguard responder error: %v", err)
	}

	// Verify anti-replay rejects duplicate counter=1 packet.
	var replay [12]byte
	binary.LittleEndian.PutUint64(replay[4:12], 1)
	dup := make([]byte, 16, 48)
	dup[0] = wgMsgTransport
	binary.LittleEndian.PutUint32(dup[4:8], wgOb.senderIdx)
	binary.LittleEndian.PutUint64(dup[8:16], 1)
	dup = srvSend.Seal(dup, replay[:], []byte("dup"), nil)
	if _, err := wgOb.OpenTransport(dup); err == nil {
		t.Fatal("expected anti-replay rejection for duplicate counter=1")
	}
}
