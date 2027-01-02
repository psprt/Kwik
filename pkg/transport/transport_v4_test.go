package transport

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/kpp"
	"crypto/hkdf"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func TestHTTPUpgradeBidirectional(t *testing.T) {
	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	payload := make([]byte, 80*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		sc, path, err := AcceptHTTPUpgrade(sSide)
		if err != nil {
			errCh <- err
			return
		}
		if path != "/hu-test" {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		_, err = io.Copy(sc, sc)
		errCh <- err
	}()

	cc, err := DialHTTPUpgrade(cSide, "example.com", "/hu-test")
	if err != nil {
		t.Fatalf("DialHTTPUpgrade: %v", err)
	}

	go func() {
		_, _ = cc.Write(payload)
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(cc, got); err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("httpupgrade payload mismatch")
	}
	_ = cc.Close()
	select {
	case <-errCh:
	case <-time.After(2 * time.Second):
	}
}

func TestGRPCBidirectionalStream(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	h2s := &http2.Server{}
	srv := &http.Server{
		Handler: h2c.NewHandler(NewGRPCHandler("CustomGun", func(c net.Conn) {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}), h2s),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	raw, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cc, err := DialGRPC(ctx, raw, "example.com", "CustomGun")
	if err != nil {
		t.Fatalf("DialGRPC: %v", err)
	}
	defer cc.Close()

	payload := make([]byte, 96*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = cc.Write(payload)
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(cc, got); err != nil {
		t.Fatalf("grpc ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("grpc bidirectional payload mismatch")
	}
}

func TestRealityLargePQClientHelloAndFallback(t *testing.T) {
	kp, err := GenerateRealityKeypair()
	if err != nil {
		t.Fatal(err)
	}
	privBytes, _ := hex.DecodeString(kp.PrivateKey)
	pubBytes, _ := hex.DecodeString(kp.PublicKey)
	sid := parseShortID(kp.ShortID)
	allowed := ParseShortIDs([]string{kp.ShortID})
	replay := kpp.NewReplayCache(time.Minute)

	// Build a ~1.5 KB ClientHello with a 1216B X25519MLKEM768 (0x11ec) key_share before X25519 (0x001d).
	cliPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var random [32]byte
	_, _ = rand.Read(random[:])
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	body.Write(random[:])
	body.WriteByte(32)
	sidOff := 4 + body.Len()
	body.Write(make([]byte, 32))
	body.Write([]byte{0x00, 0x02, 0x13, 0x01})
	body.Write([]byte{0x01, 0x00})

	var ksList bytes.Buffer
	ksList.Write([]byte{0x11, 0xec})
	_ = binary.Write(&ksList, binary.BigEndian, uint16(1216))
	ksList.Write(bytes.Repeat([]byte{0x77}, 1216))
	ksList.Write([]byte{0x00, 0x1d})
	_ = binary.Write(&ksList, binary.BigEndian, uint16(32))
	ksList.Write(cliPriv.PublicKey().Bytes())

	var exts bytes.Buffer
	exts.Write([]byte{0x00, 0x33})
	_ = binary.Write(&exts, binary.BigEndian, uint16(2+ksList.Len()))
	_ = binary.Write(&exts, binary.BigEndian, uint16(ksList.Len()))
	exts.Write(ksList.Bytes())
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01)
	ln := body.Len()
	hs.Write([]byte{byte(ln >> 16), byte(ln >> 8), byte(ln)})
	hs.Write(body.Bytes())
	hsRaw := hs.Bytes()

	// Seal REALITY v2 SessionID with zeroed-SessionID ClientHello AAD.
	srvPub, _ := ecdh.X25519().NewPublicKey(pubBytes)
	shared, _ := cliPriv.ECDH(srvPub)
	authKey, err := hkdf.Key(sha256.New, shared, random[:20], realityV2Info, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(authKey)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	var plain [16]byte
	plain[0] = realityV2Marker
	binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
	copy(plain[8:16], sid[:])
	aad := make([]byte, len(hsRaw))
	copy(aad, hsRaw)
	clear(aad[sidOff : sidOff+32])
	sealedSID := gcm.Seal(nil, random[20:32], plain[:], aad)
	copy(hsRaw[sidOff:sidOff+32], sealedSID)

	// Split ClientHello across 2 TLS Handshake records.
	makeRec := func(p []byte) []byte {
		var r bytes.Buffer
		r.Write([]byte{0x16, 0x03, 0x01})
		_ = binary.Write(&r, binary.BigEndian, uint16(len(p)))
		r.Write(p)
		return r.Bytes()
	}
	multi := append(makeRec(hsRaw[:700]), makeRec(hsRaw[700:])...)

	fields, err := extractClientHelloRealityFields(multi)
	if err != nil {
		t.Fatalf("extractClientHelloRealityFields multi-record PQ failed: %v", err)
	}
	if !bytes.Equal(fields.clientX25519Pub, cliPriv.PublicKey().Bytes()) {
		t.Fatal("failed to locate 0x001d X25519 key_share after 0x11ec PQ key_share")
	}
	if !verifyRealityClientHello(fields, privBytes, allowed, replay) {
		t.Fatal("verifyRealityClientHello rejected valid multi-record PQ ClientHello")
	}
	// Replay must fail.
	if verifyRealityClientHello(fields, privBytes, allowed, replay) {
		t.Fatal("verifyRealityClientHello accepted replayed PQ ClientHello")
	}

	// Verify RealityAccept preserves full multi-record PQ bytes when splicing invalid auth to decoy fallback.
	decoyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer decoyLn.Close()
	gotDecoy := make(chan []byte, 1)
	go func() {
		dc, err := decoyLn.Accept()
		if err != nil {
			return
		}
		defer dc.Close()
		buf := make([]byte, len(multi))
		_, _ = io.ReadFull(dc, buf)
		gotDecoy <- buf
	}()
	cSide, sSide := net.Pipe()
	go func() {
		_, _ = cSide.Write(multi[:500])
		time.Sleep(10 * time.Millisecond)
		_, _ = cSide.Write(multi[500:])
		_ = cSide.Close()
	}()
	cert, _ := GenerateEphemeralCert("decoy.local")
	_, ok, _ := RealityAccept(sSide, privBytes, allowed, replay, cert, decoyLn.Addr().String())
	if ok {
		t.Fatal("expected fallback for replayed PQ ClientHello")
	}
	select {
	case recv := <-gotDecoy:
		if !bytes.Equal(recv, multi) {
			t.Fatalf("decoy fallback bytes truncated/corrupted: got %d want %d", len(recv), len(multi))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for decoy fallback bytes")
	}
}
