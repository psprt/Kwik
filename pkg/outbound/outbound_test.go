package outbound

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/transport"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

func TestBLAKE3OfficialVectors(t *testing.T) {
	// Official BLAKE3-256 test vector for empty input ""
	empty := blake3Hash(nil)
	const wantEmpty = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
	if got := hex.EncodeToString(empty[:]); got != wantEmpty {
		t.Fatalf("BLAKE3('') = %s, want %s", got, wantEmpty)
	}
	// Official BLAKE3-256 test vector for "abc"
	abc := blake3Hash([]byte("abc"))
	const wantABC = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
	if got := hex.EncodeToString(abc[:]); got != wantABC {
		t.Fatalf("BLAKE3('abc') = %s, want %s", got, wantABC)
	}
	// Multi-chunk (>1024B) test vector (2048 bytes of 0,1,2..251 repeating)
	buf := make([]byte, 2048)
	for i := range buf {
		buf[i] = byte(i % 251)
	}
	multi := blake3Hash(buf)
	const want2048 = "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
	if got := hex.EncodeToString(multi[:]); got != want2048 {
		t.Fatalf("BLAKE3(2048B) = %s, want %s", got, want2048)
	}
	// Derive key determinism check
	k1 := blake3DeriveKey(ss2022KeyContext, []byte("test-material"))
	k2 := blake3DeriveKey(ss2022KeyContext, []byte("test-material"))
	if k1 != k2 || k1 == [32]byte{} {
		t.Fatal("blake3DeriveKey inconsistent or zero")
	}
}

func TestSocksAddrRoundTrip(t *testing.T) {
	for _, addr := range []string{"1.1.1.1:53", "example.com:443", "[2001:db8::1]:8080"} {
		b, err := EncodeSocksAddr(addr)
		if err != nil {
			t.Fatalf("encode %s: %v", addr, err)
		}
		got, rest, err := DecodeSocksAddr(b)
		if err != nil || len(rest) != 0 || got != addr {
			t.Fatalf("roundtrip %s -> got=%q rest=%d err=%v", addr, got, len(rest), err)
		}
	}
}

func TestShadowsocksLegacyAEADAndUTLS(t *testing.T) {
	password := "kwik-ss-test-pw"
	masterKey := evpBytesToKey(password, 16)
	cert, err := transport.GenerateEphemeralCert("localhost")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		salt := make([]byte, 16)
		if _, err := io.ReadFull(conn, salt); err != nil {
			return
		}
		rKey, _ := hkdf.Key(sha1.New, masterKey, salt, "ss-subkey", 16)
		blk, _ := aes.NewCipher(rKey)
		rAEAD, _ := cipher.NewGCM(blk)
		rNonce := make([]byte, 12)
		readChunk := func() ([]byte, error) {
			el := make([]byte, 2+16)
			if _, err := io.ReadFull(conn, el); err != nil {
				return nil, err
			}
			lp, err := rAEAD.Open(nil, rNonce, el, nil)
			if err != nil {
				return nil, err
			}
			incLENonce(rNonce)
			n := int(binary.BigEndian.Uint16(lp) & 0x3FFF)
			ep := make([]byte, n+16)
			if _, err := io.ReadFull(conn, ep); err != nil {
				return nil, err
			}
			pt, err := rAEAD.Open(nil, rNonce, ep, nil)
			incLENonce(rNonce)
			return pt, err
		}
		addrChunk, err := readChunk()
		if err != nil {
			return
		}
		target, _, err := DecodeSocksAddr(addrChunk)
		if err != nil {
			return
		}
		pay, err := readChunk()
		if err != nil {
			return
		}
		wSalt := make([]byte, 16)
		_, _ = rand.Read(wSalt)
		wKey, _ := hkdf.Key(sha1.New, masterKey, wSalt, "ss-subkey", 16)
		wb, _ := aes.NewCipher(wKey)
		wAEAD, _ := cipher.NewGCM(wb)
		wNonce := make([]byte, 12)
		resp := append([]byte(target+"|"), pay...)
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
		var out []byte
		out = append(out, wSalt...)
		out = append(out, wAEAD.Seal(nil, wNonce, lb[:], nil)...)
		incLENonce(wNonce)
		out = append(out, wAEAD.Seal(nil, wNonce, resp, nil)...)
		_, _ = conn.Write(out)
	}()

	ob, err := NewShadowsocksOutbound(ShadowsocksOptions{
		Tag:      "ss-utls",
		Server:   ln.Addr().String(),
		Method:   "aes-128-gcm",
		Password: password,
		Outer: transport.OuterOptions{
			Transport:   "utls",
			Fingerprint: "chrome",
			ServerName:  "localhost",
			Insecure:    true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err := ob.DialTCP(context.Background(), "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Write([]byte("hello-ss-utls")); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "example.com:80|hello-ss-utls" {
		t.Fatalf("unexpected SS+uTLS echo: %q", string(got))
	}
}

func TestShadowsocks2022TCPAndUDP(t *testing.T) {
	psk := make([]byte, 16)
	_, _ = rand.Read(psk)
	pskB64 := base64.StdEncoding.EncodeToString(psk)

	// TCP server (SIP022 2022-blake3-aes-128-gcm)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		reqSalt := make([]byte, 16)
		if _, err := io.ReadFull(c, reqSalt); err != nil {
			return
		}
		mat := append(append([]byte(nil), psk...), reqSalt...)
		rKey := blake3DeriveKey(ss2022KeyContext, mat)
		rb, _ := aes.NewCipher(rKey[:16])
		rAEAD, _ := cipher.NewGCM(rb)
		rNonce := make([]byte, 12)
		open := func(n int) ([]byte, error) {
			ct := make([]byte, n+16)
			if _, err := io.ReadFull(c, ct); err != nil {
				return nil, err
			}
			pt, err := rAEAD.Open(nil, rNonce, ct, nil)
			incLENonce(rNonce)
			return pt, err
		}
		fix, err := open(11)
		if err != nil || fix[0] != 0x00 {
			return
		}
		varLen := int(binary.BigEndian.Uint16(fix[9:11]))
		varHdr, err := open(varLen)
		if err != nil {
			return
		}
		target, _, err := DecodeSocksAddr(varHdr)
		if err != nil {
			return
		}
		el, err := open(2)
		if err != nil {
			return
		}
		pay, err := open(int(binary.BigEndian.Uint16(el)))
		if err != nil {
			return
		}
		wSalt := make([]byte, 16)
		_, _ = rand.Read(wSalt)
		wMat := append(append([]byte(nil), psk...), wSalt...)
		wKey := blake3DeriveKey(ss2022KeyContext, wMat)
		wb, _ := aes.NewCipher(wKey[:16])
		wAEAD, _ := cipher.NewGCM(wb)
		wNonce := make([]byte, 12)
		body := append([]byte(target+":"), pay...)
		var rFix [1 + 8 + 16 + 2]byte
		rFix[0] = 0x01
		binary.BigEndian.PutUint64(rFix[1:9], uint64(time.Now().Unix()))
		copy(rFix[9:25], reqSalt)
		binary.BigEndian.PutUint16(rFix[25:27], uint16(len(body)))
		var out []byte
		out = append(out, wSalt...)
		out = append(out, wAEAD.Seal(nil, wNonce, rFix[:], nil)...)
		incLENonce(wNonce)
		out = append(out, wAEAD.Seal(nil, wNonce, body, nil)...)
		_, _ = c.Write(out)
	}()

	ob, err := NewShadowsocksOutbound(ShadowsocksOptions{
		Tag:      "ss2022",
		Server:   ln.Addr().String(),
		Method:   "2022-blake3-aes-128-gcm",
		Password: pskB64,
		Outer:    transport.OuterOptions{Transport: "tcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err := ob.DialTCP(context.Background(), "api.example:443")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Write([]byte("sip022-ok")); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "api.example:443:sip022-ok" {
		t.Fatalf("unexpected ss2022 echo: %q", string(got))
	}

	// UDP test
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		n, rAddr, err := pc.ReadFrom(buf)
		if err != nil || n < 32 {
			return
		}
		blk, _ := aes.NewCipher(psk)
		var hdr [16]byte
		blk.Decrypt(hdr[:], buf[:16])
		subkey := blake3DeriveKey(ss2022KeyContext, append(append([]byte(nil), psk...), hdr[0:8]...))
		ab, _ := aes.NewCipher(subkey[:16])
		aead, _ := cipher.NewGCM(ab)
		pt, err := aead.Open(nil, hdr[4:16], buf[16:n], nil)
		if err != nil {
			return
		}
		padLen := int(binary.BigEndian.Uint16(pt[9:11]))
		addr, pay, err := DecodeSocksAddr(pt[11+padLen:])
		if err != nil {
			return
		}
		// Reply packet: type(1=server) | ts(8) | clientSess(8) | padLen(2) | addr | payload
		var rhdr [16]byte
		copy(rhdr[0:8], []byte{1, 2, 3, 4, 5, 6, 7, 8})
		binary.BigEndian.PutUint64(rhdr[8:16], 1)
		rSub := blake3DeriveKey(ss2022KeyContext, append(append([]byte(nil), psk...), rhdr[0:8]...))
		rb, _ := aes.NewCipher(rSub[:16])
		rAEAD, _ := cipher.NewGCM(rb)
		abyt, _ := EncodeSocksAddr(addr)
		rPlain := make([]byte, 1+8+8+2+len(abyt)+len(pay))
		rPlain[0] = 0x01
		binary.BigEndian.PutUint64(rPlain[1:9], uint64(time.Now().Unix()))
		copy(rPlain[9:17], hdr[0:8])
		copy(rPlain[19:], abyt)
		copy(rPlain[19+len(abyt):], pay)
		var encH [16]byte
		blk.Encrypt(encH[:], rhdr[:])
		out := append(encH[:], rAEAD.Seal(nil, rhdr[4:16], rPlain, nil)...)
		_, _ = pc.WriteTo(out, rAddr)
	}()

	obU, _ := NewShadowsocksOutbound(ShadowsocksOptions{
		Tag: "ss2022-u", Server: pc.LocalAddr().String(), Method: "2022-blake3-aes-128-gcm", Password: pskB64,
	})
	uh, err := obU.OpenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer uh.Close()
	if err := uh.SendTo("1.1.1.1:53", []byte("udp-2022")); err != nil {
		t.Fatal(err)
	}
	rAddr, rData, err := uh.RecvFrom()
	if err != nil || rAddr != "1.1.1.1:53" || string(rData) != "udp-2022" {
		t.Fatalf("ss2022 UDP mismatch: addr=%q data=%q err=%v", rAddr, string(rData), err)
	}
}

func TestAnyTLSV2WireOrderAndPadding(t *testing.T) {
	pw := "anytls-secret-pw"
	wantHash := sha256.Sum256([]byte(pw))
	cert, err := transport.GenerateEphemeralCert("localhost")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gotSettings := make(chan string, 1)
	gotTarget := make(chan string, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var authHdr [34]byte
		if _, err := io.ReadFull(conn, authHdr[:]); err != nil {
			return
		}
		if !bytes.Equal(authHdr[:32], wantHash[:]) {
			return
		}
		p0 := int(binary.BigEndian.Uint16(authHdr[32:34]))
		if p0 > 0 {
			_, _ = io.CopyN(io.Discard, conn, int64(p0))
		}
		var synSeen, addrSeen bool
		var hdr [7]byte
		for {
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			cmd := hdr[0]
			sid := binary.BigEndian.Uint32(hdr[1:5])
			dLen := int(binary.BigEndian.Uint16(hdr[5:7]))
			data := make([]byte, dLen)
			if dLen > 0 {
				if _, err := io.ReadFull(conn, data); err != nil {
					return
				}
			}
			switch cmd {
			case anyCmdWaste:
			case anyCmdSettings:
				gotSettings <- string(data)
			case anyCmdSYN:
				if dLen != 0 {
					t.Errorf("AnyTLS cmdSYN must have dataLen=0, got %d", dLen)
				}
				synSeen = true
				_ = writeAnyFrame(conn, anyCmdSYNACK, sid, nil)
				_ = writeAnyFrame(conn, anyCmdHeartRequest, 0, nil)
			case anyCmdPSH:
				if synSeen && !addrSeen {
					addr, rest, err := DecodeSocksAddr(data)
					if err != nil {
						return
					}
					addrSeen = true
					gotTarget <- addr
					if len(rest) > 0 {
						_ = writeAnyFrame(conn, anyCmdPSH, sid, append([]byte("any:"), rest...))
					}
				} else {
					_ = writeAnyFrame(conn, anyCmdPSH, sid, append([]byte("any:"), data...))
				}
			case anyCmdFIN:
				return
			}
		}
	}()

	ob, err := NewAnyTLSOutbound(AnyTLSOptions{
		Tag:      "any-test",
		Server:   ln.Addr().String(),
		Password: pw,
		Outer:    transport.OuterOptions{Transport: "utls", Fingerprint: "chrome", ServerName: "localhost", Insecure: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()

	st, err := ob.DialTCP(context.Background(), "www.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Write([]byte("ping-any")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 12)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "any:ping-any" {
		t.Fatalf("unexpected AnyTLS echo: %q", string(buf))
	}
	setStr := <-gotSettings
	if !strings.Contains(setStr, "v=2") || !strings.Contains(setStr, "padding-md5=") {
		t.Fatalf("invalid AnyTLS settings: %q", setStr)
	}
	if tgt := <-gotTarget; tgt != "www.example.com:443" {
		t.Fatalf("unexpected AnyTLS target: %q", tgt)
	}
}

func TestTUICv5AuthTCPAndUDP(t *testing.T) {
	uuidStr := "123e4567-e89b-12d3-a456-426614174000"
	uuidBytes, _ := ParseUUID(uuidStr)
	pw := "tuic-v5-secret"
	cert, err := transport.GenerateEphemeralCert("localhost")
	if err != nil {
		t.Fatal(err)
	}
	qLn, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h3"},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer qLn.Close()

	authOK := make(chan bool, 1)
	go func() {
		conn, err := qLn.Accept(context.Background())
		if err != nil {
			return
		}
		// Verify TUIC v5 ExportKeyingMaterial auth on uni stream
		go func() {
			uni, err := conn.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			var pkt [50]byte
			if _, err := io.ReadFull(uni, pkt[:]); err != nil {
				return
			}
			tlsSt := conn.ConnectionState().TLS
			wantTok, _ := tlsSt.ExportKeyingMaterial(string(uuidBytes[:]), []byte(pw), 32)
			ok := pkt[0] == 0x05 && pkt[1] == 0x00 && bytes.Equal(pkt[2:18], uuidBytes[:]) && bytes.Equal(pkt[18:50], wantTok)
			authOK <- ok
		}()
		// Echo native UDP datagram
		go func() {
			raw, err := conn.ReceiveDatagram(context.Background())
			if err != nil {
				return
			}
			if len(raw) >= 10 && raw[0] == 0x05 && raw[1] == 0x02 {
				_ = conn.SendDatagram(raw)
			}
		}()
		st, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		var hdr [2]byte
		if _, err := io.ReadFull(st, hdr[:]); err != nil || hdr[0] != 0x05 || hdr[1] != 0x01 {
			return
		}
		buf := make([]byte, 256)
		n, err := st.Read(buf)
		if err != nil {
			return
		}
		addr, rest, err := DecodeTUICAddr(buf[:n])
		if err != nil {
			return
		}
		_, _ = st.Write(append([]byte(addr+":"), rest...))
	}()

	ob, err := NewTUICOutbound(TUICOptions{
		Tag: "tuic-test", Server: qLn.Addr().String(), UUID: uuidStr, Password: pw,
		ServerName: "localhost", Insecure: true, UDPRelayMode: "native",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()

	st, err := ob.DialTCP(context.Background(), "9.9.9.9:443")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write([]byte("tuic-ok"))
	got := make([]byte, len("9.9.9.9:443:tuic-ok"))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "9.9.9.9:443:tuic-ok" {
		t.Fatalf("unexpected TUIC TCP echo: %q", string(got))
	}
	if !<-authOK {
		t.Fatal("TUIC v5 ExportKeyingMaterial auth check failed")
	}
	uh, err := ob.OpenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer uh.Close()
	if err := uh.SendTo("8.8.8.8:53", []byte("dns-tuic")); err != nil {
		t.Fatal(err)
	}
	ra, rd, err := uh.RecvFrom()
	if err != nil || ra != "8.8.8.8:53" || string(rd) != "dns-tuic" {
		t.Fatalf("TUIC UDP mismatch: %q %q %v", ra, string(rd), err)
	}
}

func TestHysteria2AuthTCPAndUDP(t *testing.T) {
	pw := "hy2-secret"
	cert, err := transport.GenerateEphemeralCert("localhost")
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h3"},
	}
	qLn, err := quic.ListenAddr("127.0.0.1:0", tlsCfg, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer qLn.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Hysteria-Auth") != pw {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Hysteria-UDP", "true")
		w.Header().Set("Hysteria-CC-RX", "auto")
		w.WriteHeader(hy2StatusAuthOK)
	})
	h3Srv := http3.Server{
		Handler:         mux,
		EnableDatagrams: false,
		StreamHijacker: func(ft http3.FrameType, _ quic.ConnectionTracingID, s quic.Stream, err error) (bool, error) {
			if err != nil || uint64(ft) != hy2TCPRequestID {
				return false, nil
			}
			go func() {
				br := quicvarint.NewReader(s)
				aLen, _ := quicvarint.Read(br)
				aBuf := make([]byte, int(aLen))
				_, _ = io.ReadFull(s, aBuf)
				pLen, _ := quicvarint.Read(br)
				if pLen > 0 {
					_, _ = io.CopyN(io.Discard, s, int64(pLen))
				}
				var resp bytes.Buffer
				resp.WriteByte(0x00) // OK
				resp.Write(quicvarint.Append(nil, 0))
				resp.Write(quicvarint.Append(nil, 0))
				_, _ = s.Write(resp.Bytes())
				data := make([]byte, 7)
				if n, err := s.Read(data); err == nil {
					_, _ = s.Write(append([]byte(string(aBuf)+":"), data[:n]...))
				}
			}()
			return true, nil
		},
	}

	go func() {
		conn, err := qLn.Accept(context.Background())
		if err != nil {
			return
		}
		go func() { _ = h3Srv.ServeQUICConn(conn) }()
		// Echo UDP datagrams
		go func() {
			raw, err := conn.ReceiveDatagram(context.Background())
			if err != nil {
				return
			}
			_ = conn.SendDatagram(raw)
		}()
	}()

	ob, err := NewHysteria2Outbound(Hysteria2Options{
		Tag: "hy2-test", Server: qLn.Addr().String(), Password: pw, ServerName: "localhost", Insecure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ob.Close()

	st, err := ob.DialTCP(context.Background(), "hy.local:80")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.Write([]byte("hy2-tcp"))
	got := make([]byte, len("hy.local:80:hy2-tcp"))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "hy.local:80:hy2-tcp" {
		t.Fatalf("unexpected Hy2 TCP echo: %q", string(got))
	}

	uh, err := ob.OpenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer uh.Close()
	if err := uh.SendTo("1.0.0.1:53", []byte("hy2-udp")); err != nil {
		t.Fatal(err)
	}
	ra, rd, err := uh.RecvFrom()
	if err != nil || ra != "1.0.0.1:53" || string(rd) != "hy2-udp" {
		t.Fatalf("Hy2 UDP mismatch: %q %q %v", ra, string(rd), err)
	}
}
