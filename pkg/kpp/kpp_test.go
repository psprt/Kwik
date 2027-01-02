package kpp

import (
	"bytes"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestHandshakeAndMuxTCPUDP(t *testing.T) {
	pskHex, err := GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}
	psk, err := ParsePSK(pskHex)
	if err != nil {
		t.Fatal(err)
	}
	replay := NewReplayCache(time.Minute)

	cConn, sConn := net.Pipe()
	errCh := make(chan error, 2)
	var cKeys, sKeys *SessionKeys

	go func() {
		var e error
		cKeys, e = ClientHandshake(cConn, psk)
		errCh <- e
	}()
	go func() {
		_, k, e := ServerHandshake(sConn, psk, replay)
		sKeys = k
		errCh <- e
	}()
	for i := 0; i < 2; i++ {
		if e := <-errCh; e != nil {
			t.Fatalf("handshake error: %v", e)
		}
	}

	cMux := NewMuxSession(cConn, cKeys, true)
	sMux := NewMuxSession(sConn, sKeys, false)
	defer cMux.Close()
	defer sMux.Close()

	sMux.OnOpenTCP = func(_ uint32, target string, st *MuxStream) {
		defer st.Close()
		if target != "echo.local:9999" {
			t.Errorf("unexpected target: %s", target)
		}
		_, _ = io.Copy(st, st)
	}
	sMux.OnOpenUDP = func(_ uint32, u *MuxUDPSession) {
		defer u.Close()
		pkt, err := u.RecvFrom()
		if err != nil {
			return
		}
		_ = u.SendTo(pkt.Addr, append([]byte("re:"), pkt.Data...))
	}

	cMux.Start()
	sMux.Start()

	// TCP echo stream
	st, err := cMux.OpenTCP("echo.local:9999")
	if err != nil {
		t.Fatal(err)
	}
	msg := bytes.Repeat([]byte("hello-kpp1-"), 200)
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msg, got) {
		t.Fatal("TCP echo mismatch")
	}
	_ = st.Close()

	// Full-Cone UDP echo
	u, err := cMux.OpenUDP()
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if err := u.SendTo("1.1.1.1:53", []byte("dns-query")); err != nil {
		t.Fatal(err)
	}
	resp, err := u.RecvFrom()
	if err != nil {
		t.Fatal(err)
	}
	if resp.Addr != "1.1.1.1:53" || string(resp.Data) != "re:dns-query" {
		t.Fatalf("unexpected UDP echo: %+v", resp)
	}
}

func TestActiveProbeTriggersFallback(t *testing.T) {
	pskHex, _ := GeneratePSK()
	psk, _ := ParsePSK(pskHex)
	replay := NewReplayCache(time.Minute)

	cConn, sConn := net.Pipe()
	go func() {
		_, _ = cConn.Write([]byte("GET / HTTP/1.1\r\nHost: decoy.example\r\n\r\n"))
		_ = cConn.Close()
	}()

	peek, keys, err := ServerHandshake(sConn, psk, replay)
	if err != ErrFallback || keys != nil {
		t.Fatalf("expected ErrFallback, got keys=%v err=%v", keys, err)
	}
	replayed, err := io.ReadAll(peek)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(replayed), "GET / HTTP/1.1") {
		t.Fatalf("PeekConn did not preserve probe bytes: %q", string(replayed))
	}
}

func TestReplayAttackRejected(t *testing.T) {
	pskHex, _ := GeneratePSK()
	psk, _ := ParsePSK(pskHex)
	replay := NewReplayCache(time.Minute)

	// Capture a valid client handshake preface
	c1, s1 := net.Pipe()
	captured := make(chan []byte, 1)
	go func() {
		_, _ = ClientHandshake(c1, psk)
		_ = c1.Close()
	}()
	go func() {
		buf := make([]byte, 4096)
		n, _ := s1.Read(buf)
		captured <- buf[:n]
		_ = s1.Close()
	}()
	raw := <-captured

	// Attempt 1: valid -> should succeed writing response
	c2, s2 := net.Pipe()
	go func() {
		_, _ = c2.Write(raw)
		_, _ = io.ReadAll(c2)
	}()
	_, k2, e2 := ServerHandshake(s2, psk, replay)
	_ = s2.Close()
	_ = c2.Close()
	if e2 != nil || k2 == nil || !k2.PostQuantum {
		t.Fatalf("first PQ handshake should pass, got keys=%v err=%v", k2, e2)
	}

	// Attempt 2: exact replay -> MUST return ErrFallback
	c3, s3 := net.Pipe()
	go func() {
		_, _ = c3.Write(raw)
		_ = c3.Close()
	}()
	_, k3, e3 := ServerHandshake(s3, psk, replay)
	_ = s3.Close()
	if e3 != ErrFallback || k3 != nil {
		t.Fatalf("replayed handshake must trigger ErrFallback, got err=%v", e3)
	}
}

func TestPQHybridHandshakeAndLegacyCompat(t *testing.T) {
	pskHex, _ := GeneratePSK()
	psk, _ := ParsePSK(pskHex)
	replay := NewReplayCache(time.Minute)

	// 1. Default PQ hybrid (X25519 + ML-KEM-768 + PSK)
	c1, s1 := net.Pipe()
	sErr := make(chan error, 1)
	sPQ := make(chan bool, 1)
	go func() {
		_, sk, err := ServerHandshake(s1, psk, replay)
		if err != nil {
			sErr <- err
			return
		}
		sPQ <- sk.PostQuantum
		ms := NewMuxSession(s1, sk, false)
		ms.OnOpenTCP = func(_ uint32, _ string, st *MuxStream) {
			defer st.Close()
			_, _ = io.Copy(st, st)
		}
		ms.Start()
		<-ms.Done()
		sErr <- nil
	}()
	ck, err := ClientHandshake(c1, psk)
	if err != nil {
		t.Fatalf("PQ ClientHandshake failed: %v", err)
	}
	if !ck.PostQuantum {
		t.Fatal("expected client session keys PostQuantum=true")
	}
	cm := NewMuxSession(c1, ck, true)
	cm.Start()
	st, err := cm.OpenTCP("example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("pq-mlkem768-psk-payload")
	if _, err := st.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(st, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(msg) {
		t.Fatalf("PQ echo mismatch: %q", string(got))
	}
	_ = st.Close()
	_ = cm.Close()
	if !<-sPQ {
		t.Fatal("expected server session keys PostQuantum=true")
	}
	if err := <-sErr; err != nil {
		t.Fatalf("PQ server err: %v", err)
	}

	// 2. Legacy X25519-only client (flags=0x00) remains compatible
	c2, s2 := net.Pipe()
	sDone := make(chan bool, 1)
	go func() {
		_, sk, err := ServerHandshake(s2, psk, replay)
		if err != nil {
			sDone <- false
			return
		}
		sDone <- !sk.PostQuantum
		_ = s2.Close()
	}()
	ck2, err := ClientHandshakeLegacy(c2, psk)
	_ = c2.Close()
	if err != nil || ck2.PostQuantum {
		t.Fatalf("legacy compat handshake failed: keys=%v err=%v", ck2, err)
	}
	if !<-sDone {
		t.Fatal("expected server to downgrade cleanly to legacy flags=0x00")
	}
}

func TestQoSSchedulerOrder(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()
	ms := NewMuxSession(cConn, &SessionKeys{}, true)
	_ = ms.Enqueue(&Frame{Type: FrameDataTCP, QoS: QoSBulk, StreamID: 1, Payload: []byte("bulk")})
	_ = ms.Enqueue(&Frame{Type: FrameDataTCP, QoS: QoSInteractive, StreamID: 1, Payload: []byte("inter")})
	_ = ms.Enqueue(&Frame{Type: FramePing, QoS: QoSRealtime, StreamID: 0, Payload: []byte("rt")})

	order := []string{
		string(ms.popNextFrame().Payload),
		string(ms.popNextFrame().Payload),
		string(ms.popNextFrame().Payload),
	}
	if strings.Join(order, ",") != "rt,inter,bulk" {
		t.Fatalf("unexpected QoS order: %v", order)
	}
}
