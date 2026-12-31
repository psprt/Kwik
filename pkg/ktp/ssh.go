package ktp

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// SSHPath is the WebSocket endpoint for KTP Shell (named-target E2EE SSH/TCP tunnel).
const SSHPath = "/ktp-ssh"

// SSHTarget declares a named internal SSH/TCP endpoint accessible via /ktp-ssh.
// Clients refer only to Name; arbitrary hosts cannot be dialed through this endpoint.
type SSHTarget struct {
	Name string `json:"name"`
	Addr string `json:"addr"` // e.g. "127.0.0.1:22"
}

func (t *SSHTarget) normalize() error {
	t.Name = strings.TrimSpace(t.Name)
	t.Addr = strings.TrimSpace(t.Addr)
	if t.Name == "" {
		return fmt.Errorf("ktp: ssh target name is required")
	}
	if _, _, err := net.SplitHostPort(t.Addr); err != nil {
		return fmt.Errorf("ktp: ssh target %q invalid addr %q: %w", t.Name, t.Addr, err)
	}
	return nil
}

func (s *Server) handleSSH(w http.ResponseWriter, r *http.Request) {
	if len(s.sshTargets) == 0 {
		http.Error(w, "ktp shell disabled (no sshTargets configured)", http.StatusForbidden)
		return
	}
	if _, ok := s.authorize(r, "ssh"); !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	ws, err := UpgradeWebSocket(w, r)
	if err != nil {
		return
	}
	defer ws.Close(1000, "")

	_ = ws.conn.SetDeadline(time.Now().Add(10 * time.Second))
	wsR := &wsBinaryReader{ws: ws}
	wsW := &wsBinaryWriter{ws: ws}

	var hello ExitHello
	if err := ReadExitJSON(wsR, ExitMsgHello, &hello); err != nil {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: "invalid handshake: " + err.Error()})
		return
	}
	targetAddr, ok := s.sshTargets[strings.TrimSpace(hello.Target)]
	if !ok {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: fmt.Sprintf("unknown ssh target %q", hello.Target)})
		return
	}

	sPriv, sJWK, err := GenerateECDHKey()
	if err != nil {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: err.Error()})
		return
	}
	aesKey, sas, err := DeriveSession(sPriv, hello.PubKey)
	if err != nil {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: "ecdh failed: " + err.Error()})
		return
	}
	sc, err := NewSessionCipher(aesKey)
	if err != nil {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: err.Error()})
		return
	}

	tcpConn, err := net.DialTimeout("tcp", targetAddr, 8*time.Second)
	if err != nil {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: fmt.Sprintf("dial %s failed: %v", hello.Target, err)})
		return
	}
	if tc, ok := tcpConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	_ = ws.conn.SetDeadline(time.Time{})

	if err := WriteExitJSON(wsW, ExitMsgReady, ExitReady{
		OK:     true,
		PubKey: sJWK,
		SAS:    sas,
	}); err != nil {
		_ = tcpConn.Close()
		return
	}

	var closeOnce sync.Once
	teardown := func() {
		closeOnce.Do(func() {
			_ = tcpConn.Close()
			_ = ws.Close(1000, "")
		})
	}
	defer teardown()

	txID := NewTxID()
	nonce := NewCounterNonce()
	idleTimeout := 15 * time.Minute

	go func() {
		defer teardown()
		bufPtr := exitBufPool.Get().(*[]byte)
		defer exitBufPool.Put(bufPtr)
		buf := *bufPtr
		var seq uint32
		for {
			_ = tcpConn.SetReadDeadline(time.Now().Add(idleTimeout))
			n, rerr := tcpConn.Read(buf)
			if n > 0 {
				seq++
				if err := WriteExitDataFrameCipher(wsW, sc, txID, seq, nonce, buf[:n]); err != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	for {
		plain, rerr := ReadExitDataFrameCipher(wsR, sc)
		if rerr != nil {
			return
		}
		if len(plain) > 0 {
			_ = tcpConn.SetWriteDeadline(time.Now().Add(idleTimeout))
			if err := writeAll(tcpConn, plain); err != nil {
				return
			}
		}
	}
}
