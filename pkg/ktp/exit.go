package ktp

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// ExitPath is the WebSocket endpoint for KTP Egress (归家出口节点).
	ExitPath = "/ktp-exit"
	// ExitInfoPath exposes authenticated exit-node capabilities and active stream count.
	ExitInfoPath = "/ktp-exit/info"

	ExitMsgHello byte = 0x01
	ExitMsgReady byte = 0x02
	ExitMsgData  byte = 0x03

	maxExitHandshakeJSON = 16 * 1024
	maxExitFrameBytes    = 4 * 1024 * 1024
)

// ExitHello is the client→server handshake JSON payload carried in ExitMsgHello.
type ExitHello struct {
	PubKey  map[string]any `json:"pubKey"`
	Target  string         `json:"target"`
	Network string         `json:"network,omitempty"` // "tcp" (default)
}

// ExitReady is the server→client handshake JSON payload carried in ExitMsgReady.
type ExitReady struct {
	OK         bool           `json:"ok"`
	PubKey     map[string]any `json:"pubKey,omitempty"`
	SAS        string         `json:"sas,omitempty"`
	RemoteAddr string         `json:"remoteAddr,omitempty"`
	Error      string         `json:"error,omitempty"`
}

// WriteExitJSON writes [msgType(1)][len(2 BE)][json].
func WriteExitJSON(w io.Writer, msgType byte, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(raw) > maxExitHandshakeJSON {
		return errors.New("ktp exit handshake payload too large")
	}
	buf := make([]byte, 3+len(raw))
	buf[0] = msgType
	binary.BigEndian.PutUint16(buf[1:3], uint16(len(raw)))
	copy(buf[3:], raw)
	_, err = w.Write(buf)
	return err
}

// ReadExitJSON reads [msgType(1)][len(2 BE)][json] and unmarshals into out.
func ReadExitJSON(r io.Reader, wantType byte, out any) error {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != wantType {
		return fmt.Errorf("ktp exit: expected msg type 0x%02x, got 0x%02x", wantType, hdr[0])
	}
	n := int(binary.BigEndian.Uint16(hdr[1:3]))
	if n <= 0 || n > maxExitHandshakeJSON {
		return fmt.Errorf("ktp exit: invalid handshake length %d", n)
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(r, raw); err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// WriteExitDataFrame writes [ExitMsgData(1)][len(4 BE)][encrypted KTP/1 frame].
func WriteExitDataFrame(w io.Writer, aesKey []byte, txID string, seq uint32, nonce *CounterNonce, plain []byte) error {
	frame, err := EncryptKTPFrame(aesKey, FrameChunk, 0, txID, seq, nonce, plain)
	if err != nil {
		return err
	}
	buf := make([]byte, 5+len(frame))
	buf[0] = ExitMsgData
	binary.BigEndian.PutUint32(buf[1:5], uint32(len(frame)))
	copy(buf[5:], frame)
	_, err = w.Write(buf)
	return err
}

// ReadExitDataFrame reads [ExitMsgData(1)][len(4 BE)][encrypted KTP/1 frame] and decrypts it.
func ReadExitDataFrame(r io.Reader, aesKey []byte) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != ExitMsgData {
		return nil, fmt.Errorf("ktp exit: unexpected frame type 0x%02x", hdr[0])
	}
	n := int(binary.BigEndian.Uint32(hdr[1:5]))
	if n <= HeaderLen || n > maxExitFrameBytes {
		return nil, fmt.Errorf("ktp exit: invalid encrypted frame length %d", n)
	}
	enc := make([]byte, n)
	if _, err := io.ReadFull(r, enc); err != nil {
		return nil, err
	}
	dec, err := DecryptKTPFrame(aesKey, enc)
	if err != nil {
		return nil, err
	}
	return dec.Plain, nil
}

type wsBinaryReader struct {
	ws  *WSConn
	buf bytes.Buffer
}

func (r *wsBinaryReader) Read(p []byte) (int, error) {
	if r.buf.Len() > 0 {
		return r.buf.Read(p)
	}
	_, data, err := r.ws.ReadMessage()
	if err != nil {
		return 0, err
	}
	if len(data) == 0 {
		return 0, nil
	}
	r.buf.Write(data)
	return r.buf.Read(p)
}

type wsBinaryWriter struct {
	ws *WSConn
}

func (w *wsBinaryWriter) Write(p []byte) (int, error) {
	if err := w.ws.SendBinary(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *Server) handleExitInfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !s.checkAuth(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"protocol":      "KTP/1-Egress",
		"enabled":       s.cfg.ExitNode.Enabled,
		"nodeName":      s.cfg.EdgePeer.Name,
		"allowLan":      s.cfg.ExitNode.AllowLAN,
		"allowLoopback": s.cfg.ExitNode.AllowLoopback,
		"maxStreams":    s.cfg.ExitNode.MaxStreams,
		"activeStreams": s.activeExitStreams.Load(),
		"routeViaKwik":  s.cfg.RouteViaKwik && s.dialTCP != nil,
		"uptimeSec":     int64(time.Since(s.startedAt).Seconds()),
	})
}

func (s *Server) handleExitNode(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.ExitNode.Enabled {
		http.Error(w, "ktp exit node disabled", http.StatusForbidden)
		return
	}
	if !s.checkAuth(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	cur := s.activeExitStreams.Add(1)
	defer s.activeExitStreams.Add(-1)
	if int(cur) > s.cfg.ExitNode.MaxStreams {
		http.Error(w, "exit node stream limit reached", http.StatusServiceUnavailable)
		return
	}

	ws, err := UpgradeWebSocket(w, r)
	if err != nil {
		return
	}
	defer ws.Close(1000, "")

	wsR := &wsBinaryReader{ws: ws}
	wsW := &wsBinaryWriter{ws: ws}

	var hello ExitHello
	if err := ReadExitJSON(wsR, ExitMsgHello, &hello); err != nil {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: "invalid handshake: " + err.Error()})
		return
	}
	if hello.Target == "" {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: "missing target"})
		return
	}
	if hello.Network != "" && !strings.EqualFold(hello.Network, "tcp") {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: "unsupported network: " + hello.Network})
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

	targetConn, resolvedAddr, err := s.dialExitTarget(r.Context(), hello.Target)
	if err != nil {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: err.Error()})
		return
	}

	if err := WriteExitJSON(wsW, ExitMsgReady, ExitReady{
		OK:         true,
		PubKey:     sJWK,
		SAS:        sas,
		RemoteAddr: resolvedAddr,
	}); err != nil {
		_ = targetConn.Close()
		return
	}

	var closeOnce sync.Once
	teardown := func() {
		closeOnce.Do(func() {
			_ = targetConn.Close()
			_ = ws.Close(1000, "")
		})
	}
	defer teardown()

	txID := NewTxID()
	nonce := NewCounterNonce()
	idleTimeout := time.Duration(s.cfg.ExitNode.IdleTimeoutSec) * time.Second

	// target → encrypted KTP/1 → client
	go func() {
		defer teardown()
		buf := make([]byte, 32*1024)
		var seq uint32
		for {
			if tc, ok := targetConn.(interface{ SetReadDeadline(time.Time) error }); ok && idleTimeout > 0 {
				_ = tc.SetReadDeadline(time.Now().Add(idleTimeout))
			}
			n, rerr := targetConn.Read(buf)
			if n > 0 {
				seq++
				if err := WriteExitDataFrame(wsW, aesKey, txID, seq, nonce, buf[:n]); err != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// client → decrypt KTP/1 → target
	for {
		plain, rerr := ReadExitDataFrame(wsR, aesKey)
		if rerr != nil {
			return
		}
		if len(plain) > 0 {
			if tc, ok := targetConn.(interface{ SetWriteDeadline(time.Time) error }); ok && idleTimeout > 0 {
				_ = tc.SetWriteDeadline(time.Now().Add(idleTimeout))
			}
			if err := writeAll(targetConn, plain); err != nil {
				return
			}
		}
	}
}

func (s *Server) dialExitTarget(ctx context.Context, target string) (io.ReadWriteCloser, string, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, "", fmt.Errorf("invalid target %q: %w", target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, "", fmt.Errorf("invalid target port %q", portStr)
	}

	resolvedAddr, err := s.resolveAllowedExitAddr(ctx, host, port)
	if err != nil {
		return nil, "", err
	}
	if s.cfg.RouteViaKwik && s.dialTCP != nil {
		c, err := s.dialTCP(ctx, net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			return nil, "", err
		}
		return c, resolvedAddr, nil
	}
	c, err := net.DialTimeout("tcp", resolvedAddr, 10*time.Second)
	if err != nil {
		return nil, "", err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return c, resolvedAddr, nil
}

func (s *Server) resolveAllowedExitAddr(ctx context.Context, host string, port int) (string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if !s.cfg.IsAllowedExitIP(addr) {
			return "", fmt.Errorf("exit target IP %s blocked by policy", addr)
		}
		return net.JoinHostPort(addr.Unmap().String(), strconv.Itoa(port)), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("failed to resolve exit target %q", host)
	}
	for _, ip := range ips {
		if !s.cfg.IsAllowedExitIP(ip) {
			return "", fmt.Errorf("exit target IP %s (%s) blocked by policy", ip, host)
		}
	}
	return net.JoinHostPort(ips[0].Unmap().String(), strconv.Itoa(port)), nil
}
