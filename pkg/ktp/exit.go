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
	"sync/atomic"
	"time"
)

const (
	// ExitPath is the WebSocket endpoint for KTP Egress (TCP & UDP).
	ExitPath = "/ktp-exit"
	// ExitInfoPath exposes authenticated exit-node capabilities and active stream count.
	ExitInfoPath = "/ktp-exit/info"

	ExitMsgHello byte = 0x01
	ExitMsgReady byte = 0x02
	ExitMsgData  byte = 0x03

	maxExitHandshakeJSON = 16 * 1024
	maxExitFrameBytes    = 4 * 1024 * 1024
)

var exitBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// ExitHello is the client→server handshake JSON payload carried in ExitMsgHello.
type ExitHello struct {
	PubKey        map[string]any `json:"pubKey"`
	Target        string         `json:"target,omitempty"`        // required for network="tcp"; optional for "udp"
	Network       string         `json:"network,omitempty"`       // "tcp" (default) or "udp"
	RequestDirect bool           `json:"requestDirect,omitempty"` // ask server to offer a KTP Direct UDP candidate
	KeyMode       string         `json:"keyMode,omitempty"`       // "dir-v1" enables separated C2S/S2C HKDF keys
}

// ExitReady is the server→client handshake JSON payload carried in ExitMsgReady.
type ExitReady struct {
	OK         bool           `json:"ok"`
	PubKey     map[string]any `json:"pubKey,omitempty"`
	SAS        string         `json:"sas,omitempty"`
	RemoteAddr string         `json:"remoteAddr,omitempty"`
	DirectUDP  string         `json:"directUdp,omitempty"` // optional server UDP candidate for KTP Direct upgrade
	SessionID  string         `json:"sessionId,omitempty"` // 16-byte hex session ID for KTP Direct probe
	KeyMode    string         `json:"keyMode,omitempty"`   // "dir-v1" when server accepted directional keys
	Error      string         `json:"error,omitempty"`
}

// EncodeExitUDP writes [addrLen(2 BE)][addrStr][payload].
func EncodeExitUDP(addr string, payload []byte) []byte {
	out := make([]byte, 2+len(addr)+len(payload))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(addr)))
	copy(out[2:2+len(addr)], addr)
	copy(out[2+len(addr):], payload)
	return out
}

// DecodeExitUDP parses [addrLen(2 BE)][addrStr][payload].
func DecodeExitUDP(raw []byte) (addr string, payload []byte, err error) {
	if len(raw) < 2 {
		return "", nil, errors.New("ktp exit udp: short datagram header")
	}
	n := int(binary.BigEndian.Uint16(raw[0:2]))
	if n <= 0 || 2+n > len(raw) {
		return "", nil, fmt.Errorf("ktp exit udp: invalid addr length %d", n)
	}
	return string(raw[2 : 2+n]), raw[2+n:], nil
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

// WriteExitDataFrameCipher writes [ExitMsgData(1)][len(4 BE)][encrypted KTP/1 frame] using a cached SessionCipher.
func WriteExitDataFrameCipher(w io.Writer, sc *SessionCipher, txID string, seq uint32, nonce *CounterNonce, plain []byte) error {
	frame, err := sc.EncryptFrame(FrameChunk, 0, txID, seq, nonce, plain)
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

// ReadExitDataFrameCipher reads [ExitMsgData(1)][len(4 BE)][encrypted KTP/1 frame] and decrypts using a cached SessionCipher.
func ReadExitDataFrameCipher(r io.Reader, sc *SessionCipher) ([]byte, error) {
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
	dec, err := sc.DecryptFrame(enc)
	if err != nil {
		return nil, err
	}
	return dec.Plain, nil
}

// WriteExitDataFrame writes a frame constructing a cipher from aesKey (kept for compatibility).
func WriteExitDataFrame(w io.Writer, aesKey []byte, txID string, seq uint32, nonce *CounterNonce, plain []byte) error {
	sc, err := NewSessionCipher(aesKey)
	if err != nil {
		return err
	}
	return WriteExitDataFrameCipher(w, sc, txID, seq, nonce, plain)
}

// ReadExitDataFrame reads a frame constructing a cipher from aesKey (kept for compatibility).
func ReadExitDataFrame(r io.Reader, aesKey []byte) ([]byte, error) {
	sc, err := NewSessionCipher(aesKey)
	if err != nil {
		return nil, err
	}
	return ReadExitDataFrameCipher(r, sc)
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
	if _, ok := s.authorize(r, "exit"); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"protocol":       "KTP/1-Egress",
		"enabled":        s.cfg.ExitNode.Enabled,
		"udp":            s.cfg.ExitNode.Enabled,
		"directUdp":      s.cfg.ExitNode.DirectEnabled,
		"directUpgraded": s.directUpgraded.Load(),
		"nodeName":       s.cfg.EdgePeer.Name,
		"allowLan":       s.cfg.ExitNode.AllowLAN,
		"allowLoopback":  s.cfg.ExitNode.AllowLoopback,
		"maxStreams":     s.cfg.ExitNode.MaxStreams,
		"activeStreams":  s.activeExitStreams.Load(),
		"routeViaKwik":   s.cfg.RouteViaKwik && s.dialTCP != nil,
		"uptimeSec":      int64(time.Since(s.startedAt).Seconds()),
	})
}

func (s *Server) handleExitNode(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.ExitNode.Enabled {
		http.Error(w, "ktp exit node disabled", http.StatusForbidden)
		return
	}
	// Accept either "exit" or "exit-udp" on upgrade; enforce exact scope after reading hello.Network.
	if _, okExit := s.authorize(r, "exit"); !okExit {
		if _, okUDP := s.authorize(r, "exit-udp"); !okUDP {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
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

	// Guard against slowloris holding activeExitStreams slots during handshake.
	_ = ws.conn.SetDeadline(time.Now().Add(10 * time.Second))
	wsR := &wsBinaryReader{ws: ws}
	wsW := &wsBinaryWriter{ws: ws}

	var hello ExitHello
	if err := ReadExitJSON(wsR, ExitMsgHello, &hello); err != nil {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: "invalid handshake: " + err.Error()})
		return
	}
	netMode := strings.ToLower(strings.TrimSpace(hello.Network))
	if netMode == "" {
		netMode = "tcp"
	}

	requiredScope := "exit"
	if netMode == "udp" {
		requiredScope = "exit-udp"
	}
	grant, ok := s.authorize(r, requiredScope)
	if !ok {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: "insufficient grant scope for " + netMode})
		return
	}

	sPriv, sJWK, err := GenerateECDHKey()
	if err != nil {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: err.Error()})
		return
	}
	var c2sCipher, s2cCipher *SessionCipher
	var sas, respKeyMode string
	if hello.KeyMode == "dir-v1" {
		binding := ""
		if grant != nil {
			binding = grant.Secret
		}
		c2sKey, s2cKey, sCode, derr := DeriveDirectionalSession(sPriv, hello.PubKey, binding)
		if derr != nil {
			_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: "ecdh failed: " + derr.Error()})
			return
		}
		c2sCipher, err = NewSessionCipher(c2sKey)
		if err != nil {
			_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: err.Error()})
			return
		}
		s2cCipher, err = NewSessionCipher(s2cKey)
		if err != nil {
			_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: err.Error()})
			return
		}
		sas = sCode
		respKeyMode = "dir-v1"
	} else {
		aesKey, sCode, derr := DeriveSession(sPriv, hello.PubKey)
		if derr != nil {
			_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: "ecdh failed: " + derr.Error()})
			return
		}
		sc, serr := NewSessionCipher(aesKey)
		if serr != nil {
			_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: serr.Error()})
			return
		}
		c2sCipher, s2cCipher = sc, sc
		sas = sCode
	}

	if netMode == "udp" {
		_ = ws.conn.SetDeadline(time.Time{})
		s.serveExitUDP(r.Context(), ws, wsR, wsW, c2sCipher, s2cCipher, sJWK, sas, respKeyMode, grant)
		return
	}
	if netMode != "tcp" {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: "unsupported network: " + hello.Network})
		return
	}
	if hello.Target == "" {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: "missing target"})
		return
	}

	targetConn, resolvedAddr, err := s.dialExitTarget(r.Context(), hello.Target, grant)
	if err != nil {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: err.Error()})
		return
	}
	_ = ws.conn.SetDeadline(time.Time{})

	var directCand *DirectChannel
	var directAddr, directSID string
	if hello.RequestDirect && s.cfg.ExitNode.DirectEnabled {
		if sid, serr := NewDirectSessionID(); serr == nil {
			listen := s.cfg.ExitNode.DirectUDPListen
			if listen == "" {
				listen = ":0"
			}
			if dc, derr := NewDirectChannel(listen, sid, c2sCipher); derr == nil {
				directCand = dc
				directSID = sid
				directAddr = ResolveDirectAdvertiseAddr(dc.LocalAddr(), r.Host)
			}
		}
	}

	if err := WriteExitJSON(wsW, ExitMsgReady, ExitReady{
		OK:         true,
		PubKey:     sJWK,
		SAS:        sas,
		RemoteAddr: resolvedAddr,
		DirectUDP:  directAddr,
		SessionID:  directSID,
		KeyMode:    respKeyMode,
	}); err != nil {
		if directCand != nil {
			_ = directCand.Close()
		}
		_ = targetConn.Close()
		return
	}

	var closeOnce sync.Once
	var directActive atomic.Bool
	teardown := func() {
		closeOnce.Do(func() {
			if directCand != nil {
				_ = directCand.Close()
			}
			_ = targetConn.Close()
			_ = ws.Close(1000, "")
		})
	}
	defer teardown()

	txID := NewTxID()
	nonce := NewCounterNonce()
	idleTimeout := time.Duration(s.cfg.ExitNode.IdleTimeoutSec) * time.Second

	if directCand != nil {
		go func() {
			if err := directCand.AcceptServer(600 * time.Millisecond); err != nil {
				_ = directCand.Close()
				return
			}
			directActive.Store(true)
			s.directUpgraded.Add(1)
			for {
				plain, rerr := directCand.RecvData(idleTimeout)
				if rerr != nil {
					directActive.Store(false)
					return
				}
				if len(plain) > 0 {
					if tc, ok := targetConn.(interface{ SetWriteDeadline(time.Time) error }); ok && idleTimeout > 0 {
						_ = tc.SetWriteDeadline(time.Now().Add(idleTimeout))
					}
					if err := writeAll(targetConn, plain); err != nil {
						teardown()
						return
					}
				}
			}
		}()
	}

	// target → encrypted KTP/1 (Direct UDP if upgraded, else WebSocket) → client
	go func() {
		defer teardown()
		bufPtr := exitBufPool.Get().(*[]byte)
		defer exitBufPool.Put(bufPtr)
		buf := *bufPtr
		var seq uint32
		for {
			if tc, ok := targetConn.(interface{ SetReadDeadline(time.Time) error }); ok && idleTimeout > 0 {
				_ = tc.SetReadDeadline(time.Now().Add(idleTimeout))
			}
			n, rerr := targetConn.Read(buf)
			if n > 0 {
				if directActive.Load() && directCand != nil {
					if err := directCand.SendData(buf[:n]); err == nil {
						if rerr != nil {
							return
						}
						continue
					}
					directActive.Store(false)
				}
				seq++
				if err := WriteExitDataFrameCipher(wsW, s2cCipher, txID, seq, nonce, buf[:n]); err != nil {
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
		plain, rerr := ReadExitDataFrameCipher(wsR, c2sCipher)
		if rerr != nil {
			if directActive.Load() {
				// Keep connection alive on direct UDP until direct loop exits.
				for directActive.Load() {
					time.Sleep(50 * time.Millisecond)
				}
			}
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

func (s *Server) serveExitUDP(ctx context.Context, ws *WSConn, wsR io.Reader, wsW io.Writer, c2sCipher, s2cCipher *SessionCipher, sJWK map[string]any, sas, keyMode string, grant *Grant) {
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		_ = WriteExitJSON(wsW, ExitMsgReady, ExitReady{OK: false, Error: "udp listen failed: " + err.Error()})
		return
	}
	if err := WriteExitJSON(wsW, ExitMsgReady, ExitReady{
		OK:         true,
		PubKey:     sJWK,
		SAS:        sas,
		RemoteAddr: pc.LocalAddr().String(),
		KeyMode:    keyMode,
	}); err != nil {
		_ = pc.Close()
		return
	}

	var closeOnce sync.Once
	teardown := func() {
		closeOnce.Do(func() {
			_ = pc.Close()
			_ = ws.Close(1000, "")
		})
	}
	defer teardown()

	txID := NewTxID()
	nonce := NewCounterNonce()
	idleTimeout := time.Duration(s.cfg.ExitNode.IdleTimeoutSec) * time.Second

	// UDP socket → encrypted KTP/1 → client
	go func() {
		defer teardown()
		buf := make([]byte, 65535)
		var seq uint32
		for {
			if idleTimeout > 0 {
				_ = pc.SetReadDeadline(time.Now().Add(idleTimeout))
			}
			n, from, rerr := pc.ReadFrom(buf)
			if n > 0 && from != nil {
				seq++
				pkt := EncodeExitUDP(from.String(), buf[:n])
				if err := WriteExitDataFrameCipher(wsW, s2cCipher, txID, seq, nonce, pkt); err != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// client → decrypt KTP/1 → validate SSRF/grant per datagram → UDP socket
	for {
		plain, rerr := ReadExitDataFrameCipher(wsR, c2sCipher)
		if rerr != nil {
			return
		}
		dstStr, payload, err := DecodeExitUDP(plain)
		if err != nil {
			continue
		}
		host, portStr, err := net.SplitHostPort(dstStr)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		resolved, err := s.resolveAllowedExitAddr(ctx, host, port, grant)
		if err != nil {
			continue
		}
		udpAddr, err := net.ResolveUDPAddr("udp", resolved)
		if err != nil {
			continue
		}
		if idleTimeout > 0 {
			_ = pc.SetWriteDeadline(time.Now().Add(idleTimeout))
		}
		_, _ = pc.WriteTo(payload, udpAddr)
	}
}

func (s *Server) dialExitTarget(ctx context.Context, target string, grant *Grant) (io.ReadWriteCloser, string, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, "", fmt.Errorf("invalid target %q: %w", target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, "", fmt.Errorf("invalid target port %q", portStr)
	}

	resolvedAddr, err := s.resolveAllowedExitAddr(ctx, host, port, grant)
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

func (s *Server) resolveAllowedExitAddr(ctx context.Context, host string, port int, grant *Grant) (string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if !s.cfg.IsAllowedExitIP(addr) || !grant.AllowsTarget(addr, port) {
			return "", fmt.Errorf("exit target IP %s blocked by policy", addr)
		}
		return net.JoinHostPort(addr.Unmap().String(), strconv.Itoa(port)), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("failed to resolve exit target %q", host)
	}
	for _, ip := range ips {
		if !s.cfg.IsAllowedExitIP(ip) || !grant.AllowsTarget(ip, port) {
			return "", fmt.Errorf("exit target IP %s (%s) blocked by policy", ip, host)
		}
	}
	return net.JoinHostPort(ips[0].Unmap().String(), strconv.Itoa(port)), nil
}
