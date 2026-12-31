package ktp

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Direct frame types carried inside encrypted AES-256-GCM UDP datagrams:
	// [sessionID(16)][encrypted KTP/1 frame whose payload starts with type byte]
	directTypePing  byte = 0x01
	directTypePong  byte = 0x02
	directTypeData  byte = 0x03
	directTypeClose byte = 0x04

	directSessionIDLen = 16
)

// NewDirectSessionID returns a 16-byte random session identifier (hex-encoded for JSON).
func NewDirectSessionID() (string, error) {
	var b [directSessionIDLen]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// DirectChannel upgrades a KTP Egress session from WebSocket relay to an authenticated
// AES-256-GCM UDP path when direct UDP reachability succeeds within the probe window.
// If UDP is blocked or times out, callers stay seamlessly on the WebSocket relay.
type DirectChannel struct {
	pc        net.PacketConn
	peerAddr  atomic.Pointer[net.UDPAddr]
	sc        *SessionCipher
	sessionID [directSessionIDLen]byte
	txID      string
	nonce     *CounterNonce
	seq       atomic.Uint32

	wmu    sync.Mutex
	closed atomic.Bool
}

// NewDirectChannel binds a UDP socket (listenAddr e.g. ":0") for a KTP Direct upgrade.
func NewDirectChannel(listenAddr, sessionIDHex string, sc *SessionCipher) (*DirectChannel, error) {
	sid, err := hex.DecodeString(sessionIDHex)
	if err != nil || len(sid) != directSessionIDLen {
		return nil, errors.New("ktp direct: invalid session id")
	}
	if listenAddr == "" {
		listenAddr = ":0"
	}
	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	var idArr [directSessionIDLen]byte
	copy(idArr[:], sid)
	return &DirectChannel{
		pc:        pc,
		sc:        sc,
		sessionID: idArr,
		txID:      NewTxID(),
		nonce:     NewCounterNonce(),
	}, nil
}

// LocalAddr returns the bound UDP address string.
func (d *DirectChannel) LocalAddr() string {
	return d.pc.LocalAddr().String()
}

// encode seals [sessionID(16)][encrypted KTP/1 frame(type||payload)].
func (d *DirectChannel) encode(msgType byte, payload []byte) ([]byte, error) {
	inner := make([]byte, 1+len(payload))
	inner[0] = msgType
	copy(inner[1:], payload)
	seq := d.seq.Add(1)
	frame, err := d.sc.EncryptFrame(FrameChunk, 0, d.txID, seq, d.nonce, inner)
	if err != nil {
		return nil, err
	}
	out := make([]byte, directSessionIDLen+len(frame))
	copy(out[:directSessionIDLen], d.sessionID[:])
	copy(out[directSessionIDLen:], frame)
	return out, nil
}

func (d *DirectChannel) decode(pkt []byte) (byte, []byte, error) {
	if len(pkt) <= directSessionIDLen+HeaderLen {
		return 0, nil, errors.New("ktp direct: short datagram")
	}
	for i := range directSessionIDLen {
		if pkt[i] != d.sessionID[i] {
			return 0, nil, errors.New("ktp direct: session mismatch")
		}
	}
	dec, err := d.sc.DecryptFrame(pkt[directSessionIDLen:])
	if err != nil {
		return 0, nil, err
	}
	if len(dec.Plain) == 0 {
		return 0, nil, errors.New("ktp direct: empty frame")
	}
	return dec.Plain[0], dec.Plain[1:], nil
}

// ProbeClient sends authenticated PING packets to remoteAddr and waits for PONG within timeout.
func (d *DirectChannel) ProbeClient(remoteAddr string, timeout time.Duration) error {
	ua, err := net.ResolveUDPAddr("udp", remoteAddr)
	if err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = 600 * time.Millisecond
	}
	ping, err := d.encode(directTypePing, []byte("ktp-direct-v1"))
	if err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for range 3 {
		if _, err := d.pc.WriteTo(ping, ua); err != nil {
			return err
		}
		perTry := time.Now().Add(200 * time.Millisecond)
		if perTry.After(deadline) {
			perTry = deadline
		}
		_ = d.pc.SetReadDeadline(perTry)
		buf := make([]byte, 2048)
		n, from, rerr := d.pc.ReadFrom(buf)
		if rerr == nil && n > 0 {
			mType, _, derr := d.decode(buf[:n])
			if derr == nil && mType == directTypePong {
				if peer, ok := from.(*net.UDPAddr); ok {
					d.peerAddr.Store(peer)
				} else {
					d.peerAddr.Store(ua)
				}
				_ = d.pc.SetReadDeadline(time.Time{})
				return nil
			}
		}
		if time.Now().After(deadline) {
			break
		}
	}
	return errors.New("ktp direct: udp probe timeout")
}

// AcceptServer waits for an authenticated client PING within timeout and replies PONG.
func (d *DirectChannel) AcceptServer(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 600 * time.Millisecond
	}
	_ = d.pc.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 2048)
	for {
		n, from, err := d.pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		mType, _, derr := d.decode(buf[:n])
		if derr != nil || mType != directTypePing {
			continue
		}
		pong, err := d.encode(directTypePong, []byte("ktp-direct-ok"))
		if err != nil {
			return err
		}
		_, _ = d.pc.WriteTo(pong, from)
		if peer, ok := from.(*net.UDPAddr); ok {
			d.peerAddr.Store(peer)
		}
		_ = d.pc.SetReadDeadline(time.Time{})
		return nil
	}
}

// SendData transmits an encrypted direct UDP data payload to the negotiated peer.
func (d *DirectChannel) SendData(payload []byte) error {
	if d.closed.Load() {
		return net.ErrClosed
	}
	peer := d.peerAddr.Load()
	if peer == nil {
		return errors.New("ktp direct: peer not negotiated")
	}
	pkt, err := d.encode(directTypeData, payload)
	if err != nil {
		return err
	}
	d.wmu.Lock()
	defer d.wmu.Unlock()
	_, err = d.pc.WriteTo(pkt, peer)
	return err
}

// RecvData reads and decrypts the next direct UDP data payload.
func (d *DirectChannel) RecvData(idleTimeout time.Duration) ([]byte, error) {
	buf := make([]byte, 65535)
	for {
		if idleTimeout > 0 {
			_ = d.pc.SetReadDeadline(time.Now().Add(idleTimeout))
		}
		n, from, err := d.pc.ReadFrom(buf)
		if err != nil {
			return nil, err
		}
		mType, payload, derr := d.decode(buf[:n])
		if derr != nil {
			continue
		}
		if peer, ok := from.(*net.UDPAddr); ok {
			d.peerAddr.Store(peer)
		}
		switch mType {
		case directTypePing:
			if pong, err := d.encode(directTypePong, []byte("ktp-direct-ok")); err == nil {
				_, _ = d.pc.WriteTo(pong, from)
			}
		case directTypeData:
			cp := make([]byte, len(payload))
			copy(cp, payload)
			return cp, nil
		case directTypeClose:
			return nil, errors.New("ktp direct: remote closed")
		}
	}
}

// Close terminates the direct UDP channel.
func (d *DirectChannel) Close() error {
	if d.closed.Swap(true) {
		return nil
	}
	if peer := d.peerAddr.Load(); peer != nil {
		if bye, err := d.encode(directTypeClose, nil); err == nil {
			_, _ = d.pc.WriteTo(bye, peer)
		}
	}
	return d.pc.Close()
}

// ResolveDirectAdvertiseAddr combines the local UDP port with the HTTP request host IP
// so loopback and LAN clients can immediately reach the direct UDP upgrade socket.
func ResolveDirectAdvertiseAddr(localUDPAddr, requestHost string) string {
	_, port, err := net.SplitHostPort(localUDPAddr)
	if err != nil {
		return localUDPAddr
	}
	host := requestHost
	if h, _, herr := net.SplitHostPort(requestHost); herr == nil {
		host = h
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		return localUDPAddr
	}
	return fmt.Sprintf("%s", net.JoinHostPort(host, port))
}
