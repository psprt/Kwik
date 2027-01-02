package kpp

import (
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const (
	Magic0   byte = 0x4B // 'K'
	Magic1   byte = 0x50 // 'P'
	ProtoVer byte = 0x01

	// FlagPQHybrid negotiates post-quantum hybrid X25519 + ML-KEM-768 + PSK key derivation
	// using Go's stdlib crypto/mlkem (zero external dependencies).
	FlagPQHybrid byte = 0x01

	clientHdrLen = 2 + 1 + 1 + 8 + PubKeySize + SaltSize + 1 // 61 bytes
	serverHdrLen = 2 + 1 + PubKeySize + SaltSize + 1         // 52 bytes
)

// ErrFallback signals that the incoming stream was NOT a valid authenticated KPP/1
// handshake and should be transparently spliced to the configured decoy backend.
var ErrFallback = errors.New("kpp handshake invalid; fallback required")

// PeekConn wraps a net.Conn with a prefix buffer that is drained before reading from the underlying conn.
type PeekConn struct {
	net.Conn
	buf []byte
	pos int
}

// NewPeekConn creates a PeekConn that replays prefix before subsequent reads.
func NewPeekConn(c net.Conn, prefix []byte) *PeekConn {
	cp := make([]byte, len(prefix))
	copy(cp, prefix)
	return &PeekConn{Conn: c, buf: cp}
}

func (p *PeekConn) Read(b []byte) (int, error) {
	if p.pos < len(p.buf) {
		n := copy(b, p.buf[p.pos:])
		p.pos += n
		if p.pos == len(p.buf) {
			p.buf = nil
			p.pos = 0
		}
		return n, nil
	}
	return p.Conn.Read(b)
}

// ClientHandshake performs the KPP/1 post-quantum hybrid handshake
// (X25519 + ML-KEM-768 + PSK) over an already-established TLS 1.3 or XHTTP stream.
func ClientHandshake(conn net.Conn, psk []byte) (*SessionKeys, error) {
	priv, err := generateEphemeralX25519()
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	ek := dk.EncapsulationKey().Bytes()

	var cSalt [SaltSize]byte
	if _, err := rand.Read(cSalt[:]); err != nil {
		return nil, err
	}
	padLen := randomByte(128)
	pad := make([]byte, padLen)
	if padLen > 0 {
		if _, err := rand.Read(pad); err != nil {
			return nil, err
		}
	}

	hdr := make([]byte, clientHdrLen)
	hdr[0] = Magic0
	hdr[1] = Magic1
	hdr[2] = ProtoVer
	hdr[3] = FlagPQHybrid
	binary.BigEndian.PutUint64(hdr[4:12], uint64(time.Now().Unix()))
	copy(hdr[12:44], priv.PublicKey().Bytes())
	copy(hdr[44:60], cSalt[:])
	hdr[60] = padLen

	tag := computeAuthHMAC(psk, hdr, ek, pad)

	req := make([]byte, 0, len(hdr)+len(ek)+len(pad)+AuthTagSize)
	req = append(req, hdr...)
	req = append(req, ek...)
	req = append(req, pad...)
	req = append(req, tag[:]...)
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}

	respHdr := make([]byte, serverHdrLen)
	if _, err := io.ReadFull(conn, respHdr); err != nil {
		return nil, err
	}
	if respHdr[0] != Magic0 || respHdr[1] != Magic1 || respHdr[2] != ProtoVer {
		return nil, errors.New("invalid KPP/1 server response header")
	}
	sPub := respHdr[3 : 3+PubKeySize]
	sSalt := respHdr[3+PubKeySize : 3+PubKeySize+SaltSize]
	sPadLen := respHdr[serverHdrLen-1]

	ct := make([]byte, mlkem.CiphertextSize768)
	if _, err := io.ReadFull(conn, ct); err != nil {
		return nil, err
	}
	sPad := make([]byte, sPadLen)
	if sPadLen > 0 {
		if _, err := io.ReadFull(conn, sPad); err != nil {
			return nil, err
		}
	}
	var sTag [AuthTagSize]byte
	if _, err := io.ReadFull(conn, sTag[:]); err != nil {
		return nil, err
	}
	expected := computeAuthHMAC(psk, tag[:], respHdr, ct, sPad)
	if !equalHMAC(sTag[:], expected[:]) {
		return nil, errors.New("KPP/1 PQ server authentication failed")
	}
	pqShared, err := dk.Decapsulate(ct)
	if err != nil {
		return nil, errors.New("KPP/1 ML-KEM-768 decapsulation failed")
	}
	return deriveSessionKeysPQ(priv, sPub, pqShared, psk, cSalt[:], sSalt, true)
}

// ClientHandshakeLegacy performs the classic X25519-only KPP/1 client handshake (flags=0x00)
// for backward compatibility verification against legacy peers.
func ClientHandshakeLegacy(conn net.Conn, psk []byte) (*SessionKeys, error) {
	priv, err := generateEphemeralX25519()
	if err != nil {
		return nil, err
	}
	var cSalt [SaltSize]byte
	if _, err := rand.Read(cSalt[:]); err != nil {
		return nil, err
	}
	padLen := randomByte(128)
	pad := make([]byte, padLen)
	if padLen > 0 {
		if _, err := rand.Read(pad); err != nil {
			return nil, err
		}
	}

	hdr := make([]byte, clientHdrLen)
	hdr[0] = Magic0
	hdr[1] = Magic1
	hdr[2] = ProtoVer
	hdr[3] = 0x00 // legacy flags
	binary.BigEndian.PutUint64(hdr[4:12], uint64(time.Now().Unix()))
	copy(hdr[12:44], priv.PublicKey().Bytes())
	copy(hdr[44:60], cSalt[:])
	hdr[60] = padLen

	tag := computeAuthHMAC(psk, hdr, pad)

	req := make([]byte, 0, len(hdr)+len(pad)+AuthTagSize)
	req = append(req, hdr...)
	req = append(req, pad...)
	req = append(req, tag[:]...)
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}

	respHdr := make([]byte, serverHdrLen)
	if _, err := io.ReadFull(conn, respHdr); err != nil {
		return nil, err
	}
	if respHdr[0] != Magic0 || respHdr[1] != Magic1 || respHdr[2] != ProtoVer {
		return nil, errors.New("invalid KPP/1 server response header")
	}
	sPub := respHdr[3 : 3+PubKeySize]
	sSalt := respHdr[3+PubKeySize : 3+PubKeySize+SaltSize]
	sPadLen := respHdr[serverHdrLen-1]

	sPad := make([]byte, sPadLen)
	if sPadLen > 0 {
		if _, err := io.ReadFull(conn, sPad); err != nil {
			return nil, err
		}
	}
	var sTag [AuthTagSize]byte
	if _, err := io.ReadFull(conn, sTag[:]); err != nil {
		return nil, err
	}
	expected := computeAuthHMAC(psk, tag[:], respHdr, sPad)
	if !equalHMAC(sTag[:], expected[:]) {
		return nil, errors.New("KPP/1 server authentication failed")
	}
	return deriveSessionKeys(priv, sPub, cSalt[:], sSalt, true)
}

// ServerHandshake validates a KPP/1 client handshake (supporting both PQ hybrid
// FlagPQHybrid=0x01 and legacy flags=0x00). On ANY authentication, format,
// timestamp, or replay failure, it returns (*PeekConn, nil, ErrFallback) so the caller
// can transparently splice the full original byte stream to the decoy fallback backend.
func ServerHandshake(conn net.Conn, psk []byte, replay *ReplayCache) (*PeekConn, *SessionKeys, error) {
	var seen []byte
	readTracked := func(n int) ([]byte, error) {
		buf := make([]byte, n)
		read := 0
		for read < n {
			k, err := conn.Read(buf[read:])
			if k > 0 {
				seen = append(seen, buf[read:read+k]...)
				read += k
			}
			if err != nil {
				return nil, err
			}
		}
		return buf, nil
	}

	// Peek first 3 bytes quickly to detect HTTP probes (GET/POST/etc.) immediately.
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer conn.SetReadDeadline(time.Time{})

	prefix, err := readTracked(3)
	if err != nil {
		return NewPeekConn(conn, seen), nil, ErrFallback
	}
	if prefix[0] != Magic0 || prefix[1] != Magic1 || prefix[2] != ProtoVer {
		return NewPeekConn(conn, seen), nil, ErrFallback
	}

	restHdr, err := readTracked(clientHdrLen - 3)
	if err != nil {
		return NewPeekConn(conn, seen), nil, ErrFallback
	}
	hdr := make([]byte, clientHdrLen)
	copy(hdr[0:3], prefix)
	copy(hdr[3:], restHdr)

	flags := hdr[3]
	pqHybrid := (flags & FlagPQHybrid) != 0

	ts := int64(binary.BigEndian.Uint64(hdr[4:12]))
	now := time.Now()
	delta := now.Unix() - ts
	if delta < 0 {
		delta = -delta
	}
	if time.Duration(delta)*time.Second > ReplayWindow {
		return NewPeekConn(conn, seen), nil, ErrFallback
	}

	cPub := hdr[12:44]
	cSalt := hdr[44:60]
	padLen := int(hdr[60])

	var ek []byte
	if pqHybrid {
		ek, err = readTracked(mlkem.EncapsulationKeySize768)
		if err != nil {
			return NewPeekConn(conn, seen), nil, ErrFallback
		}
	}
	pad, err := readTracked(padLen)
	if err != nil {
		return NewPeekConn(conn, seen), nil, ErrFallback
	}
	tagBytes, err := readTracked(AuthTagSize)
	if err != nil {
		return NewPeekConn(conn, seen), nil, ErrFallback
	}

	var expected [AuthTagSize]byte
	if pqHybrid {
		expected = computeAuthHMAC(psk, hdr, ek, pad)
	} else {
		expected = computeAuthHMAC(psk, hdr, pad)
	}
	if !equalHMAC(tagBytes, expected[:]) {
		return NewPeekConn(conn, seen), nil, ErrFallback
	}

	var ekObj *mlkem.EncapsulationKey768
	if pqHybrid {
		ekObj, err = mlkem.NewEncapsulationKey768(ek)
		if err != nil {
			return NewPeekConn(conn, seen), nil, ErrFallback
		}
	}

	var cTag [AuthTagSize]byte
	copy(cTag[:], tagBytes)
	if replay != nil && !replay.CheckAndMark(cTag, now) {
		return NewPeekConn(conn, seen), nil, ErrFallback
	}

	priv, err := generateEphemeralX25519()
	if err != nil {
		return nil, nil, err
	}
	var sSalt [SaltSize]byte
	if _, err := rand.Read(sSalt[:]); err != nil {
		return nil, nil, err
	}
	sPadLen := randomByte(128)
	sPad := make([]byte, sPadLen)
	if sPadLen > 0 {
		if _, err := rand.Read(sPad); err != nil {
			return nil, nil, err
		}
	}
	respHdr := make([]byte, serverHdrLen)
	respHdr[0] = Magic0
	respHdr[1] = Magic1
	respHdr[2] = ProtoVer
	copy(respHdr[3:3+PubKeySize], priv.PublicKey().Bytes())
	copy(respHdr[3+PubKeySize:3+PubKeySize+SaltSize], sSalt[:])
	respHdr[serverHdrLen-1] = sPadLen

	if pqHybrid {
		pqShared, ct := ekObj.Encapsulate()
		sTag := computeAuthHMAC(psk, cTag[:], respHdr, ct, sPad)
		resp := make([]byte, 0, len(respHdr)+len(ct)+len(sPad)+AuthTagSize)
		resp = append(resp, respHdr...)
		resp = append(resp, ct...)
		resp = append(resp, sPad...)
		resp = append(resp, sTag[:]...)
		if _, err := conn.Write(resp); err != nil {
			return nil, nil, err
		}
		keys, err := deriveSessionKeysPQ(priv, cPub, pqShared, psk, cSalt, sSalt[:], false)
		if err != nil {
			return nil, nil, err
		}
		return NewPeekConn(conn, nil), keys, nil
	}

	sTag := computeAuthHMAC(psk, cTag[:], respHdr, sPad)
	resp := make([]byte, 0, len(respHdr)+len(sPad)+AuthTagSize)
	resp = append(resp, respHdr...)
	resp = append(resp, sPad...)
	resp = append(resp, sTag[:]...)
	if _, err := conn.Write(resp); err != nil {
		return nil, nil, err
	}
	keys, err := deriveSessionKeys(priv, cPub, cSalt, sSalt[:], false)
	if err != nil {
		return nil, nil, err
	}
	return NewPeekConn(conn, nil), keys, nil
}

// SpliceFallback transparently proxies peeked + live traffic to the fallback target.
func SpliceFallback(client *PeekConn, fallbackAddr string) {
	defer client.Close()
	if fallbackAddr == "" {
		return
	}
	target, err := net.DialTimeout("tcp", fallbackAddr, 5*time.Second)
	if err != nil {
		return
	}
	defer target.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(target, client)
		if tc, ok := target.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, target)
	}()
	wg.Wait()
}
