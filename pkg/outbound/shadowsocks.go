package outbound

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/transport"
	"golang.org/x/crypto/chacha20poly1305"
)

const ss2022KeyContext = "shadowsocks 2022 session subkey"

// ShadowsocksOptions configures a Legacy AEAD or SIP022 Shadowsocks 2022 outbound.
type ShadowsocksOptions struct {
	Tag      string
	Server   string
	Method   string // aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305, 2022-blake3-*
	Password string // legacy password OR base64 PSK (or "serverPSK:userPSK" for SIP023 EIH)
	Outer    transport.OuterOptions
}

type ssCipherSpec struct {
	is2022   bool
	keySize  int
	saltSize int
	makeAEAD func(key []byte) (cipher.AEAD, error)
}

func lookupSSCipher(method string) (ssCipherSpec, error) {
	aesGCM := func(key []byte) (cipher.AEAD, error) {
		b, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(b)
	}
	switch strings.ToLower(strings.TrimSpace(method)) {
	case "aes-128-gcm":
		return ssCipherSpec{false, 16, 16, aesGCM}, nil
	case "aes-256-gcm":
		return ssCipherSpec{false, 32, 32, aesGCM}, nil
	case "chacha20-ietf-poly1305":
		return ssCipherSpec{false, 32, 32, chacha20poly1305.New}, nil
	case "2022-blake3-aes-128-gcm":
		return ssCipherSpec{true, 16, 16, aesGCM}, nil
	case "2022-blake3-aes-256-gcm":
		return ssCipherSpec{true, 32, 32, aesGCM}, nil
	case "2022-blake3-chacha20-poly1305":
		return ssCipherSpec{true, 32, 32, chacha20poly1305.New}, nil
	default:
		return ssCipherSpec{}, fmt.Errorf("unsupported shadowsocks method %q", method)
	}
}

func evpBytesToKey(password string, keyLen int) []byte {
	var out []byte
	var prev []byte
	for len(out) < keyLen {
		h := md5.New()
		h.Write(prev)
		h.Write([]byte(password))
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:keyLen]
}

func decodeBase64Key(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64 shadowsocks 2022 PSK")
}

// ShadowsocksOutbound supports Legacy AEAD and SIP022 Shadowsocks 2022 (incl. SIP023 EIH)
// composable over TCP, TLS, uTLS, XTLS REALITY, and WebSocket.
type ShadowsocksOutbound struct {
	opts     ShadowsocksOptions
	spec     ssCipherSpec
	psk      []byte
	eihKeys  [][]byte // optional SIP023 identity PSKs (serverKey1, ...)
	udpSess  atomic.Uint64
}

func NewShadowsocksOutbound(opts ShadowsocksOptions) (*ShadowsocksOutbound, error) {
	spec, err := lookupSSCipher(opts.Method)
	if err != nil {
		return nil, err
	}
	var psk []byte
	var eih [][]byte
	if spec.is2022 {
		parts := strings.Split(strings.TrimSpace(opts.Password), ":")
		for i, p := range parts {
			k, err := decodeBase64Key(p)
			if err != nil {
				return nil, fmt.Errorf("ss2022 key[%d]: %w", i, err)
			}
			if len(k) != spec.keySize {
				return nil, fmt.Errorf("ss2022 %s expects %d-byte key, got %d", opts.Method, spec.keySize, len(k))
			}
			if i == len(parts)-1 {
				psk = k
			} else {
				eih = append(eih, k)
			}
		}
	} else {
		psk = evpBytesToKey(opts.Password, spec.keySize)
	}
	o := &ShadowsocksOutbound{opts: opts, spec: spec, psk: psk, eihKeys: eih}
	var seed [8]byte
	_, _ = rand.Read(seed[:])
	o.udpSess.Store(binary.BigEndian.Uint64(seed[:]))
	return o, nil
}

func (s *ShadowsocksOutbound) Tag() string { return s.opts.Tag }
func (s *ShadowsocksOutbound) Close() error { return nil }

func (s *ShadowsocksOutbound) deriveSubkey(salt []byte) ([]byte, error) {
	if s.spec.is2022 {
		mat := make([]byte, len(s.psk)+len(salt))
		copy(mat, s.psk)
		copy(mat[len(s.psk):], salt)
		sum := blake3DeriveKey(ss2022KeyContext, mat)
		return sum[:s.spec.keySize], nil
	}
	return hkdf.Key(sha1.New, s.psk, salt, "ss-subkey", s.spec.keySize)
}

func (s *ShadowsocksOutbound) deriveNamedSubkey(psk, salt []byte) []byte {
	mat := make([]byte, len(psk)+len(salt))
	copy(mat, psk)
	copy(mat[len(psk):], salt)
	sum := blake3DeriveKey(ss2022KeyContext, mat)
	return sum[:s.spec.keySize]
}

func (s *ShadowsocksOutbound) DialTCP(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	addrBytes, err := EncodeSocksAddr(target)
	if err != nil {
		return nil, err
	}
	conn, err := transport.DialOuterStream(ctx, s.opts.Server, s.opts.Outer)
	if err != nil {
		return nil, err
	}
	reqSalt := make([]byte, s.spec.saltSize)
	if _, err := rand.Read(reqSalt); err != nil {
		_ = conn.Close()
		return nil, err
	}
	wKey, err := s.deriveSubkey(reqSalt)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	wAEAD, err := s.spec.makeAEAD(wKey)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	sc := &ssConn{
		conn:    conn,
		ss:      s,
		wAEAD:   wAEAD,
		wNonce:  make([]byte, wAEAD.NonceSize()),
		reqSalt: reqSalt,
	}

	if s.spec.is2022 {
		// SIP022 TCP client request: [salt] [EIH...] [AEAD(type=0|ts(8)|varLen(2))] [AEAD(addr|padLen(2)|pad)]
		var hdrBuf []byte
		hdrBuf = append(hdrBuf, reqSalt...)
		for idx, iPSK := range s.eihKeys {
			nextPSK := s.psk
			if idx+1 < len(s.eihKeys) {
				nextPSK = s.eihKeys[idx+1]
			}
			hashNext := blake3Hash(nextPSK)
			idKey := s.deriveNamedSubkey(iPSK, reqSalt)
			blk, err := aes.NewCipher(idKey)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			var eihBlk [16]byte
			blk.Encrypt(eihBlk[:], hashNext[:16])
			hdrBuf = append(hdrBuf, eihBlk[:]...)
		}
		var fixPlain [11]byte
		fixPlain[0] = 0x00 // ClientStreamHeader
		binary.BigEndian.PutUint64(fixPlain[1:9], uint64(time.Now().Unix()))
		// varHeader = addrBytes + padLen(2B=0)
		varPlain := make([]byte, len(addrBytes)+2)
		copy(varPlain, addrBytes)
		binary.BigEndian.PutUint16(varPlain[len(addrBytes):], 0)
		binary.BigEndian.PutUint16(fixPlain[9:11], uint16(len(varPlain)))

		hdrBuf = append(hdrBuf, sc.seal(fixPlain[:])...)
		hdrBuf = append(hdrBuf, sc.seal(varPlain)...)
		if _, err := conn.Write(hdrBuf); err != nil {
			_ = conn.Close()
			return nil, err
		}
	} else {
		// Legacy AEAD: [salt] [AEAD chunk(socks5Addr)]
		buf := make([]byte, 0, len(reqSalt)+2+wAEAD.Overhead()+len(addrBytes)+wAEAD.Overhead())
		buf = append(buf, reqSalt...)
		buf = append(buf, sc.sealChunk(addrBytes)...)
		if _, err := conn.Write(buf); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return sc, nil
}

type ssConn struct {
	conn    net.Conn
	ss      *ShadowsocksOutbound
	wmu     sync.Mutex
	wAEAD   cipher.AEAD
	wNonce  []byte
	reqSalt []byte

	rmu    sync.Mutex
	rAEAD  cipher.AEAD
	rNonce []byte
	rBuf   []byte
}

func incLENonce(n []byte) {
	for i := range n {
		n[i]++
		if n[i] != 0 {
			break
		}
	}
}

func (c *ssConn) seal(plain []byte) []byte {
	out := c.wAEAD.Seal(nil, c.wNonce, plain, nil)
	incLENonce(c.wNonce)
	return out
}

func (c *ssConn) sealChunk(plain []byte) []byte {
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(plain)))
	encLen := c.seal(lenBuf[:])
	encPay := c.seal(plain)
	out := make([]byte, len(encLen)+len(encPay))
	copy(out, encLen)
	copy(out[len(encLen):], encPay)
	return out
}

func (c *ssConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 0x3FFF {
			chunk = p[:0x3FFF]
		}
		if _, err := c.conn.Write(c.sealChunk(chunk)); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (c *ssConn) open(ct []byte) ([]byte, error) {
	pt, err := c.rAEAD.Open(nil, c.rNonce, ct, nil)
	if err != nil {
		return nil, err
	}
	incLENonce(c.rNonce)
	return pt, nil
}

func (c *ssConn) initRead() error {
	if c.rAEAD != nil {
		return nil
	}
	salt := make([]byte, c.ss.spec.saltSize)
	if _, err := io.ReadFull(c.conn, salt); err != nil {
		return err
	}
	rKey, err := c.ss.deriveSubkey(salt)
	if err != nil {
		return err
	}
	rAEAD, err := c.ss.spec.makeAEAD(rKey)
	if err != nil {
		return err
	}
	c.rAEAD = rAEAD
	c.rNonce = make([]byte, rAEAD.NonceSize())

	if c.ss.spec.is2022 {
		// Server response fixed header: type(1B=1) + ts(8B) + reqSalt(saltSize) + firstLen(2B)
		hdrLen := 1 + 8 + c.ss.spec.saltSize + 2 + rAEAD.Overhead()
		ct := make([]byte, hdrLen)
		if _, err := io.ReadFull(c.conn, ct); err != nil {
			return err
		}
		pt, err := c.open(ct)
		if err != nil {
			return fmt.Errorf("ss2022 resp header decrypt: %w", err)
		}
		if pt[0] != 0x01 {
			return fmt.Errorf("ss2022 unexpected resp header type 0x%02x", pt[0])
		}
		firstLen := int(binary.BigEndian.Uint16(pt[len(pt)-2:]))
		if firstLen > 0 {
			fct := make([]byte, firstLen+rAEAD.Overhead())
			if _, err := io.ReadFull(c.conn, fct); err != nil {
				return err
			}
			fpt, err := c.open(fct)
			if err != nil {
				return fmt.Errorf("ss2022 resp first chunk decrypt: %w", err)
			}
			c.rBuf = append(c.rBuf, fpt...)
		}
	}
	return nil
}

func (c *ssConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(c.rBuf) > 0 {
		n := copy(p, c.rBuf)
		c.rBuf = c.rBuf[n:]
		return n, nil
	}
	if err := c.initRead(); err != nil {
		return 0, err
	}
	if len(c.rBuf) > 0 {
		n := copy(p, c.rBuf)
		c.rBuf = c.rBuf[n:]
		return n, nil
	}
	encLen := make([]byte, 2+c.rAEAD.Overhead())
	if _, err := io.ReadFull(c.conn, encLen); err != nil {
		return 0, err
	}
	lenPt, err := c.open(encLen)
	if err != nil {
		return 0, err
	}
	pLen := int(binary.BigEndian.Uint16(lenPt) & 0x3FFF)
	encPay := make([]byte, pLen+c.rAEAD.Overhead())
	if _, err := io.ReadFull(c.conn, encPay); err != nil {
		return 0, err
	}
	pt, err := c.open(encPay)
	if err != nil {
		return 0, err
	}
	n := copy(p, pt)
	if n < len(pt) {
		c.rBuf = pt[n:]
	}
	return n, nil
}

func (c *ssConn) Close() error { return c.conn.Close() }

func (s *ShadowsocksOutbound) OpenUDP(_ context.Context) (inbound.UDPHandler, error) {
	pc, err := net.Dial("udp", s.opts.Server)
	if err != nil {
		return nil, err
	}
	return &ssUDPHandler{
		ss:      s,
		pc:      pc,
		sessID:  s.udpSess.Add(1),
	}, nil
}

type ssUDPHandler struct {
	ss     *ShadowsocksOutbound
	pc     net.Conn
	sessID uint64
	pktID  atomic.Uint64
}

func (u *ssUDPHandler) SendTo(addr string, data []byte) error {
	addrBytes, err := EncodeSocksAddr(addr)
	if err != nil {
		return err
	}
	if u.ss.spec.is2022 {
		if strings.Contains(u.ss.opts.Method, "chacha20") {
			return u.send2022ChaCha(addrBytes, data)
		}
		return u.send2022AES(addrBytes, data)
	}
	salt := make([]byte, u.ss.spec.saltSize)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	key, err := u.ss.deriveSubkey(salt)
	if err != nil {
		return err
	}
	aead, err := u.ss.spec.makeAEAD(key)
	if err != nil {
		return err
	}
	plain := make([]byte, len(addrBytes)+len(data))
	copy(plain, addrBytes)
	copy(plain[len(addrBytes):], data)
	nonce := make([]byte, aead.NonceSize())
	out := make([]byte, len(salt), len(salt)+len(plain)+aead.Overhead())
	copy(out, salt)
	out = aead.Seal(out, nonce, plain, nil)
	_, err = u.pc.Write(out)
	return err
}

func (u *ssUDPHandler) send2022AES(addrBytes, data []byte) error {
	var hdr [16]byte
	binary.BigEndian.PutUint64(hdr[0:8], u.sessID)
	binary.BigEndian.PutUint64(hdr[8:16], u.pktID.Add(1))
	subkey := u.ss.deriveNamedSubkey(u.ss.psk, hdr[0:8])
	aead, err := u.ss.spec.makeAEAD(subkey)
	if err != nil {
		return err
	}
	// Plaintext: type(0x00) | ts(8B) | padLen(2B=0) | socks5Addr | payload
	plain := make([]byte, 1+8+2+len(addrBytes)+len(data))
	plain[0] = 0x00
	binary.BigEndian.PutUint64(plain[1:9], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(plain[9:11], 0)
	copy(plain[11:], addrBytes)
	copy(plain[11+len(addrBytes):], data)
	var nonce [12]byte
	copy(nonce[:], hdr[4:16])
	blk, err := aes.NewCipher(u.ss.psk)
	if err != nil {
		return err
	}
	var encHdr [16]byte
	blk.Encrypt(encHdr[:], hdr[:])
	out := make([]byte, 16, 16+len(plain)+aead.Overhead())
	copy(out, encHdr[:])
	out = aead.Seal(out, nonce[:], plain, nil)
	_, err = u.pc.Write(out)
	return err
}

func (u *ssUDPHandler) send2022ChaCha(addrBytes, data []byte) error {
	var nonce [24]byte
	_, _ = rand.Read(nonce[:])
	aead, err := chacha20poly1305.NewX(u.ss.psk)
	if err != nil {
		return err
	}
	plain := make([]byte, 8+8+1+8+2+len(addrBytes)+len(data))
	binary.BigEndian.PutUint64(plain[0:8], u.sessID)
	binary.BigEndian.PutUint64(plain[8:16], u.pktID.Add(1))
	plain[16] = 0x00
	binary.BigEndian.PutUint64(plain[17:25], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(plain[25:27], 0)
	copy(plain[27:], addrBytes)
	copy(plain[27+len(addrBytes):], data)
	out := make([]byte, 24, 24+len(plain)+aead.Overhead())
	copy(out, nonce[:])
	out = aead.Seal(out, nonce[:], plain, nil)
	_, err = u.pc.Write(out)
	return err
}

func (u *ssUDPHandler) RecvFrom() (string, []byte, error) {
	buf := make([]byte, 65535)
	n, err := u.pc.Read(buf)
	if err != nil {
		return "", nil, err
	}
	raw := buf[:n]
	if u.ss.spec.is2022 {
		if strings.Contains(u.ss.opts.Method, "chacha20") {
			if len(raw) < 24+16 {
				return "", nil, io.ErrUnexpectedEOF
			}
			aead, err := chacha20poly1305.NewX(u.ss.psk)
			if err != nil {
				return "", nil, err
			}
			pt, err := aead.Open(nil, raw[:24], raw[24:], nil)
			if err != nil || len(pt) < 8+8+1+8+8+2 {
				return "", nil, errors.New("ss2022 xchacha udp decrypt failed")
			}
			padLen := int(binary.BigEndian.Uint16(pt[33:35]))
			addr, pay, err := DecodeSocksAddr(pt[35+padLen:])
			if err != nil {
				return "", nil, err
			}
			return addr, pay, nil
		}
		if len(raw) < 16+16 {
			return "", nil, io.ErrUnexpectedEOF
		}
		blk, err := aes.NewCipher(u.ss.psk)
		if err != nil {
			return "", nil, err
		}
		var hdr [16]byte
		blk.Decrypt(hdr[:], raw[:16])
		subkey := u.ss.deriveNamedSubkey(u.ss.psk, hdr[0:8])
		aead, err := u.ss.spec.makeAEAD(subkey)
		if err != nil {
			return "", nil, err
		}
		var nonce [12]byte
		copy(nonce[:], hdr[4:16])
		pt, err := aead.Open(nil, nonce[:], raw[16:], nil)
		if err != nil || len(pt) < 1+8+8+2 {
			return "", nil, errors.New("ss2022 aes udp decrypt failed")
		}
		padLen := int(binary.BigEndian.Uint16(pt[17:19]))
		addr, pay, err := DecodeSocksAddr(pt[19+padLen:])
		if err != nil {
			return "", nil, err
		}
		return addr, pay, nil
	}
	sLen := u.ss.spec.saltSize
	if len(raw) < sLen+16 {
		return "", nil, io.ErrUnexpectedEOF
	}
	key, err := u.ss.deriveSubkey(raw[:sLen])
	if err != nil {
		return "", nil, err
	}
	aead, err := u.ss.spec.makeAEAD(key)
	if err != nil {
		return "", nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	pt, err := aead.Open(nil, nonce, raw[sLen:], nil)
	if err != nil {
		return "", nil, err
	}
	addr, pay, err := DecodeSocksAddr(pt)
	if err != nil {
		return "", nil, err
	}
	return addr, pay, nil
}

func (u *ssUDPHandler) Close() error { return u.pc.Close() }
