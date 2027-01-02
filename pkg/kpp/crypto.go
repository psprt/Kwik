package kpp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	PSKSize      = 32
	AuthTagSize  = 32
	SaltSize     = 16
	IVSaltSize   = 4
	PubKeySize   = 32
	ReplayWindow = 90 * time.Second
)

// GeneratePSK returns a random 32-byte pre-shared key encoded as lowercase hex.
func GeneratePSK() (string, error) {
	b := make([]byte, PSKSize)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ParsePSK decodes a 32-byte PSK from hex or standard/raw base64.
func ParsePSK(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty PSK")
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == PSKSize {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == PSKSize {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil && len(b) == PSKSize {
		return b, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(b) == PSKSize {
		return b, nil
	}
	return nil, fmt.Errorf("invalid PSK: expected %d bytes in hex or base64", PSKSize)
}

func generateEphemeralX25519() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

func computeAuthHMAC(psk []byte, parts ...[]byte) [AuthTagSize]byte {
	mac := hmac.New(sha256.New, psk)
	for _, p := range parts {
		mac.Write(p)
	}
	var out [AuthTagSize]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func equalHMAC(a, b []byte) bool {
	return hmac.Equal(a, b)
}

type directionCipher struct {
	aead   cipher.AEAD
	ivSalt [IVSaltSize]byte
	seq    atomic.Uint64
}

func newDirectionCipher(key []byte, ivSalt []byte) (*directionCipher, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	dc := &directionCipher{aead: aead}
	copy(dc.ivSalt[:], ivSalt)
	return dc, nil
}

func (dc *directionCipher) seal(plaintext []byte) []byte {
	seq := dc.seq.Add(1) - 1
	var nonce [12]byte
	copy(nonce[0:4], dc.ivSalt[:])
	binary.BigEndian.PutUint64(nonce[4:12], seq)
	return dc.aead.Seal(nil, nonce[:], plaintext, nil)
}

func (dc *directionCipher) open(ciphertext []byte) ([]byte, error) {
	seq := dc.seq.Add(1) - 1
	var nonce [12]byte
	copy(nonce[0:4], dc.ivSalt[:])
	binary.BigEndian.PutUint64(nonce[4:12], seq)
	return dc.aead.Open(nil, nonce[:], ciphertext, nil)
}

// SessionKeys holds bidirectional AES-256-GCM ciphers derived via X25519
// (or hybrid X25519 + ML-KEM-768 + PSK when PostQuantum is true) + HKDF-SHA256.
type SessionKeys struct {
	Send        *directionCipher
	Recv        *directionCipher
	PostQuantum bool
}

func deriveSessionKeys(priv *ecdh.PrivateKey, peerPubBytes []byte, clientSalt, serverSalt []byte, isClient bool) (*SessionKeys, error) {
	peerPub, err := ecdh.X25519().NewPublicKey(peerPubBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid peer X25519 pubkey: %w", err)
	}
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, fmt.Errorf("ECDH failed: %w", err)
	}
	salt := make([]byte, 0, len(clientSalt)+len(serverSalt))
	salt = append(salt, clientSalt...)
	salt = append(salt, serverSalt...)

	c2sKey, err := hkdf.Key(sha256.New, shared, salt, "KPP1 c2s key", 32)
	if err != nil {
		return nil, err
	}
	s2cKey, err := hkdf.Key(sha256.New, shared, salt, "KPP1 s2c key", 32)
	if err != nil {
		return nil, err
	}
	c2sIV, err := hkdf.Key(sha256.New, shared, salt, "KPP1 c2s iv", IVSaltSize)
	if err != nil {
		return nil, err
	}
	s2cIV, err := hkdf.Key(sha256.New, shared, salt, "KPP1 s2c iv", IVSaltSize)
	if err != nil {
		return nil, err
	}

	c2s, err := newDirectionCipher(c2sKey, c2sIV)
	if err != nil {
		return nil, err
	}
	s2c, err := newDirectionCipher(s2cKey, s2cIV)
	if err != nil {
		return nil, err
	}
	if isClient {
		return &SessionKeys{Send: c2s, Recv: s2c}, nil
	}
	return &SessionKeys{Send: s2c, Recv: c2s}, nil
}

// deriveSessionKeysPQ derives post-quantum hybrid KPP/1 session keys by binding
// X25519 ECDH shared secret, ML-KEM-768 shared secret, and the 32-byte PSK
// into HKDF-SHA-256 with domain-separated KPP1-PQ info strings.
func deriveSessionKeysPQ(priv *ecdh.PrivateKey, peerPubBytes, pqShared, psk, clientSalt, serverSalt []byte, isClient bool) (*SessionKeys, error) {
	peerPub, err := ecdh.X25519().NewPublicKey(peerPubBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid peer X25519 pubkey: %w", err)
	}
	shared, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, fmt.Errorf("ECDH failed: %w", err)
	}
	ikm := make([]byte, 0, len(shared)+len(pqShared)+len(psk))
	ikm = append(ikm, shared...)
	ikm = append(ikm, pqShared...)
	ikm = append(ikm, psk...)

	salt := make([]byte, 0, len(clientSalt)+len(serverSalt))
	salt = append(salt, clientSalt...)
	salt = append(salt, serverSalt...)

	c2sKey, err := hkdf.Key(sha256.New, ikm, salt, "KPP1-PQ c2s key", 32)
	if err != nil {
		return nil, err
	}
	s2cKey, err := hkdf.Key(sha256.New, ikm, salt, "KPP1-PQ s2c key", 32)
	if err != nil {
		return nil, err
	}
	c2sIV, err := hkdf.Key(sha256.New, ikm, salt, "KPP1-PQ c2s iv", IVSaltSize)
	if err != nil {
		return nil, err
	}
	s2cIV, err := hkdf.Key(sha256.New, ikm, salt, "KPP1-PQ s2c iv", IVSaltSize)
	if err != nil {
		return nil, err
	}

	c2s, err := newDirectionCipher(c2sKey, c2sIV)
	if err != nil {
		return nil, err
	}
	s2c, err := newDirectionCipher(s2cKey, s2cIV)
	if err != nil {
		return nil, err
	}
	if isClient {
		return &SessionKeys{Send: c2s, Recv: s2c, PostQuantum: true}, nil
	}
	return &SessionKeys{Send: s2c, Recv: c2s, PostQuantum: true}, nil
}

// ReplayCache tracks seen handshake auth tags within a sliding TTL window.
type ReplayCache struct {
	mu      sync.Mutex
	window  time.Duration
	entries map[[AuthTagSize]byte]time.Time
	ops     uint64
}

func NewReplayCache(window time.Duration) *ReplayCache {
	if window <= 0 {
		window = 2 * ReplayWindow
	}
	return &ReplayCache{
		window:  window,
		entries: make(map[[AuthTagSize]byte]time.Time),
	}
}

// CheckAndMark returns true if tag is fresh and records it; false if replayed.
func (rc *ReplayCache) CheckAndMark(tag [AuthTagSize]byte, now time.Time) bool {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.ops++
	if rc.ops%256 == 0 || len(rc.entries) > 8192 {
		cutoff := now.Add(-rc.window)
		for k, ts := range rc.entries {
			if ts.Before(cutoff) {
				delete(rc.entries, k)
			}
		}
	}
	if exp, ok := rc.entries[tag]; ok && now.Sub(exp) < rc.window {
		return false
	}
	rc.entries[tag] = now
	return true
}
