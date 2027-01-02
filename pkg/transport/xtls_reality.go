package transport

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/psprt/kwik/pkg/tun"
	utls "github.com/refraction-networking/utls"
)

// DecodeRealityPublicKey accepts standard Base64URL (pbk=...), Std Base64,
// or 64-character hex encoded 32-byte X25519 public keys.
func DecodeRealityPublicKey(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, errors.New("invalid XTLS REALITY public key (expected 32-byte base64url or hex)")
}

// DecodeShortIDHex decodes 0-16 hex characters into an 8-byte zero-padded short ID.
func DecodeShortIDHex(raw string) ([8]byte, error) {
	var out [8]byte
	s := strings.TrimSpace(raw)
	if s == "" {
		return out, nil
	}
	if len(s)%2 == 1 {
		s = "0" + s
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return out, fmt.Errorf("invalid reality short_id %q: %w", raw, err)
	}
	if len(b) > 8 {
		return out, errors.New("reality short_id exceeds 8 bytes")
	}
	copy(out[:], b)
	return out, nil
}

// selectRealityHelloID maps a fingerprint name to an X25519/TLS 1.3-capable uTLS
// preset. utls.HelloRandomized can pick legacy/non-X25519 ClientHellos that fail
// REALITY ECDH key-share extraction, so "random" rotates among modern browsers.
func selectRealityHelloID(fp string) utls.ClientHelloID {
	id := selectClientHelloID(fp)
	switch id {
	case utls.HelloGolang:
		return utls.HelloChrome_Auto
	case utls.HelloRandomized:
		candidates := []utls.ClientHelloID{
			utls.HelloChrome_Auto,
			utls.HelloFirefox_Auto,
			utls.HelloEdge_Auto,
			utls.HelloSafari_Auto,
		}
		return candidates[int(time.Now().UnixNano()&0x7fffffff)%len(candidates)]
	default:
		return id
	}
}

// DialXTLSReality performs a wire-compatible XTLS REALITY client handshake over uTLS,
// compatible with standard XTLS REALITY upstream servers.
func DialXTLSReality(ctx context.Context, addr string, opts UTLSOptions) (net.Conn, error) {
	pubBytes, err := DecodeRealityPublicKey(opts.RealityPub)
	if err != nil {
		return nil, err
	}
	sid, err := DecodeShortIDHex(opts.ShortID)
	if err != nil {
		return nil, err
	}
	serverPub, err := ecdh.X25519().NewPublicKey(pubBytes)
	if err != nil {
		return nil, err
	}

	dialCtx := opts.DialContext
	if dialCtx == nil {
		if DefaultDialContext != nil {
			dialCtx = DefaultDialContext
		} else {
			dialCtx = tun.NewProtectedDialer(8 * time.Second).DialContext
		}
	}
	rawConn, err := dialCtx(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	serverName := opts.ServerName
	if serverName == "" {
		if h, _, err := net.SplitHostPort(addr); err == nil {
			serverName = h
		}
	}
	alpn := opts.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}

	var authKey []byte
	verified := false

	cfg := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true, // REALITY authenticates via HMAC-SHA512 signed ephemeral cert
		MinVersion:         tls.VersionTLS13,
		NextProtos:         alpn,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if opts.Insecure || len(rawCerts) == 0 || len(authKey) != 32 {
				verified = true
				return nil
			}
			cert, perr := x509.ParseCertificate(rawCerts[0])
			if perr != nil {
				return perr
			}
			if edPub, ok := cert.PublicKey.(ed25519.PublicKey); ok {
				mac := hmac.New(sha512.New, authKey)
				mac.Write(edPub)
				if hmac.Equal(mac.Sum(nil), cert.Signature) {
					verified = true
					return nil
				}
			}
			// Fallback to standard hostname chain check if cert is a real CA-issued decoy cert
			roots, _ := x509.SystemCertPool()
			if roots != nil {
				if _, verr := cert.Verify(x509.VerifyOptions{DNSName: serverName, Roots: roots}); verr == nil {
					return errors.New("XTLS REALITY verification failed: received real decoy certificate")
				}
			}
			return errors.New("XTLS REALITY server certificate authentication failed")
		},
	}

	helloID := selectRealityHelloID(opts.Fingerprint)
	uConn := utls.UClient(rawConn, cfg, utls.HelloCustom)
	spec, err := utls.UTLSIdToSpec(helloID)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	if err := uConn.ApplyPreset(&spec); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	if err := uConn.BuildHandshakeState(); err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	hello := uConn.HandshakeState.Hello
	ksKeys := uConn.HandshakeState.State13.KeyShareKeys
	var ecdhe *ecdh.PrivateKey
	if ksKeys != nil {
		ecdhe = ksKeys.Ecdhe
		if ecdhe == nil {
			ecdhe = ksKeys.MlkemEcdhe
		}
	}
	if ecdhe == nil {
		// Defensive fallback to Chrome_Auto if a custom/older preset lacks X25519.
		uConn = utls.UClient(rawConn, cfg, utls.HelloCustom)
		spec, err = utls.UTLSIdToSpec(utls.HelloChrome_Auto)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		if err := uConn.ApplyPreset(&spec); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		if err := uConn.BuildHandshakeState(); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		hello = uConn.HandshakeState.Hello
		ksKeys = uConn.HandshakeState.State13.KeyShareKeys
		if ksKeys != nil {
			ecdhe = ksKeys.Ecdhe
			if ecdhe == nil {
				ecdhe = ksKeys.MlkemEcdhe
			}
		}
		if ecdhe == nil {
			_ = rawConn.Close()
			return nil, errors.New("uTLS preset missing X25519 KeyShareKeys.Ecdhe")
		}
	}
	shared, err := ecdhe.ECDH(serverPub)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("reality ECDH failed: %w", err)
	}
	if len(hello.Random) < 32 {
		_ = rawConn.Close()
		return nil, errors.New("ClientHello.Random too short")
	}
	authKey, err = hkdf.Key(sha256.New, shared, hello.Random[:20], "REALITY", 32)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	// Build 16-byte plaintext: [ver(1,8,24), reserved(0), uint32BE(unixTime), shortID(8B)]
	if len(hello.SessionId) != 32 {
		hello.SessionId = make([]byte, 32)
	}
	clear(hello.SessionId)
	hello.SessionId[0] = 1
	hello.SessionId[1] = 8
	hello.SessionId[2] = 24
	hello.SessionId[3] = 0
	binary.BigEndian.PutUint32(hello.SessionId[4:8], uint32(time.Now().Unix()))
	copy(hello.SessionId[8:16], sid[:])

	// Marshal ClientHello so we get exact wire length & bytes, then zero SessionId[39:71] for AAD
	hello.Raw = nil
	rawHello, err := hello.Marshal()
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("marshal ClientHello: %w", err)
	}
	hello.Raw = rawHello
	if len(hello.Raw) < 71 || hello.Raw[38] != 32 {
		_ = rawConn.Close()
		return nil, fmt.Errorf("unexpected ClientHello SessionId layout (len=%d)", len(hello.Raw))
	}
	// Preserve plaintext before zeroing raw copy for AAD
	var plain [16]byte
	copy(plain[:], hello.SessionId[:16])
	clear(hello.Raw[39:71])

	block, err := aes.NewCipher(authKey)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	sealed := gcm.Seal(nil, hello.Random[20:32], plain[:], hello.Raw)
	if len(sealed) != 32 {
		_ = rawConn.Close()
		return nil, errors.New("unexpected sealed SessionId length")
	}
	copy(hello.SessionId, sealed)
	copy(hello.Raw[39:71], sealed)

	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("XTLS REALITY handshake failed: %w", err)
	}
	if !opts.Insecure && !verified {
		_ = uConn.Close()
		return nil, errors.New("XTLS REALITY peer verification incomplete")
	}
	return uConn, nil
}
