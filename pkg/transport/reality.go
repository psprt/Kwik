package transport

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/psprt/kwik/pkg/kpp"
	utls "github.com/refraction-networking/utls"
)

const RealityWindow = 90 * time.Second

// RealityKeypair holds an X25519 keypair and random 8-byte short ID for REALITY mode.
type RealityKeypair struct {
	PrivateKey string
	PublicKey  string
	ShortID    string
}

// GenerateRealityKeypair creates a fresh X25519 keypair and short ID in hex.
func GenerateRealityKeypair() (*RealityKeypair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	var sid [8]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return nil, err
	}
	return &RealityKeypair{
		PrivateKey: hex.EncodeToString(priv.Bytes()),
		PublicKey:  hex.EncodeToString(priv.PublicKey().Bytes()),
		ShortID:    hex.EncodeToString(sid[:]),
	}, nil
}

// UTLSOptions configures a uTLS (optionally REALITY-authenticated) client dial.
type UTLSOptions struct {
	ServerName  string
	Fingerprint string // "chrome", "firefox", "safari", "ios", "random", "go"
	ALPN        []string
	Insecure    bool
	RealityPub  string // hex X25519 public key (enables REALITY SessionID auth)
	ShortID     string // hex up to 8 bytes
}

func selectClientHelloID(fp string) utls.ClientHelloID {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "random", "randomized":
		return utls.HelloRandomized
	case "go", "golang":
		return utls.HelloGolang
	default:
		return utls.HelloChrome_Auto
	}
}

func parseShortID(hexID string) [8]byte {
	var out [8]byte
	b, err := hex.DecodeString(strings.TrimSpace(hexID))
	if err == nil {
		copy(out[:], b)
	}
	return out
}

// RealitySessionID packs [shortID(8B) || timestamp(8B BE) || hmac(16B)] into a 32-byte TLS SessionID.
func buildRealitySessionID(pubKeyHex, shortIDHex string) ([]byte, error) {
	pubBytes, err := hex.DecodeString(strings.TrimSpace(pubKeyHex))
	if err != nil || len(pubBytes) != 32 {
		return nil, errors.New("invalid reality public key (expected 32-byte hex)")
	}
	sid := parseShortID(shortIDHex)
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(time.Now().Unix()))
	key, err := hkdf.Key(sha256.New, pubBytes, sid[:], "KPP1 reality sid", 32)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(sid[:])
	mac.Write(ts[:])
	sum := mac.Sum(nil)
	out := make([]byte, 32)
	copy(out[0:8], sid[:])
	copy(out[8:16], ts[:])
	copy(out[16:32], sum[:16])
	return out, nil
}

// verifyRealitySessionID checks a 32-byte ClientHello SessionID against server private key and allowed short IDs.
func verifyRealitySessionID(sessionID []byte, privKeyBytes []byte, allowedShortIDs map[[8]byte]bool, replay *kpp.ReplayCache) bool {
	if len(sessionID) != 32 {
		return false
	}
	priv, err := ecdh.X25519().NewPrivateKey(privKeyBytes)
	if err != nil {
		return false
	}
	pubBytes := priv.PublicKey().Bytes()
	var sid [8]byte
	copy(sid[:], sessionID[0:8])
	if len(allowedShortIDs) > 0 && !allowedShortIDs[sid] {
		return false
	}
	ts := int64(binary.BigEndian.Uint64(sessionID[8:16]))
	delta := time.Now().Unix() - ts
	if delta < 0 {
		delta = -delta
	}
	if time.Duration(delta)*time.Second > RealityWindow {
		return false
	}
	key, err := hkdf.Key(sha256.New, pubBytes, sid[:], "KPP1 reality sid", 32)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(sessionID[0:16])
	expected := mac.Sum(nil)
	if !hmac.Equal(sessionID[16:32], expected[:16]) {
		return false
	}
	if replay != nil {
		var tag [kpp.AuthTagSize]byte
		copy(tag[:], sessionID)
		if !replay.CheckAndMark(tag, time.Now()) {
			return false
		}
	}
	return true
}

// DialUTLS establishes a TCP connection wrapped in a uTLS browser-fingerprinted TLS 1.3 handshake.
func DialUTLS(ctx context.Context, addr string, opts UTLSOptions) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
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
	cfg := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: opts.Insecure || opts.RealityPub != "",
		MinVersion:         tls.VersionTLS13,
		NextProtos:         alpn,
	}
	helloID := selectClientHelloID(opts.Fingerprint)
	if opts.RealityPub != "" {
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
		sid, err := buildRealitySessionID(opts.RealityPub, opts.ShortID)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		uConn.HandshakeState.Hello.SessionId = sid
		uConn.HandshakeState.Hello.Raw = nil
		if err := uConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		return uConn, nil
	}
	uConn := utls.UClient(rawConn, cfg, helloID)
	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return uConn, nil
}

// ExtractClientHelloSessionID parses a raw TLS ClientHello record header and extracts
// the legacy SessionID (up to 32 bytes) without terminating TLS.
func ExtractClientHelloSessionID(record []byte) ([]byte, error) {
	// TLS record header: type(1B=0x16), version(2B), length(2B)
	if len(record) < 5+4+2+32+1 || record[0] != 0x16 {
		return nil, errors.New("not a TLS handshake record")
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	body := record[5:]
	if len(body) < recLen {
		return nil, errors.New("incomplete TLS handshake record")
	}
	if body[0] != 0x01 { // HandshakeType ClientHello
		return nil, errors.New("not a TLS ClientHello")
	}
	// skip handshake header(4) + legacy_version(2) + random(32)
	pos := 4 + 2 + 32
	if pos >= len(body) {
		return nil, errors.New("truncated ClientHello")
	}
	sidLen := int(body[pos])
	pos++
	if pos+sidLen > len(body) {
		return nil, errors.New("truncated ClientHello session_id")
	}
	sid := make([]byte, sidLen)
	copy(sid, body[pos:pos+sidLen])
	return sid, nil
}

// RealityAccept inspects a raw incoming TCP connection: if the ClientHello carries a
// valid REALITY SessionID, it completes TLS using serverCert and returns the decrypted
// conn; otherwise it transparently splices the untouched raw TCP bytes straight to destAddr!
func RealityAccept(rawConn net.Conn, privKeyBytes []byte, allowedShortIDs map[[8]byte]bool, replay *kpp.ReplayCache, serverCert tls.Certificate, destAddr string) (net.Conn, bool, error) {
	_ = rawConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var hdr [5]byte
	nHdr, err := io.ReadFull(rawConn, hdr[:])
	peekBuf := make([]byte, 0, 512)
	peekBuf = append(peekBuf, hdr[:nHdr]...)
	if err != nil || hdr[0] != 0x16 {
		_ = rawConn.SetReadDeadline(time.Time{})
		go kpp.SpliceFallback(kpp.NewPeekConn(rawConn, peekBuf), destAddr)
		return nil, false, nil
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || recLen > 16384 {
		_ = rawConn.SetReadDeadline(time.Time{})
		go kpp.SpliceFallback(kpp.NewPeekConn(rawConn, peekBuf), destAddr)
		return nil, false, nil
	}
	body := make([]byte, recLen)
	nBody, err := io.ReadFull(rawConn, body)
	peekBuf = append(peekBuf, body[:nBody]...)
	_ = rawConn.SetReadDeadline(time.Time{})
	if err != nil {
		go kpp.SpliceFallback(kpp.NewPeekConn(rawConn, peekBuf), destAddr)
		return nil, false, nil
	}

	sid, err := ExtractClientHelloSessionID(peekBuf)
	if err != nil || !verifyRealitySessionID(sid, privKeyBytes, allowedShortIDs, replay) {
		go kpp.SpliceFallback(kpp.NewPeekConn(rawConn, peekBuf), destAddr)
		return nil, false, nil
	}

	// Authorized REALITY client -> complete TLS 1.3 handshake over PeekConn
	pc := kpp.NewPeekConn(rawConn, peekBuf)
	tlsConn := tls.Server(pc, &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	_ = tlsConn.SetDeadline(time.Now().Add(8 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return nil, true, err
	}
	_ = tlsConn.SetDeadline(time.Time{})
	return tlsConn, true, nil
}

// ParseShortIDs parses a slice of hex short IDs into a lookup map.
func ParseShortIDs(ids []string) map[[8]byte]bool {
	m := make(map[[8]byte]bool, len(ids))
	for _, s := range ids {
		s = strings.TrimSpace(s)
		if s != "" {
			m[parseShortID(s)] = true
		}
	}
	return m
}

// GenerateEphemeralCert creates an in-memory self-signed ECDSA P-256 cert for TLS/QUIC/REALITY.
func GenerateEphemeralCert(commonName string) (tls.Certificate, error) {
	if commonName == "" {
		commonName = "kwik.local"
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", commonName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return tls.X509KeyPair(certPEM, keyPEM)
}

var _ = sync.Mutex{}
var _ = fmt.Sprintf
