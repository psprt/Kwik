package transport

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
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
	"github.com/psprt/kwik/pkg/tun"
	utls "github.com/refraction-networking/utls"
)

const (
	RealityWindow   = 90 * time.Second
	realityV2Info   = "KPP1-REALITY-v2"
	realityV2Marker = byte(0x02)
)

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
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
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

type realityClientHelloFields struct {
	random          []byte // 32 bytes
	sessionID       []byte // 32 bytes
	sessionIDOffset int    // offset within handshakeRaw (after 5B TLS record header)
	handshakeRaw    []byte // ClientHello handshake message bytes
	clientX25519Pub []byte // 32-byte X25519 public key from key_share extension (0x0033)
}

// reassembleTLSHandshakeRecords concatenates payloads of contiguous TLS Handshake records (0x16 0x03 ...).
func reassembleTLSHandshakeRecords(records []byte) (hs []byte, complete bool) {
	const maxTotal = 16384
	pos := 0
	var out []byte
	for pos+5 <= len(records) && records[pos] == 0x16 {
		recLen := int(binary.BigEndian.Uint16(records[pos+3 : pos+5]))
		if recLen <= 0 || recLen > maxTotal || pos+5+recLen > len(records) {
			return out, false
		}
		out = append(out, records[pos+5:pos+5+recLen]...)
		pos += 5 + recLen
		if len(out) >= 4 && out[0] == 0x01 {
			hsLen := int(out[1])<<16 | int(out[2])<<8 | int(out[3])
			total := 4 + hsLen
			if total > maxTotal {
				return out, false
			}
			if len(out) >= total {
				return out[:total], true
			}
		}
	}
	return out, false
}

// extractClientHelloRealityFields parses one or more raw TLS ClientHello records to extract
// Random, 32-byte SessionID (and its offset), handshake bytes (for AAD), and the
// client's ephemeral X25519 key_share public key (even when preceded by a 1216B X25519MLKEM768 key_share).
func extractClientHelloRealityFields(record []byte) (*realityClientHelloFields, error) {
	if len(record) < 5+4+2+32+1 || record[0] != 0x16 {
		return nil, errors.New("not a TLS handshake record")
	}
	body, ok := reassembleTLSHandshakeRecords(record)
	if !ok || len(body) < 4+2+32+1 || body[0] != 0x01 {
		return nil, errors.New("not a complete TLS ClientHello")
	}
	// handshake header(4) + legacy_version(2) + random(32)
	pos := 4 + 2
	if pos+32 >= len(body) {
		return nil, errors.New("truncated ClientHello random")
	}
	random := body[pos : pos+32]
	pos += 32

	sidLen := int(body[pos])
	pos++
	sidOff := pos
	if sidLen != 32 || pos+sidLen > len(body) {
		return nil, errors.New("invalid or truncated ClientHello session_id")
	}
	sid := make([]byte, 32)
	copy(sid, body[pos:pos+32])
	pos += sidLen

	// cipher_suites
	if pos+2 > len(body) {
		return nil, errors.New("truncated cipher_suites")
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(body) {
		return nil, errors.New("truncated compression_methods")
	}
	compLen := int(body[pos])
	pos += 1 + compLen
	if pos+2 > len(body) {
		return nil, errors.New("missing ClientHello extensions")
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotalLen > len(body) {
		return nil, errors.New("truncated ClientHello extensions")
	}
	extEnd := pos + extTotalLen
	var clientPub []byte
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return nil, errors.New("truncated TLS extension")
		}
		if extType == 0x0033 && extLen >= 2 { // key_share
			ksData := body[pos : pos+extLen]
			listLen := int(binary.BigEndian.Uint16(ksData[0:2]))
			if 2+listLen <= len(ksData) {
				kp := 2
				kEnd := 2 + listLen
				for kp+4 <= kEnd {
					group := binary.BigEndian.Uint16(ksData[kp : kp+2])
					kLen := int(binary.BigEndian.Uint16(ksData[kp+2 : kp+4]))
					kp += 4
					if kp+kLen > kEnd {
						break
					}
					if group == 0x001d && kLen == 32 { // X25519
						clientPub = make([]byte, 32)
						copy(clientPub, ksData[kp:kp+32])
						break
					}
					kp += kLen
				}
			}
		}
		pos += extLen
	}
	if len(clientPub) != 32 {
		return nil, errors.New("missing X25519 key_share in ClientHello")
	}
	return &realityClientHelloFields{
		random:          random,
		sessionID:       sid,
		sessionIDOffset: sidOff,
		handshakeRaw:    body,
		clientX25519Pub: clientPub,
	}, nil
}

// verifyRealityClientHello decrypts and authenticates a KPP/1 REALITY v2 encrypted SessionID
// using ECDH(serverPriv, clientKeyShare) + HKDF-SHA256 + AES-256-GCM (zeroed-SessionID ClientHello AAD).
func verifyRealityClientHello(fields *realityClientHelloFields, privKeyBytes []byte, allowedShortIDs map[[8]byte]bool, replay *kpp.ReplayCache) bool {
	if fields == nil || len(fields.sessionID) != 32 || len(fields.random) != 32 || len(fields.clientX25519Pub) != 32 {
		return false
	}
	priv, err := ecdh.X25519().NewPrivateKey(privKeyBytes)
	if err != nil {
		return false
	}
	clientPub, err := ecdh.X25519().NewPublicKey(fields.clientX25519Pub)
	if err != nil {
		return false
	}
	shared, err := priv.ECDH(clientPub)
	if err != nil {
		return false
	}
	authKey, err := hkdf.Key(sha256.New, shared, fields.random[:20], realityV2Info, 32)
	if err != nil {
		return false
	}
	aad := make([]byte, len(fields.handshakeRaw))
	copy(aad, fields.handshakeRaw)
	if fields.sessionIDOffset+32 > len(aad) {
		return false
	}
	clear(aad[fields.sessionIDOffset : fields.sessionIDOffset+32])

	block, err := aes.NewCipher(authKey)
	if err != nil {
		return false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return false
	}
	plain, err := gcm.Open(nil, fields.random[20:32], fields.sessionID, aad)
	if err != nil {
		return false
	}
	if len(plain) != 16 || plain[0] != realityV2Marker {
		return false
	}
	ts := int64(binary.BigEndian.Uint32(plain[4:8]))
	delta := time.Now().Unix() - ts
	if delta < 0 {
		delta = -delta
	}
	if time.Duration(delta)*time.Second > RealityWindow {
		return false
	}
	var sid [8]byte
	copy(sid[:], plain[8:16])
	if len(allowedShortIDs) > 0 && !allowedShortIDs[sid] {
		return false
	}
	if replay != nil {
		var tag [kpp.AuthTagSize]byte
		copy(tag[:], fields.sessionID)
		if !replay.CheckAndMark(tag, time.Now()) {
			return false
		}
	}
	return true
}

// DialUTLS establishes a TCP connection wrapped in a uTLS browser-fingerprinted TLS 1.3 handshake.
func DialUTLS(ctx context.Context, addr string, opts UTLSOptions) (net.Conn, error) {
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
	cfg := &utls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: opts.Insecure || opts.RealityPub != "",
		MinVersion:         tls.VersionTLS13,
		NextProtos:         alpn,
	}
	helloID := selectClientHelloID(opts.Fingerprint)
	if opts.RealityPub != "" {
		helloID = selectRealityHelloID(opts.Fingerprint)
		pubBytes, err := DecodeRealityPublicKey(opts.RealityPub)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		sid, err := DecodeShortIDHex(opts.ShortID)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		serverPub, err := ecdh.X25519().NewPublicKey(pubBytes)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		if helloID == utls.HelloGolang {
			helloID = utls.HelloChrome_Auto
		}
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
		if ksKeys == nil || ksKeys.Ecdhe == nil {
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
			if ksKeys == nil || ksKeys.Ecdhe == nil {
				_ = rawConn.Close()
				return nil, errors.New("uTLS preset missing X25519 KeyShareKeys.Ecdhe")
			}
		}
		shared, err := ksKeys.Ecdhe.ECDH(serverPub)
		if err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("kpp reality ECDH failed: %w", err)
		}
		if len(hello.Random) < 32 {
			_ = rawConn.Close()
			return nil, errors.New("ClientHello.Random too short")
		}
		authKey, err := hkdf.Key(sha256.New, shared, hello.Random[:20], realityV2Info, 32)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		if len(hello.SessionId) != 32 {
			hello.SessionId = make([]byte, 32)
		}
		clear(hello.SessionId)
		if err := uConn.MarshalClientHello(); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("marshal ClientHello: %w", err)
		}
		if len(hello.Raw) < 71 || hello.Raw[38] != 32 {
			_ = rawConn.Close()
			return nil, fmt.Errorf("unexpected ClientHello SessionId layout (len=%d)", len(hello.Raw))
		}
		var plain [16]byte
		plain[0] = realityV2Marker
		binary.BigEndian.PutUint32(plain[4:8], uint32(time.Now().Unix()))
		copy(plain[8:16], sid[:])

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
	peekBuf := make([]byte, 0, 2048)
	const maxRealityPeek = 16384
	for len(peekBuf) < maxRealityPeek {
		var hdr [5]byte
		nHdr, err := io.ReadFull(rawConn, hdr[:])
		peekBuf = append(peekBuf, hdr[:nHdr]...)
		if err != nil || hdr[0] != 0x16 {
			_ = rawConn.SetReadDeadline(time.Time{})
			go kpp.SpliceFallback(kpp.NewPeekConn(rawConn, peekBuf), destAddr)
			return nil, false, nil
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen <= 0 || recLen > maxRealityPeek || len(peekBuf)+recLen > maxRealityPeek {
			_ = rawConn.SetReadDeadline(time.Time{})
			go kpp.SpliceFallback(kpp.NewPeekConn(rawConn, peekBuf), destAddr)
			return nil, false, nil
		}
		body := make([]byte, recLen)
		nBody, err := io.ReadFull(rawConn, body)
		peekBuf = append(peekBuf, body[:nBody]...)
		if err != nil {
			_ = rawConn.SetReadDeadline(time.Time{})
			go kpp.SpliceFallback(kpp.NewPeekConn(rawConn, peekBuf), destAddr)
			return nil, false, nil
		}
		if _, complete := reassembleTLSHandshakeRecords(peekBuf); complete {
			break
		}
		// If the first record is not a ClientHello, fail fast to decoy fallback.
		if len(peekBuf) >= 6 && peekBuf[5] != 0x01 {
			break
		}
	}
	_ = rawConn.SetReadDeadline(time.Time{})

	fields, err := extractClientHelloRealityFields(peekBuf)
	if err != nil || !verifyRealityClientHello(fields, privKeyBytes, allowedShortIDs, replay) {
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
