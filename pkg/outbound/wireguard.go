package outbound

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psprt/kwik/pkg/inbound"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	wgMsgInitiation = 1
	wgMsgResponse   = 2
	wgMsgTransport  = 4

	wgConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	wgIdentifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	wgLabelMAC1    = "mac1----"
)

// WireGuardOptions configures a pure-Go userspace WireGuard outbound (Noise_IKpsk2 + WARP reserved bytes).
type WireGuardOptions struct {
	Tag           string
	Server        string
	PrivateKey    string // base64 32B X25519 private key
	PeerPublicKey string // base64 32B X25519 peer public key
	PreSharedKey  string // optional base64 32B PSK
	LocalAddress  []string
	MTU           int
	Reserved      []uint8 // 3-byte client ID for Cloudflare WARP
	KeepaliveSec  int
}

// WireGuardOutbound implements a pure-Go userspace WireGuard peer with Noise_IKpsk2 handshake
// and encrypted transport packet relay (without polluting host network interfaces or routing tables).
type WireGuardOutbound struct {
	opts       WireGuardOptions
	privKey    [32]byte
	pubKey     [32]byte
	peerPubKey [32]byte
	psk        [32]byte
	reserved   [3]byte

	mu          sync.Mutex
	udpConn     net.PacketConn
	peerAddr    *net.UDPAddr
	senderIdx   uint32
	receiverIdx uint32
	sendAEAD     cipher.AEAD
	recvAEAD     cipher.AEAD
	sendCounter  atomic.Uint64
	replayMax    uint64
	replayBitmap uint64
	established  bool
}

func decodeKey32(b64 string) ([32]byte, error) {
	var k [32]byte
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return k, err
	}
	if len(raw) != 32 {
		return k, fmt.Errorf("wireguard key must be 32 bytes, got %d", len(raw))
	}
	copy(k[:], raw)
	return k, nil
}

func NewWireGuardOutbound(opts WireGuardOptions) (*WireGuardOutbound, error) {
	if opts.Server == "" {
		return nil, errors.New("wireguard: server is required")
	}
	priv, err := decodeKey32(opts.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("wireguard private_key: %w", err)
	}
	peerPub, err := decodeKey32(opts.PeerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("wireguard peer_public_key: %w", err)
	}
	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)
	var psk [32]byte
	if opts.PreSharedKey != "" {
		psk, err = decodeKey32(opts.PreSharedKey)
		if err != nil {
			return nil, fmt.Errorf("wireguard pre_shared_key: %w", err)
		}
	}
	var res [3]byte
	for i := 0; i < 3 && i < len(opts.Reserved); i++ {
		res[i] = opts.Reserved[i]
	}
	if opts.MTU <= 0 {
		opts.MTU = 1280
	}
	return &WireGuardOutbound{
		opts:       opts,
		privKey:    priv,
		pubKey:     pub,
		peerPubKey: peerPub,
		psk:        psk,
		reserved:   res,
	}, nil
}

func (w *WireGuardOutbound) Tag() string { return w.opts.Tag }

func (w *WireGuardOutbound) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.udpConn != nil {
		err := w.udpConn.Close()
		w.udpConn = nil
		w.established = false
		return err
	}
	return nil
}

// wgNoiseHMAC computes BLAKE2s-based HMAC matching WireGuard's KDF.
func wgHash(in ...[]byte) [32]byte {
	h, _ := blake2s.New256(nil)
	for _, b := range in {
		h.Write(b)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func wgMAC1(key, msg []byte) [16]byte {
	h, _ := blake2s.New128(key)
	h.Write(msg)
	var out [16]byte
	h.Sum(out[:0])
	return out
}

func wgHMAC(key, input []byte) [32]byte {
	const blockSize = 64
	var ipad, opad [blockSize]byte
	if len(key) > blockSize {
		sum := wgHash(key)
		key = sum[:]
	}
	copy(ipad[:], key)
	copy(opad[:], key)
	for i := 0; i < blockSize; i++ {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
	inner := wgHash(ipad[:], input)
	return wgHash(opad[:], inner[:])
}

func wgKDF2(ck, input []byte) ([32]byte, [32]byte) {
	prk := wgHMAC(ck, input)
	t1 := wgHMAC(prk[:], []byte{0x01})
	t2 := wgHMAC(prk[:], append(t1[:], 0x02))
	return t1, t2
}

func wgKDF3(ck, input []byte) ([32]byte, [32]byte, [32]byte) {
	prk := wgHMAC(ck, input)
	t1 := wgHMAC(prk[:], []byte{0x01})
	t2 := wgHMAC(prk[:], append(t1[:], 0x02))
	t3 := wgHMAC(prk[:], append(t2[:], 0x03))
	return t1, t2, t3
}

func wgTAI64N() [12]byte {
	var out [12]byte
	now := time.Now()
	binary.BigEndian.PutUint64(out[0:8], uint64(now.Unix())+0x400000000000000a)
	binary.BigEndian.PutUint32(out[8:12], uint32(now.Nanosecond()))
	return out
}

// BuildInitiation constructs a WireGuard Noise_IKpsk2 Handshake Initiation message (148 bytes).
func (w *WireGuardOutbound) BuildInitiation(senderIdx uint32) (msg [148]byte, ck, hash [32]byte, ephPriv [32]byte, err error) {
	ck = wgHash([]byte(wgConstruction))
	hash = wgHash(ck[:], []byte(wgIdentifier))
	hash = wgHash(hash[:], w.peerPubKey[:])

	if _, err = rand.Read(ephPriv[:]); err != nil {
		return
	}
	ephPriv[0] &= 248
	ephPriv[31] &= 127
	ephPriv[31] |= 64
	var ephPub [32]byte
	curve25519.ScalarBaseMult(&ephPub, &ephPriv)

	msg[0] = wgMsgInitiation
	copy(msg[1:4], w.reserved[:])
	binary.LittleEndian.PutUint32(msg[4:8], senderIdx)
	copy(msg[8:40], ephPub[:])

	hash = wgHash(hash[:], ephPub[:])
	ck, _ = wgKDF2(ck[:], ephPub[:])

	// DH(e, s_peer)
	ss, derr := curve25519.X25519(ephPriv[:], w.peerPubKey[:])
	if derr != nil {
		err = derr
		return
	}
	var key [32]byte
	ck, key = wgKDF2(ck[:], ss)
	aead, aerr := chacha20poly1305.New(key[:])
	if aerr != nil {
		err = aerr
		return
	}
	var zeroNonce [12]byte
	encStatic := aead.Seal(nil, zeroNonce[:], w.pubKey[:], hash[:])
	copy(msg[40:88], encStatic)
	hash = wgHash(hash[:], encStatic)

	// DH(s, s_peer)
	ss2, derr := curve25519.X25519(w.privKey[:], w.peerPubKey[:])
	if derr != nil {
		err = derr
		return
	}
	ck, key = wgKDF2(ck[:], ss2)
	aead2, aerr := chacha20poly1305.New(key[:])
	if aerr != nil {
		err = aerr
		return
	}
	ts := wgTAI64N()
	encTS := aead2.Seal(nil, zeroNonce[:], ts[:], hash[:])
	copy(msg[88:116], encTS)
	hash = wgHash(hash[:], encTS)

	mac1Key := wgHash([]byte(wgLabelMAC1), w.peerPubKey[:])
	mac1 := wgMAC1(mac1Key[:], msg[:116])
	copy(msg[116:132], mac1[:])
	return
}

// Handshake establishes a WireGuard Noise_IKpsk2 session with opts.Server.
func (w *WireGuardOutbound) Handshake(ctx context.Context) error {
	w.mu.Lock()
	if w.established && w.sendAEAD != nil {
		w.mu.Unlock()
		return nil
	}
	w.mu.Unlock()

	addr, err := net.ResolveUDPAddr("udp", w.opts.Server)
	if err != nil {
		return err
	}
	pc, err := ListenConfig().ListenPacket(ctx, "udp", ":0")
	if err != nil {
		return err
	}
	var idxBuf [4]byte
	_, _ = rand.Read(idxBuf[:])
	senderIdx := binary.LittleEndian.Uint32(idxBuf[:])
	initMsg, ck, hash, ephPriv, err := w.BuildInitiation(senderIdx)
	if err != nil {
		_ = pc.Close()
		return err
	}
	if _, err := pc.WriteTo(initMsg[:], addr); err != nil {
		_ = pc.Close()
		return err
	}

	deadline := time.Now().Add(5 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = pc.SetReadDeadline(deadline)
	var resp [148]byte
	n, _, err := pc.ReadFrom(resp[:])
	if err != nil {
		_ = pc.Close()
		return fmt.Errorf("wireguard handshake timeout: %w", err)
	}
	if n < 92 || resp[0] != wgMsgResponse {
		_ = pc.Close()
		return fmt.Errorf("wireguard: invalid handshake response (len=%d type=%d)", n, resp[0])
	}
	recvIdx := binary.LittleEndian.Uint32(resp[4:8])
	echoIdx := binary.LittleEndian.Uint32(resp[8:12])
	if echoIdx != senderIdx {
		_ = pc.Close()
		return fmt.Errorf("wireguard: handshake receiver index mismatch (got=%d want=%d)", echoIdx, senderIdx)
	}
	// Clear handshake deadline so subsequent RecvFrom calls do not expire immediately.
	_ = pc.SetReadDeadline(time.Time{})
	var respEphPub [32]byte
	copy(respEphPub[:], resp[12:44])
	ck, _ = wgKDF2(ck[:], respEphPub[:])
	hash = wgHash(hash[:], respEphPub[:])

	ssEE, err := curve25519.X25519(ephPriv[:], respEphPub[:])
	if err != nil {
		_ = pc.Close()
		return err
	}
	ck, _ = wgKDF2(ck[:], ssEE)
	ssES, err := curve25519.X25519(w.privKey[:], respEphPub[:])
	if err != nil {
		_ = pc.Close()
		return err
	}
	ck, _ = wgKDF2(ck[:], ssES)
	var tau, key [32]byte
	ck, tau, key = wgKDF3(ck[:], w.psk[:])
	hash = wgHash(hash[:], tau[:])
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		_ = pc.Close()
		return err
	}
	var zeroNonce [12]byte
	if _, err := aead.Open(nil, zeroNonce[:], resp[44:60], hash[:]); err != nil {
		_ = pc.Close()
		return fmt.Errorf("wireguard handshake auth failed: %w", err)
	}
	sendKey, recvKey := wgKDF2(ck[:], nil)
	sendAEAD, _ := chacha20poly1305.New(sendKey[:])
	recvAEAD, _ := chacha20poly1305.New(recvKey[:])

	w.mu.Lock()
	if w.udpConn != nil {
		_ = w.udpConn.Close()
	}
	w.udpConn = pc
	w.peerAddr = addr
	w.senderIdx = senderIdx
	w.receiverIdx = recvIdx
	w.sendAEAD = sendAEAD
	w.recvAEAD = recvAEAD
	w.replayMax = 0
	w.replayBitmap = 0
	w.established = true
	w.mu.Unlock()
	return nil
}

// SealTransport encrypts a plaintext IP packet (or empty keepalive) into a WireGuard type-4 transport packet.
func (w *WireGuardOutbound) SealTransport(payload []byte) ([]byte, error) {
	w.mu.Lock()
	aead := w.sendAEAD
	recvIdx := w.receiverIdx
	res := w.reserved
	w.mu.Unlock()
	if aead == nil {
		return nil, errors.New("wireguard: session not established")
	}
	ctr := w.sendCounter.Add(1) - 1
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:12], ctr)

	// Pad to multiple of 16 bytes per WireGuard spec.
	padLen := 0
	if len(payload) > 0 && len(payload)%16 != 0 {
		padLen = 16 - (len(payload) % 16)
	}
	plain := make([]byte, len(payload)+padLen)
	copy(plain, payload)

	out := make([]byte, 16, 16+len(plain)+16)
	out[0] = wgMsgTransport
	copy(out[1:4], res[:])
	binary.LittleEndian.PutUint32(out[4:8], recvIdx)
	binary.LittleEndian.PutUint64(out[8:16], ctr)
	out = aead.Seal(out, nonce[:], plain, nil)
	return out, nil
}

// OpenTransport decrypts and anti-replay checks a WireGuard type-4 transport packet.
func (w *WireGuardOutbound) OpenTransport(pkt []byte) ([]byte, error) {
	if len(pkt) < 32 || pkt[0] != wgMsgTransport {
		return nil, errors.New("wireguard: invalid transport packet")
	}
	w.mu.Lock()
	aead := w.recvAEAD
	expectedIdx := w.senderIdx
	w.mu.Unlock()
	if aead == nil {
		return nil, errors.New("wireguard: session not established")
	}
	if recvIdx := binary.LittleEndian.Uint32(pkt[4:8]); recvIdx != expectedIdx {
		return nil, fmt.Errorf("wireguard: unexpected receiver index %d (want %d)", recvIdx, expectedIdx)
	}
	ctr := binary.LittleEndian.Uint64(pkt[8:16])
	var nonce [12]byte
	copy(nonce[4:12], pkt[8:16])
	plain, err := aead.Open(nil, nonce[:], pkt[16:], nil)
	if err != nil {
		return nil, err
	}
	w.mu.Lock()
	if w.replayBitmap == 0 && w.replayMax == 0 {
		w.replayMax = ctr
		w.replayBitmap = 1
	} else if ctr > w.replayMax {
		diff := ctr - w.replayMax
		if diff >= 64 {
			w.replayBitmap = 1
		} else {
			w.replayBitmap = (w.replayBitmap << diff) | 1
		}
		w.replayMax = ctr
	} else {
		diff := w.replayMax - ctr
		if diff >= 64 || (w.replayBitmap&(uint64(1)<<diff)) != 0 {
			w.mu.Unlock()
			return nil, fmt.Errorf("wireguard: replayed or stale counter %d", ctr)
		}
		w.replayBitmap |= uint64(1) << diff
	}
	w.mu.Unlock()
	return plain, nil
}

func (w *WireGuardOutbound) DialTCP(ctx context.Context, target string) (io.ReadWriteCloser, error) {
	if err := w.Handshake(ctx); err != nil {
		return nil, err
	}
	// Userspace tunnel transport established; direct stream framing requires server-side WG TCP forwarder or TUN peer.
	return nil, errors.New("wireguard: handshake succeeded; userspace L3 TCP dial requires peer endpoint forwarding")
}

func (w *WireGuardOutbound) OpenUDP(ctx context.Context) (inbound.UDPHandler, error) {
	if err := w.Handshake(ctx); err != nil {
		return nil, err
	}
	return &wgRawUDP{w: w}, nil
}

type wgRawUDP struct {
	w *WireGuardOutbound
}

func (u *wgRawUDP) SendTo(_ string, data []byte) error {
	pkt, err := u.w.SealTransport(data)
	if err != nil {
		return err
	}
	u.w.mu.Lock()
	pc := u.w.udpConn
	addr := u.w.peerAddr
	u.w.mu.Unlock()
	if pc == nil {
		return io.EOF
	}
	_, err = pc.WriteTo(pkt, addr)
	return err
}

func (u *wgRawUDP) RecvFrom() (string, []byte, error) {
	u.w.mu.Lock()
	pc := u.w.udpConn
	u.w.mu.Unlock()
	if pc == nil {
		return "", nil, io.EOF
	}
	buf := make([]byte, 4096)
	n, addr, err := pc.ReadFrom(buf)
	if err != nil {
		return "", nil, err
	}
	plain, err := u.w.OpenTransport(buf[:n])
	if err != nil {
		return "", nil, err
	}
	return addr.String(), plain, nil
}

func (u *wgRawUDP) Close() error { return nil }
