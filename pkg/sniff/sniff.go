package sniff

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/hkdf"
)

// Result holds the detected application protocol and target hostname.
type Result struct {
	Protocol string // "tls", "http", "quic", or ""
	Host     string
}

// PeekConn replays peeked bytes before delegating reads to the underlying connection.
type PeekConn struct {
	io.ReadWriteCloser
	buf []byte
}

// NewPeekConn wraps c so subsequent Reads return peeked bytes first.
func NewPeekConn(c io.ReadWriteCloser, peeked []byte) io.ReadWriteCloser {
	if len(peeked) == 0 {
		return c
	}
	cp := make([]byte, len(peeked))
	copy(cp, peeked)
	return &PeekConn{ReadWriteCloser: c, buf: cp}
}

func (p *PeekConn) Read(b []byte) (int, error) {
	if len(p.buf) > 0 {
		n := copy(b, p.buf)
		p.buf = p.buf[n:]
		return n, nil
	}
	return p.ReadWriteCloser.Read(b)
}

// SniffTCP inspects the initial bytes of a TCP stream for TLS SNI or HTTP Host.
func SniffTCP(peek []byte) Result {
	if len(peek) == 0 {
		return Result{}
	}
	if host := SniffTLSClientHello(peek); host != "" {
		return Result{Protocol: "tls", Host: host}
	}
	if host := SniffHTTPHost(peek); host != "" {
		return Result{Protocol: "http", Host: host}
	}
	return Result{}
}

// maxTLSHandshakePeek bounds multi-record PQ ClientHello reassembly (e.g. X25519MLKEM768).
const maxTLSHandshakePeek = 16 * 1024

// reassembleTLSRecords concatenates payloads of contiguous TLS Handshake records (0x16 0x03 ...).
func reassembleTLSRecords(b []byte) (hs []byte, complete bool, wantBytes int) {
	if len(b) < 5 || b[0] != 0x16 || b[1] != 0x03 {
		return nil, false, 0
	}
	pos := 0
	var out []byte
	for pos+5 <= len(b) && b[pos] == 0x16 && b[pos+1] == 0x03 {
		recLen := int(binary.BigEndian.Uint16(b[pos+3 : pos+5]))
		if recLen <= 0 || recLen > maxTLSHandshakePeek {
			return out, false, 0
		}
		if pos+5+recLen > len(b) {
			need := pos + 5 + recLen
			if need > maxTLSHandshakePeek {
				need = maxTLSHandshakePeek
			}
			out = append(out, b[pos+5:]...)
			return out, false, need
		}
		out = append(out, b[pos+5:pos+5+recLen]...)
		pos += 5 + recLen
		if len(out) >= 4 && out[0] == 0x01 {
			hsLen := int(out[1])<<16 | int(out[2])<<8 | int(out[3])
			totalHS := 4 + hsLen
			if totalHS > maxTLSHandshakePeek {
				return out, false, 0
			}
			if len(out) >= totalHS {
				return out[:totalHS], true, pos
			}
		}
	}
	if len(out) >= 4 && out[0] == 0x01 {
		hsLen := int(out[1])<<16 | int(out[2])<<8 | int(out[3])
		totalHS := 4 + hsLen
		if totalHS <= maxTLSHandshakePeek && len(out) < totalHS {
			remaining := totalHS - len(out)
			need := pos + 5 + remaining
			if need > maxTLSHandshakePeek {
				need = maxTLSHandshakePeek
			}
			return out, false, need
		}
	}
	return out, false, 0
}

// NeedsMoreTLSBytes reports whether b looks like an incomplete TLS ClientHello
// (for example, a ~1700-byte X25519MLKEM768 ClientHello split across TCP segments
// or multiple TLS Handshake records).
func NeedsMoreTLSBytes(b []byte) (want int, need bool) {
	if len(b) == 0 || b[0] != 0x16 {
		return 0, false
	}
	if len(b) < 9 {
		return 9, true
	}
	if b[1] != 0x03 {
		return 0, false
	}
	_, complete, wantBytes := reassembleTLSRecords(b)
	if complete || wantBytes <= len(b) {
		return 0, false
	}
	return wantBytes, true
}

// ReadPeekTLS reads an initial peek chunk and continues accumulating bytes when
// a TLS ClientHello spans multiple TCP segments or TLS Handshake records (up to maxBytes).
func ReadPeekTLS(readChunk func(time.Duration) ([]byte, error), timeout time.Duration, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = maxTLSHandshakePeek
	}
	if timeout <= 0 {
		timeout = 400 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	var buf []byte
	for len(buf) < maxBytes {
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		chunk, err := readChunk(rem)
		if len(chunk) > 0 {
			buf = append(buf, chunk...)
		}
		if len(buf) == 0 {
			return nil, err
		}
		if sr := SniffTCP(buf); sr.Host != "" {
			return buf, nil
		}
		if _, need := NeedsMoreTLSBytes(buf); !need {
			return buf, nil
		}
		if err != nil {
			return buf, nil
		}
	}
	return buf, nil
}

// SniffTLSClientHello extracts the SNI hostname from one or more contiguous TLS
// Handshake records containing a ClientHello (including large PQ X25519MLKEM768).
func SniffTLSClientHello(b []byte) string {
	// TLS record header: type(1)=0x16, version(2)=0x03xx, length(2)
	if len(b) < 9 || b[0] != 0x16 || b[1] != 0x03 {
		return ""
	}
	hs, _, _ := reassembleTLSRecords(b)
	if len(hs) == 0 {
		return ""
	}
	return parseClientHelloHandshake(hs)
}

// parseClientHelloHandshake parses a raw TLS Handshake message (starting with msg_type=0x01)
// and extracts the SNI server_name extension (0x0000).
// Used by both TCP TLS record sniffing and QUIC Initial CRYPTO frame sniffing.
func parseClientHelloHandshake(hs []byte) string {
	// Handshake header: msg_type(1)=0x01, length(3)
	if len(hs) < 4 || hs[0] != 0x01 {
		return ""
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	pos := 4
	end := pos + hsLen
	if end > len(hs) {
		end = len(hs)
	}
	// legacy_version(2) + random(32)
	if pos+34 > end {
		return ""
	}
	pos += 34

	// legacy_session_id
	if pos+1 > end {
		return ""
	}
	sidLen := int(hs[pos])
	pos++
	if pos+sidLen > end {
		return ""
	}
	pos += sidLen

	// cipher_suites
	if pos+2 > end {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	if pos+csLen > end {
		return ""
	}
	pos += csLen

	// legacy_compression_methods
	if pos+1 > end {
		return ""
	}
	compLen := int(hs[pos])
	pos++
	if pos+compLen > end {
		return ""
	}
	pos += compLen

	// extensions
	if pos+2 > end {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > end {
		extEnd = end
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return ""
		}
		if extType == 0x0000 { // server_name
			if extLen < 2 {
				return ""
			}
			listLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
			sPos := pos + 2
			sEnd := sPos + listLen
			if sEnd > pos+extLen {
				sEnd = pos + extLen
			}
			for sPos+3 <= sEnd {
				nameType := hs[sPos]
				nameLen := int(binary.BigEndian.Uint16(hs[sPos+1 : sPos+3]))
				sPos += 3
				if sPos+nameLen > sEnd {
					return ""
				}
				if nameType == 0x00 && nameLen > 0 {
					host := strings.ToLower(strings.TrimSpace(string(hs[sPos : sPos+nameLen])))
					return sanitizeHost(host)
				}
				sPos += nameLen
			}
			return ""
		}
		pos += extLen
	}
	return ""
}

var httpMethods = [][]byte{
	[]byte("GET "),
	[]byte("POST "),
	[]byte("PUT "),
	[]byte("DELETE "),
	[]byte("HEAD "),
	[]byte("OPTIONS "),
	[]byte("PATCH "),
	[]byte("CONNECT "),
}

// SniffHTTPHost extracts the Host header from an HTTP/1.x request.
func SniffHTTPHost(b []byte) string {
	matched := false
	for _, m := range httpMethods {
		if bytes.HasPrefix(b, m) {
			matched = true
			break
		}
	}
	if !matched {
		return ""
	}
	// Limit scan to first 4 KiB
	if len(b) > 4096 {
		b = b[:4096]
	}
	// Walk lines after request line
	lines := bytes.Split(b, []byte("\n"))
	for i := 1; i < len(lines); i++ {
		line := bytes.TrimRight(lines[i], "\r")
		if len(line) == 0 {
			break // end of headers
		}
		if len(line) >= 5 && (line[0] == 'H' || line[0] == 'h') &&
			(line[1] == 'O' || line[1] == 'o') &&
			(line[2] == 'S' || line[2] == 's') &&
			(line[3] == 'T' || line[3] == 't') &&
			line[4] == ':' {
			val := strings.TrimSpace(string(line[5:]))
			if h, _, err := net.SplitHostPort(val); err == nil {
				val = h
			}
			return sanitizeHost(strings.ToLower(val))
		}
	}
	return ""
}

func sanitizeHost(h string) string {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 255 {
		return ""
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == ':' || c == '[' || c == ']' {
			continue
		}
		return ""
	}
	return h
}

// RFC 9001 Section 5.2 Initial Salt for QUIC v1.
var quicV1InitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

// SniffQUICInitial decrypts a QUIC v1 Initial packet and extracts the TLS ClientHello SNI.
func SniffQUICInitial(pkt []byte) string {
	// Long header (0x80) | fixed bit (0x40) | packet type Initial (0x00)
	if len(pkt) < 32 || (pkt[0]&0xF0) != 0xC0 {
		return ""
	}
	version := binary.BigEndian.Uint32(pkt[1:5])
	if version != 0x00000001 { // QUIC v1
		return ""
	}
	pos := 5
	dcidLen := int(pkt[pos])
	pos++
	if dcidLen > 20 || pos+dcidLen+1 > len(pkt) {
		return ""
	}
	dcid := pkt[pos : pos+dcidLen]
	pos += dcidLen

	scidLen := int(pkt[pos])
	pos++
	if scidLen > 20 || pos+scidLen > len(pkt) {
		return ""
	}
	pos += scidLen

	tokenLen, n := readQUICVarint(pkt[pos:])
	if n == 0 || tokenLen > uint64(len(pkt)-pos-n) {
		return ""
	}
	pos += n + int(tokenLen)

	pktLen, n := readQUICVarint(pkt[pos:])
	if n == 0 {
		return ""
	}
	pos += n
	pnOffset := pos
	if pktLen < 20 || uint64(len(pkt)-pnOffset) < pktLen {
		return ""
	}
	sampleOffset := pnOffset + 4
	if sampleOffset+16 > len(pkt) {
		return ""
	}

	// Derive initial client keys (RFC 9001 Section 5.2).
	initialSecret := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
	clientSecret, err := hkdfExpandLabel(initialSecret, "client in", 32)
	if err != nil {
		return ""
	}
	key, err := hkdfExpandLabel(clientSecret, "quic key", 16)
	if err != nil {
		return ""
	}
	iv, err := hkdfExpandLabel(clientSecret, "quic iv", 12)
	if err != nil {
		return ""
	}
	hpKey, err := hkdfExpandLabel(clientSecret, "quic hp", 16)
	if err != nil {
		return ""
	}

	hpBlock, err := aes.NewCipher(hpKey)
	if err != nil {
		return ""
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[sampleOffset:sampleOffset+16])

	// Unmask first byte and determine packet number length.
	firstByte := pkt[0] ^ (mask[0] & 0x0F)
	pnLen := int(firstByte&0x03) + 1
	if pnOffset+pnLen+16 > pnOffset+int(pktLen) {
		return ""
	}

	header := make([]byte, pnOffset+pnLen)
	copy(header, pkt[:pnOffset+pnLen])
	header[0] = firstByte
	var pn uint64
	for i := 0; i < pnLen; i++ {
		header[pnOffset+i] ^= mask[1+i]
		pn = (pn << 8) | uint64(header[pnOffset+i])
	}

	// Construct nonce = iv XOR packet_number (big-endian right-aligned).
	nonce := make([]byte, 12)
	copy(nonce, iv)
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> uint(8*i))
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return ""
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return ""
	}
	ciphertext := pkt[pnOffset+pnLen : pnOffset+int(pktLen)]
	plaintext, err := aead.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return ""
	}

	// Reassemble CRYPTO frames (type 0x06).
	type cryptoFrag struct {
		offset uint64
		data   []byte
	}
	var frags []cryptoFrag
	var maxEnd uint64
	fp := 0
	for fp < len(plaintext) {
		ftype := plaintext[fp]
		fp++
		switch ftype {
		case 0x00, 0x01: // PADDING, PING
			continue
		case 0x06: // CRYPTO
			off, n1 := readQUICVarint(plaintext[fp:])
			if n1 == 0 {
				goto doneFrames
			}
			fp += n1
			flen, n2 := readQUICVarint(plaintext[fp:])
			if n2 == 0 || flen > uint64(len(plaintext)-fp-n2) {
				goto doneFrames
			}
			fp += n2
			data := plaintext[fp : fp+int(flen)]
			fp += int(flen)
			if end := off + flen; end > maxEnd && end <= 65536 {
				maxEnd = end
				frags = append(frags, cryptoFrag{offset: off, data: data})
			}
		case 0x02, 0x03: // ACK (not expected in client Initial, bail cleanly)
			goto doneFrames
		default:
			goto doneFrames
		}
	}
doneFrames:
	if len(frags) == 0 || maxEnd == 0 {
		return ""
	}
	assembled := make([]byte, maxEnd)
	for _, f := range frags {
		if f.offset+uint64(len(f.data)) <= uint64(len(assembled)) {
			copy(assembled[f.offset:], f.data)
		}
	}
	return parseClientHelloHandshake(assembled)
}

func hkdfExpandLabel(secret []byte, label string, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 4+len(fullLabel))
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0) // empty context
	r := hkdf.Expand(sha256.New, secret, info)
	out := make([]byte, length)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

func readQUICVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	prefix := b[0] >> 6
	length := 1 << prefix
	if len(b) < length {
		return 0, 0
	}
	v := uint64(b[0] & 0x3F)
	for i := 1; i < length; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, length
}
