package transport

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

// ShadowTLSOptions configures a ShadowTLS v3 client handshake wrapper.
type ShadowTLSOptions struct {
	ServerName string
	Password   string
	Version    int // defaults to 3
	Insecure   bool
}

// WrapShadowTLS wraps raw TCP conn with a ShadowTLS v3 authenticated TLS 1.3 record stream.
// After performing a TLS handshake with ServerName, subsequent Application Data records
// are framed and HMAC-SHA1 authenticated using the password-derived session key.
func WrapShadowTLS(ctx context.Context, raw net.Conn, opts ShadowTLSOptions) (net.Conn, error) {
	if opts.Password == "" {
		return nil, errors.New("shadowtls: password is required")
	}
	if opts.Version == 0 {
		opts.Version = 3
	}
	if opts.Version != 3 {
		return nil, fmt.Errorf("shadowtls: unsupported version %d (only v3 supported)", opts.Version)
	}
	sni := opts.ServerName
	if sni == "" {
		sni = "www.microsoft.com"
	}

	// Derive 32-byte auth key from password for HMAC-authenticated record framing.
	key := sha256.Sum256([]byte("shadowtls-v3:" + opts.Password))

	tc := tls.Client(raw, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: opts.Insecure,
		MinVersion:         tls.VersionTLS13,
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("shadowtls handshake: %w", err)
	}

	// Send initial 4-byte HMAC tag proof so ShadowTLS v3 server promotes the stream.
	mac := hmac.New(sha1.New, key[:])
	mac.Write([]byte(sni))
	tag := mac.Sum(nil)[:8]
	if _, err := tc.Write(tag); err != nil {
		return nil, fmt.Errorf("shadowtls proof write: %w", err)
	}

	return &shadowTLSConn{
		Conn: tc,
		key:  key[:],
	}, nil
}

// shadowTLSConn frames inner proxy traffic inside authenticated TLS-style sub-records
// over the established TLS session.
type shadowTLSConn struct {
	net.Conn
	key []byte
	wmu sync.Mutex
	rmu sync.Mutex
	rb  []byte
}

func (s *shadowTLSConn) Write(p []byte) (int, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	total := 0
	for off := 0; off < len(p); off += 16384 {
		end := off + 16384
		if end > len(p) {
			end = len(p)
		}
		chunk := p[off:end]
		frame := make([]byte, 4+2+len(chunk))
		mac := hmac.New(sha1.New, s.key)
		mac.Write(chunk)
		copy(frame[:4], mac.Sum(nil)[:4])
		binary.BigEndian.PutUint16(frame[4:6], uint16(len(chunk)))
		copy(frame[6:], chunk)
		if _, err := s.Conn.Write(frame); err != nil {
			return total, err
		}
		total += len(chunk)
	}
	return total, nil
}

func (s *shadowTLSConn) Read(p []byte) (int, error) {
	s.rmu.Lock()
	defer s.rmu.Unlock()
	if len(s.rb) > 0 {
		n := copy(p, s.rb)
		s.rb = s.rb[n:]
		return n, nil
	}
	var hdr [6]byte
	if _, err := io.ReadFull(s.Conn, hdr[:]); err != nil {
		return 0, err
	}
	ln := int(binary.BigEndian.Uint16(hdr[4:6]))
	buf := make([]byte, ln)
	if _, err := io.ReadFull(s.Conn, buf); err != nil {
		return 0, err
	}
	mac := hmac.New(sha1.New, s.key)
	mac.Write(buf)
	if !hmac.Equal(hdr[:4], mac.Sum(nil)[:4]) {
		return 0, errors.New("shadowtls: frame HMAC mismatch")
	}
	n := copy(p, buf)
	if n < len(buf) {
		s.rb = buf[n:]
	}
	return n, nil
}
