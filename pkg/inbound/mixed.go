package inbound

import (
	"bufio"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrForbidden indicates that a connection was explicitly rejected by policy
// (e.g. Agent Sandbox private-IP/allowlist/rate-limit rules). MixedServer maps
// this to HTTP 403 Forbidden and SOCKS5 reply 0x02 (not allowed by ruleset).
var ErrForbidden = errors.New("connection denied by policy")

// DialTCPFunc opens a TCP connection to targetAddr ("host:port").
type DialTCPFunc func(targetAddr string) (io.ReadWriteCloser, error)

// UDPHandler bridges a SOCKS5 UDP ASSOCIATE session.
type UDPHandler interface {
	SendTo(addr string, data []byte) error
	RecvFrom() (addr string, data []byte, err error)
	Close() error
}

// OpenUDPFunc opens a Full-Cone UDP association.
type OpenUDPFunc func() (UDPHandler, error)

// MITMInterceptor handles selective HTTPS/HTTP TLS termination, rewrite rules, and capture.
type MITMInterceptor interface {
	ShouldIntercept(host string) bool
	HandleHTTPS(clientConn net.Conn, targetAddr string, dialUpstream func(target string) (io.ReadWriteCloser, error)) error
	HandleHTTP(clientConn net.Conn, firstReq *http.Request, br *bufio.Reader, dialUpstream func(target string) (io.ReadWriteCloser, error)) error
}

// MixedServer serves SOCKS5 (CONNECT + UDP ASSOCIATE) and HTTP (CONNECT + plain HTTP)
// on a single listening TCP address, with optional username/password auth and TLS termination.
type MixedServer struct {
	addr    string
	dialTCP DialTCPFunc
	openUDP OpenUDPFunc
	mitm    MITMInterceptor
	users   map[string]string
	tlsCfg  *tls.Config
	ln      net.Listener
	mu      sync.Mutex
	closed  bool
}

func NewMixedServer(addr string, dialTCP DialTCPFunc, openUDP OpenUDPFunc) *MixedServer {
	return &MixedServer{addr: addr, dialTCP: dialTCP, openUDP: openUDP}
}

// SetUsers enables HTTP Basic (407) and SOCKS5 RFC 1929 authentication.
func (s *MixedServer) SetUsers(users map[string]string) {
	s.mu.Lock()
	s.users = users
	s.mu.Unlock()
}

// SetTLS enables TLS termination on this inbound (e.g. for encrypted HTTPS proxy).
func (s *MixedServer) SetTLS(cfg *tls.Config) {
	s.mu.Lock()
	s.tlsCfg = cfg
	s.mu.Unlock()
}

func (s *MixedServer) checkUserPass(user, pass string) bool {
	s.mu.Lock()
	u := s.users
	s.mu.Unlock()
	if len(u) == 0 {
		return true
	}
	want, ok := u[user]
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(want), []byte(pass)) == 1
}

func (s *MixedServer) hasAuth() bool {
	s.mu.Lock()
	n := len(s.users)
	s.mu.Unlock()
	return n > 0
}

// SetMITM attaches an optional MITM & Rewrite interceptor to this mixed inbound.
func (s *MixedServer) SetMITM(m MITMInterceptor) {
	s.mu.Lock()
	s.mitm = m
	s.mu.Unlock()
}

func (s *MixedServer) Listen() (string, error) {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	tc := s.tlsCfg
	if tc != nil {
		ln = tls.NewListener(ln, tc)
	}
	s.ln = ln
	s.mu.Unlock()
	go s.serve(ln)
	return ln.Addr().String(), nil
}

func (s *MixedServer) Close() error {
	s.mu.Lock()
	s.closed = true
	ln := s.ln
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (s *MixedServer) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			done := s.closed
			s.mu.Unlock()
			if done {
				return
			}
			continue
		}
		go s.handleConn(c)
	}
}

func (s *MixedServer) handleConn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		s.handleSOCKS5(c, br)
		return
	}
	s.handleHTTP(c, br)
}

func (s *MixedServer) handleSOCKS5(c net.Conn, br *bufio.Reader) {
	var verN [2]byte
	if _, err := io.ReadFull(br, verN[:]); err != nil {
		return
	}
	methods := make([]byte, verN[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if s.hasAuth() {
		// Require RFC 1929 username/password auth (0x02).
		hasUserPass := false
		for _, m := range methods {
			if m == 0x02 {
				hasUserPass = true
				break
			}
		}
		if !hasUserPass {
			_, _ = c.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		var aver [2]byte
		if _, err := io.ReadFull(br, aver[:]); err != nil {
			return
		}
		uBuf := make([]byte, aver[1])
		if _, err := io.ReadFull(br, uBuf); err != nil {
			return
		}
		var pLen [1]byte
		if _, err := io.ReadFull(br, pLen[:]); err != nil {
			return
		}
		pBuf := make([]byte, pLen[0])
		if _, err := io.ReadFull(br, pBuf); err != nil {
			return
		}
		if !s.checkUserPass(string(uBuf), string(pBuf)) {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else {
		// No authentication required (0x00)
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != 0x05 {
		return
	}
	cmd := reqHdr[1]
	target, err := readSocks5Addr(br, reqHdr[3])
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	switch cmd {
	case 0x01: // CONNECT
		up, err := s.dialTCP(target)
		if err != nil {
			rep := byte(0x05) // connection refused
			if errors.Is(err, ErrForbidden) {
				rep = 0x02 // connection not allowed by ruleset (RFC 1928 §6)
			}
			_, _ = c.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer up.Close()
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		relay(c, br, up)

	case 0x03: // UDP ASSOCIATE
		if s.openUDP == nil {
			_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer udpConn.Close()
		uh, err := s.openUDP()
		if err != nil {
			_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer uh.Close()

		localUDP := udpConn.LocalAddr().(*net.UDPAddr)
		reply := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(reply[8:10], uint16(localUDP.Port))
		if _, err := c.Write(reply); err != nil {
			return
		}

		var clientAddrMu sync.Mutex
		var clientUDPAddr *net.UDPAddr
		stopCh := make(chan struct{})
		defer close(stopCh)

		// Upstream -> Client UDP
		go func() {
			for {
				addr, data, err := uh.RecvFrom()
				if err != nil {
					return
				}
				clientAddrMu.Lock()
				dst := clientUDPAddr
				clientAddrMu.Unlock()
				if dst == nil {
					continue
				}
				pkt, err := encodeSocks5UDP(addr, data)
				if err != nil {
					continue
				}
				_, _ = udpConn.WriteTo(pkt, dst)
			}
		}()

		// Client UDP -> Upstream
		go func() {
			buf := make([]byte, 65535)
			for {
				n, rAddr, err := udpConn.ReadFrom(buf)
				if err != nil {
					return
				}
				if ua, ok := rAddr.(*net.UDPAddr); ok {
					clientAddrMu.Lock()
					clientUDPAddr = ua
					clientAddrMu.Unlock()
				}
				dstAddr, payload, err := decodeSocks5UDP(buf[:n])
				if err != nil {
					continue
				}
				_ = uh.SendTo(dstAddr, payload)
			}
		}()

		// Hold TCP control channel until client disconnects.
		_, _ = io.Copy(io.Discard, br)

	default:
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

func (s *MixedServer) handleHTTP(c net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if s.hasAuth() {
		ok := false
		auth := req.Header.Get("Proxy-Authorization")
		if strings.HasPrefix(strings.ToLower(auth), "basic ") {
			if dec, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(auth[6:])); derr == nil {
				if idx := strings.IndexByte(string(dec), ':'); idx >= 0 {
					ok = s.checkUserPass(string(dec[:idx]), string(dec[idx+1:]))
				}
			}
		}
		if !ok {
			_, _ = c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Kwik\"\r\nContent-Length: 0\r\n\r\n"))
			return
		}
		req.Header.Del("Proxy-Authorization")
	}
	target := req.Host
	if !strings.Contains(target, ":") {
		if req.Method == http.MethodConnect {
			target += ":443"
		} else {
			target += ":80"
		}
	}
	s.mu.Lock()
	mitm := s.mitm
	s.mu.Unlock()
	if mitm != nil && mitm.ShouldIntercept(target) {
		if req.Method == http.MethodConnect {
			_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			_ = mitm.HandleHTTPS(c, target, s.dialTCP)
			return
		}
		_ = mitm.HandleHTTP(c, req, br, s.dialTCP)
		return
	}

	up, err := s.dialTCP(target)
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			_, _ = c.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"))
			return
		}
		_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"))
		return
	}
	defer up.Close()

	if req.Method == http.MethodConnect {
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		relay(c, br, up)
		return
	}

	// Plain HTTP proxy: rewrite absolute URI to origin-form and forward.
	req.RequestURI = ""
	req.URL.Scheme = ""
	req.URL.Host = ""
	_ = req.Write(up)
	relay(c, br, up)
}

func relay(c net.Conn, br *bufio.Reader, up io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, br)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_ = up.Close()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(c, up)
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	}()
	wg.Wait()
}

func readSocks5Addr(r io.Reader, atyp byte) (string, error) {
	var host string
	switch atyp {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(r, ln[:]); err != nil {
			return "", err
		}
		d := make([]byte, ln[0])
		if _, err := io.ReadFull(r, d); err != nil {
			return "", err
		}
		host = string(d)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", fmt.Errorf("unsupported SOCKS5 atyp: %d", atyp)
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p[:])))), nil
}

func decodeSocks5UDP(pkt []byte) (string, []byte, error) {
	if len(pkt) < 7 || pkt[2] != 0x00 {
		return "", nil, errors.New("invalid socks5 udp packet")
	}
	atyp := pkt[3]
	var host string
	var pos int
	switch atyp {
	case 0x01:
		if len(pkt) < 10 {
			return "", nil, errors.New("truncated ipv4")
		}
		host = net.IP(pkt[4:8]).String()
		pos = 8
	case 0x03:
		dLen := int(pkt[4])
		if len(pkt) < 5+dLen+2 {
			return "", nil, errors.New("truncated domain")
		}
		host = string(pkt[5 : 5+dLen])
		pos = 5 + dLen
	case 0x04:
		if len(pkt) < 22 {
			return "", nil, errors.New("truncated ipv6")
		}
		host = net.IP(pkt[4:20]).String()
		pos = 20
	default:
		return "", nil, errors.New("unsupported udp atyp")
	}
	port := binary.BigEndian.Uint16(pkt[pos : pos+2])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), pkt[pos+2:], nil
}

func encodeSocks5UDP(addr string, payload []byte) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	var hdr []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			hdr = make([]byte, 10)
			hdr[3] = 0x01
			copy(hdr[4:8], ip4)
			binary.BigEndian.PutUint16(hdr[8:10], uint16(port))
		} else {
			hdr = make([]byte, 22)
			hdr[3] = 0x04
			copy(hdr[4:20], ip.To16())
			binary.BigEndian.PutUint16(hdr[20:22], uint16(port))
		}
	} else {
		hdr = make([]byte, 5+len(host)+2)
		hdr[3] = 0x03
		hdr[4] = byte(len(host))
		copy(hdr[5:5+len(host)], host)
		binary.BigEndian.PutUint16(hdr[5+len(host):], uint16(port))
	}
	out := make([]byte, len(hdr)+len(payload))
	copy(out, hdr)
	copy(out[len(hdr):], payload)
	return out, nil
}
