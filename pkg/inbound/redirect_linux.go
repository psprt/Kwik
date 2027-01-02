//go:build linux

package inbound

import (
	"fmt"
	"io"
	"net"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	soOriginalDst     = 80 // SOL_IP
	ip6tSoOriginalDst = 80 // SOL_IPV6
)

// RedirectServer accepts Linux netfilter REDIRECT TCP connections and recovers
// the original destination via SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST.
type RedirectServer struct {
	addr    string
	dialTCP func(target string) (io.ReadWriteCloser, error)
	sniff   bool
	ln      net.Listener
	mu      sync.Mutex
	closed  bool
	wg      sync.WaitGroup
}

// SetSniff enables HTTP Host / TLS SNI peeking before routing decisions.
func (s *RedirectServer) SetSniff(enabled bool) { s.sniff = enabled }

// NewRedirectServer constructs a Linux TCP REDIRECT inbound listener.
func NewRedirectServer(addr string, dialTCP func(target string) (io.ReadWriteCloser, error)) *RedirectServer {
	return &RedirectServer{
		addr:    addr,
		dialTCP: dialTCP,
	}
}

// Listen binds the TCP REDIRECT socket and starts accepting connections.
func (s *RedirectServer) Listen() (string, error) {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return "", fmt.Errorf("redirect listen %s: %w", s.addr, err)
	}
	s.ln = ln
	s.wg.Add(1)
	go s.acceptLoop()
	return ln.Addr().String(), nil
}

func (s *RedirectServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

func (s *RedirectServer) handleConn(c net.Conn) {
	target, err := origDstTCP(c)
	if err != nil {
		_ = c.Close()
		return
	}
	clientRW, sniffedTarget := sniffTransparentTCP(c, target, s.sniff)
	remote, err := s.dialTCP(sniffedTarget)
	if err != nil {
		_ = c.Close()
		return
	}
	RelayBidirectional(clientRW, remote)
}

func origDstTCP(c net.Conn) (string, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return "", fmt.Errorf("redirect conn is not *net.TCPConn")
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return "", err
	}
	var (
		target string
		gErr   error
	)
	err = rc.Control(func(fd uintptr) {
		// Use unix.GetsockoptIPv6MTUInfo because x/sys/unix routes it portably
		// across ALL Linux architectures including 386 (socketcall) and mips/mipsle.
		if info, e := unix.GetsockoptIPv6MTUInfo(int(fd), unix.SOL_IP, soOriginalDst); e == nil && info != nil {
			if t, pe := ParseOrigDstTarget(structBytes(&info.Addr)); pe == nil {
				target = t
				return
			}
		}
		if info, e := unix.GetsockoptIPv6MTUInfo(int(fd), unix.SOL_IPV6, ip6tSoOriginalDst); e == nil && info != nil {
			if t, pe := ParseOrigDstTarget(structBytes(&info.Addr)); pe == nil {
				target = t
				return
			}
		} else {
			gErr = e
		}
	})
	if err != nil {
		return "", err
	}
	if target == "" {
		if gErr != nil {
			return "", fmt.Errorf("SO_ORIGINAL_DST failed: %w", gErr)
		}
		return "", fmt.Errorf("SO_ORIGINAL_DST returned empty target")
	}
	return target, nil
}

// Close shuts down the listener and waits for active handlers to exit.
func (s *RedirectServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	s.mu.Unlock()
	var err error
	if ln != nil {
		err = ln.Close()
	}
	s.wg.Wait()
	return err
}
