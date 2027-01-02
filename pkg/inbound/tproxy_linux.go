//go:build linux

package inbound

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	tproxyBufSize = 4 << 20 // 4 MiB socket buffers for gigabit+ bursts
)

// TProxyServer accepts Linux IP_TRANSPARENT TCP and/or UDP traffic while preserving
// the original destination address and port without NAT rewriting.
type TProxyServer struct {
	addr    string
	network string // "tcp", "udp", or "both"
	dialTCP func(target string) (io.ReadWriteCloser, error)
	openUDP func() (UDPHandler, error)
	sniff   bool

	ln       net.Listener
	udpConn  *net.UDPConn
	mu       sync.Mutex
	closed   bool
	wg       sync.WaitGroup
	sessions map[string]*tproxyUDPSession
}

type tproxyUDPSession struct {
	handler UDPHandler
	client  netip.AddrPort
	last    time.Time
}

// SetSniff enables HTTP Host / TLS SNI peeking before routing decisions.
func (s *TProxyServer) SetSniff(enabled bool) { s.sniff = enabled }

// NewTProxyServer constructs a Linux TPROXY inbound server.
func NewTProxyServer(addr, network string, dialTCP func(target string) (io.ReadWriteCloser, error), openUDP func() (UDPHandler, error)) *TProxyServer {
	n := strings.ToLower(strings.TrimSpace(network))
	if n == "" {
		n = "both"
	}
	return &TProxyServer{
		addr:     addr,
		network:  n,
		dialTCP:  dialTCP,
		openUDP:  openUDP,
		sessions: make(map[string]*tproxyUDPSession),
	}
}

func tproxyControl(isUDP bool) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var optErr error
		err := c.Control(func(fd uintptr) {
			if e := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); e != nil {
				optErr = e
				return
			}
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, tproxyBufSize)
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, tproxyBufSize)
			if strings.HasSuffix(network, "6") || strings.Contains(address, "[") {
				if e := unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1); e != nil {
					// Fall back to IPv4 socket option on dual-stack/v4-mapped sockets
					_ = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
				}
				if isUDP {
					_ = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, 1)
					_ = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1)
				}
			} else {
				if e := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); e != nil {
					optErr = e
					return
				}
				if isUDP {
					if e := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1); e != nil {
						optErr = e
						return
					}
				}
			}
		})
		if err != nil {
			return err
		}
		return optErr
	}
}

// Listen binds the configured TCP and/or UDP TPROXY sockets.
func (s *TProxyServer) Listen() (string, error) {
	var bound string
	if s.network == "tcp" || s.network == "both" {
		lc := net.ListenConfig{Control: tproxyControl(false)}
		ln, err := lc.Listen(context.Background(), "tcp", s.addr)
		if err != nil {
			return "", fmt.Errorf("tproxy tcp listen %s: %w", s.addr, err)
		}
		s.ln = ln
		bound = ln.Addr().String()
		s.wg.Add(1)
		go s.acceptLoop()
	}
	if s.network == "udp" || s.network == "both" {
		lc := net.ListenConfig{Control: tproxyControl(true)}
		pc, err := lc.ListenPacket(context.Background(), "udp", s.addr)
		if err != nil {
			_ = s.Close()
			return "", fmt.Errorf("tproxy udp listen %s: %w", s.addr, err)
		}
		uc := pc.(*net.UDPConn)
		s.udpConn = uc
		if bound == "" {
			bound = uc.LocalAddr().String()
		}
		s.wg.Add(1)
		go s.udpLoop(uc)
	}
	return bound, nil
}

func (s *TProxyServer) acceptLoop() {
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
			// With IP_TRANSPARENT, LocalAddr() IS the original destination!
			target := c.LocalAddr().String()
			clientRW, sniffedTarget := sniffTransparentTCP(c, target, s.sniff)
			remote, err := s.dialTCP(sniffedTarget)
			if err != nil {
				_ = c.Close()
				return
			}
			RelayBidirectional(clientRW, remote)
		}(conn)
	}
}

func extractOrigDstOOB(oob []byte) (netip.AddrPort, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for _, m := range msgs {
		if (m.Header.Level == unix.SOL_IP && m.Header.Type == unix.IP_ORIGDSTADDR) ||
			(m.Header.Level == unix.SOL_IPV6 && m.Header.Type == unix.IPV6_ORIGDSTADDR) {
			return ParseOrigDstSockaddr(m.Data)
		}
	}
	return netip.AddrPort{}, fmt.Errorf("no IP_ORIGDSTADDR in oob")
}

func (s *TProxyServer) udpLoop(uc *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	oob := make([]byte, 128)
	for {
		n, oobn, _, clientAddr, err := uc.ReadMsgUDPAddrPort(buf, oob)
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			continue
		}
		if s.openUDP == nil || n <= 0 {
			continue
		}
		origDst, err := extractOrigDstOOB(oob[:oobn])
		if err != nil {
			continue
		}
		payload := make([]byte, n)
		copy(payload, buf[:n])
		key := clientAddr.String()
		s.mu.Lock()
		sess, ok := s.sessions[key]
		if !ok {
			h, herr := s.openUDP()
			if herr != nil {
				s.mu.Unlock()
				continue
			}
			sess = &tproxyUDPSession{handler: h, client: clientAddr, last: time.Now()}
			s.sessions[key] = sess
			s.wg.Add(1)
			go s.udpReplyLoop(key, sess)
		} else {
			sess.last = time.Now()
		}
		s.mu.Unlock()
		_ = sess.handler.SendTo(origDst.String(), payload)
	}
}

func (s *TProxyServer) udpReplyLoop(key string, sess *tproxyUDPSession) {
	defer s.wg.Done()
	defer func() {
		_ = sess.handler.Close()
		s.mu.Lock()
		delete(s.sessions, key)
		s.mu.Unlock()
	}()
	for {
		srcStr, data, err := sess.handler.RecvFrom()
		if err != nil {
			return
		}
		srcAP, err := netip.ParseAddrPort(srcStr)
		if err != nil {
			continue
		}
		_ = sendTransparentUDP(srcAP, sess.client, data)
	}
}

func sendTransparentUDP(src, dst netip.AddrPort, payload []byte) error {
	network := "udp4"
	if src.Addr().Is6() || dst.Addr().Is6() {
		network = "udp6"
	}
	lc := net.ListenConfig{Control: tproxyControl(false)}
	pc, err := lc.ListenPacket(context.Background(), network, src.String())
	if err != nil {
		return err
	}
	defer pc.Close()
	uc := pc.(*net.UDPConn)
	_, err = uc.WriteToUDPAddrPort(payload, dst)
	return err
}

// Close shuts down the TPROXY listeners and active UDP relay sessions.
func (s *TProxyServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	uc := s.udpConn
	for _, sess := range s.sessions {
		_ = sess.handler.Close()
	}
	s.sessions = make(map[string]*tproxyUDPSession)
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	if uc != nil {
		_ = uc.Close()
	}
	s.wg.Wait()
	return nil
}
