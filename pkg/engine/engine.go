package engine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"sync"
	"time"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/inbound"
	"github.com/psprt/kwik/pkg/kpp"
	"github.com/psprt/kwik/pkg/router"
)

// Engine runs a Kwik client or server instance.
type Engine struct {
	cfg      *config.Config
	rt       *router.Router
	mu       sync.Mutex
	closers  []io.Closer
	sessions map[string]*kpp.MuxSession
	closed   bool
}

func New(cfg *config.Config) (*Engine, error) {
	rt, err := router.New(cfg.Route)
	if err != nil {
		return nil, err
	}
	return &Engine{
		cfg:      cfg,
		rt:       rt,
		sessions: make(map[string]*kpp.MuxSession),
	}, nil
}

// Start launches all configured inbounds and returns their bound listen addresses by tag.
func (e *Engine) Start() (map[string]string, error) {
	bound := make(map[string]string)
	for _, in := range e.cfg.Inbounds {
		switch in.Type {
		case "kpp":
			addr, err := e.startKPPServer(in)
			if err != nil {
				_ = e.Close()
				return nil, err
			}
			bound[in.Tag] = addr
		case "mixed":
			addr, err := e.startMixedInbound(in)
			if err != nil {
				_ = e.Close()
				return nil, err
			}
			bound[in.Tag] = addr
		default:
			_ = e.Close()
			return nil, fmt.Errorf("unsupported inbound type %q", in.Type)
		}
	}
	return bound, nil
}

func (e *Engine) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	closers := e.closers
	sessions := make([]*kpp.MuxSession, 0, len(e.sessions))
	for _, s := range e.sessions {
		sessions = append(sessions, s)
	}
	e.sessions = make(map[string]*kpp.MuxSession)
	e.mu.Unlock()

	for _, s := range sessions {
		_ = s.Close()
	}
	for _, c := range closers {
		_ = c.Close()
	}
	return nil
}

func (e *Engine) startKPPServer(in config.Inbound) (string, error) {
	psk, err := kpp.ParsePSK(in.PSK)
	if err != nil {
		return "", fmt.Errorf("inbound %q: %w", in.Tag, err)
	}
	var cert tls.Certificate
	if in.TLSCert != "" && in.TLSKey != "" {
		cert, err = tls.LoadX509KeyPair(in.TLSCert, in.TLSKey)
		if err != nil {
			return "", fmt.Errorf("inbound %q: load TLS cert: %w", in.Tag, err)
		}
	} else if in.AutoTLS {
		cert, err = generateSelfSignedCert()
		if err != nil {
			return "", fmt.Errorf("inbound %q: auto TLS: %w", in.Tag, err)
		}
	} else {
		return "", fmt.Errorf("inbound %q: missing TLS cert/key", in.Tag)
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	}
	ln, err := tls.Listen("tcp", in.Listen, tlsCfg)
	if err != nil {
		return "", err
	}
	e.mu.Lock()
	e.closers = append(e.closers, ln)
	e.mu.Unlock()

	replay := kpp.NewReplayCache(2 * kpp.ReplayWindow)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				e.mu.Lock()
				done := e.closed
				e.mu.Unlock()
				if done {
					return
				}
				continue
			}
			go e.handleKPPClient(conn, psk, replay, in.Fallback)
		}
	}()
	return ln.Addr().String(), nil
}

func (e *Engine) handleKPPClient(conn net.Conn, psk []byte, replay *kpp.ReplayCache, fallback string) {
	// Ensure TLS handshake finishes before inspecting KPP/1 preface.
	if tc, ok := conn.(*tls.Conn); ok {
		_ = tc.SetDeadline(time.Now().Add(8 * time.Second))
		if err := tc.Handshake(); err != nil {
			_ = conn.Close()
			return
		}
		_ = tc.SetDeadline(time.Time{})
	}
	peek, keys, err := kpp.ServerHandshake(conn, psk, replay)
	if err != nil {
		if errors.Is(err, kpp.ErrFallback) {
			kpp.SpliceFallback(peek, fallback)
			return
		}
		_ = conn.Close()
		return
	}

	ms := kpp.NewMuxSession(peek, keys, false)
	ms.OnOpenTCP = func(_ uint32, target string, st *kpp.MuxStream) {
		defer st.Close()
		if e.cfg.Route.Final != "" || len(e.cfg.Route.Rules) > 0 {
			if e.rt.Match(target) == "block" {
				return
			}
		}
		up, err := net.DialTimeout("tcp", target, 8*time.Second)
		if err != nil {
			return
		}
		defer up.Close()
		pipeBidirectional(st, up)
	}
	ms.OnOpenUDP = func(_ uint32, u *kpp.MuxUDPSession) {
		defer u.Close()
		pc, err := net.ListenPacket("udp", ":0")
		if err != nil {
			return
		}
		defer pc.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 65535)
			for {
				n, rAddr, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				if err := u.SendTo(rAddr.String(), buf[:n]); err != nil {
					return
				}
			}
		}()
		for {
			pkt, err := u.RecvFrom()
			if err != nil {
				return
			}
			ua, err := net.ResolveUDPAddr("udp", pkt.Addr)
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(pkt.Data, ua)
		}
	}
	ms.Start()
	<-ms.Done()
}

func (e *Engine) findOutbound(tag string) (config.Outbound, bool) {
	for _, o := range e.cfg.Outbounds {
		if o.Tag == tag {
			return o, true
		}
	}
	return config.Outbound{}, false
}

func (e *Engine) getOrDialKPP(out config.Outbound) (*kpp.MuxSession, error) {
	e.mu.Lock()
	if existing, ok := e.sessions[out.Tag]; ok {
		select {
		case <-existing.Done():
			delete(e.sessions, out.Tag)
		default:
			e.mu.Unlock()
			return existing, nil
		}
	}
	e.mu.Unlock()

	psk, err := kpp.ParsePSK(out.PSK)
	if err != nil {
		return nil, err
	}
	serverName := out.ServerName
	if serverName == "" {
		h, _, err := net.SplitHostPort(out.Server)
		if err == nil {
			serverName = h
		}
	}
	tlsCfg := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: out.Insecure,
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2", "http/1.1"},
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 8 * time.Second}, "tcp", out.Server, tlsCfg)
	if err != nil {
		return nil, err
	}
	keys, err := kpp.ClientHandshake(conn, psk)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	ms := kpp.NewMuxSession(conn, keys, true)
	ms.Start()

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		_ = ms.Close()
		return nil, errors.New("engine closed")
	}
	e.sessions[out.Tag] = ms
	e.mu.Unlock()
	return ms, nil
}

func (e *Engine) startMixedInbound(in config.Inbound) (string, error) {
	dialTCP := func(target string) (io.ReadWriteCloser, error) {
		tag := e.rt.Match(target)
		out, ok := e.findOutbound(tag)
		if !ok {
			if tag == "block" {
				return nil, fmt.Errorf("blocked by rule: %s", target)
			}
			return net.DialTimeout("tcp", target, 8*time.Second)
		}
		switch out.Type {
		case "block":
			return nil, fmt.Errorf("blocked by outbound %q: %s", out.Tag, target)
		case "direct":
			return net.DialTimeout("tcp", target, 8*time.Second)
		case "kpp":
			ms, err := e.getOrDialKPP(out)
			if err != nil {
				return nil, err
			}
			return ms.OpenTCP(target)
		default:
			return nil, fmt.Errorf("unsupported outbound type %q", out.Type)
		}
	}

	openUDP := func() (inbound.UDPHandler, error) {
		tag := e.cfg.Route.Final
		out, ok := e.findOutbound(tag)
		if !ok || out.Type != "kpp" {
			for _, cand := range e.cfg.Outbounds {
				if cand.Type == "kpp" {
					out = cand
					ok = true
					break
				}
			}
		}
		if !ok {
			return nil, errors.New("no kpp outbound configured for UDP relay")
		}
		ms, err := e.getOrDialKPP(out)
		if err != nil {
			return nil, err
		}
		u, err := ms.OpenUDP()
		if err != nil {
			return nil, err
		}
		return &udpBridge{u: u}, nil
	}

	srv := inbound.NewMixedServer(in.Listen, dialTCP, openUDP)
	addr, err := srv.Listen()
	if err != nil {
		return "", err
	}
	e.mu.Lock()
	e.closers = append(e.closers, srv)
	e.mu.Unlock()
	log.Printf("[kwik] mixed inbound %q listening on %s", in.Tag, addr)
	return addr, nil
}

type udpBridge struct {
	u *kpp.MuxUDPSession
}

func (b *udpBridge) SendTo(addr string, data []byte) error {
	return b.u.SendTo(addr, data)
}

func (b *udpBridge) RecvFrom() (string, []byte, error) {
	pkt, err := b.u.RecvFrom()
	if err != nil {
		return "", nil, err
	}
	return pkt.Addr, pkt.Data, nil
}

func (b *udpBridge) Close() error {
	return b.u.Close()
}

func pipeBidirectional(a, b io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if tc, ok := b.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		_ = a.Close()
	}()
	wg.Wait()
}

func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "kwik.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "kwik.local"},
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
