package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/psprt/kwik/pkg/tun"
)

// DefaultDialContext optionally supplies a protected TCP dialer (e.g. Linux
// SO_MARK or Android VpnService.protect) for outer transports when callers do
// not provide OuterOptions.DialContext.
var DefaultDialContext func(ctx context.Context, network, addr string) (net.Conn, error)

// OuterOptions configures composable outer transport layers:
// "tcp", "tls", "utls", "reality", "ws", "ws+tls", "ws+utls", "ws+reality",
// "httpupgrade", "httpupgrade+tls", "httpupgrade+utls", "httpupgrade+reality",
// "grpc", "grpc+tls", "grpc+utls", "grpc+reality",
// "xhttp", "xhttp+tls", "xhttp+utls", "xhttp+reality", "shadowtls".
type OuterOptions struct {
	Transport          string
	ServerName         string
	Fingerprint        string
	ALPN               []string
	Insecure           bool
	RealityPub         string
	ShortID            string
	WSPath             string
	WSHost             string
	GRPCServiceName    string
	XHTTPMode          string
	XHTTPPath          string
	XHTTPMaxConns       int
	XHTTPMaxReuse       int
	XHTTPIdleTimeoutSec int
	TLSFragment         bool
	TLSFragmentSize    int
	TLSFragmentDelayMS int
	ShadowTLSPassword  string
	ShadowTLSVersion   int
	ShadowTLSSNI       string
	// Optional custom base dialer (used for universal outbound `detour` chaining).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// fragmentConn splits the initial TLS ClientHello write into smaller chunks to evade naive SNI DPI.
type fragmentConn struct {
	net.Conn
	size   int
	delay  time.Duration
	mu     sync.Mutex
	active bool
}

func (f *fragmentConn) Write(p []byte) (int, error) {
	f.mu.Lock()
	doFrag := f.active
	if doFrag {
		f.active = false
	}
	f.mu.Unlock()
	if !doFrag || len(p) <= f.size {
		return f.Conn.Write(p)
	}
	// Only fragment TLS Handshake records (content type 0x16).
	if len(p) < 5 || p[0] != 0x16 {
		return f.Conn.Write(p)
	}
	total := 0
	for off := 0; off < len(p); off += f.size {
		end := off + f.size
		if end > len(p) {
			end = len(p)
		}
		n, err := f.Conn.Write(p[off:end])
		total += n
		if err != nil {
			return total, err
		}
		if end < len(p) && f.delay > 0 {
			time.Sleep(f.delay)
		}
	}
	return total, nil
}

func wrapTLSFragment(c net.Conn, opts OuterOptions) net.Conn {
	if !opts.TLSFragment {
		return c
	}
	sz := opts.TLSFragmentSize
	if sz <= 0 {
		sz = 40
	}
	delay := time.Duration(opts.TLSFragmentDelayMS) * time.Millisecond
	if delay < 0 {
		delay = 0
	}
	return &fragmentConn{Conn: c, size: sz, delay: delay, active: true}
}

// DialOuterStream dials addr using the requested outer transport composition.
func DialOuterStream(ctx context.Context, addr string, opts OuterOptions) (net.Conn, error) {
	mode := strings.ToLower(strings.TrimSpace(opts.Transport))
	if mode == "" {
		if opts.RealityPub != "" {
			mode = "reality"
		} else {
			mode = "tcp"
		}
	}

	sni := opts.ServerName
	if sni == "" {
		if h, _, err := net.SplitHostPort(addr); err == nil {
			sni = h
		}
	}
	wsHost := opts.WSHost
	if wsHost == "" {
		wsHost = sni
	}

	baseDial := opts.DialContext
	if baseDial == nil {
		if DefaultDialContext != nil {
			baseDial = DefaultDialContext
		} else {
			baseDial = tun.NewProtectedDialer(8 * time.Second).DialContext
		}
	}

	dialRaw := func() (net.Conn, error) {
		return baseDial(ctx, "tcp", addr)
	}

	dialTLS := func() (net.Conn, error) {
		if opts.Fingerprint != "" && !strings.EqualFold(opts.Fingerprint, "go") && !opts.TLSFragment {
			return DialUTLS(ctx, addr, UTLSOptions{
				ServerName:  sni,
				Fingerprint: opts.Fingerprint,
				ALPN:        opts.ALPN,
				Insecure:    opts.Insecure,
				DialContext: baseDial,
			})
		}
		raw, err := dialRaw()
		if err != nil {
			return nil, err
		}
		raw = wrapTLSFragment(raw, opts)
		alpn := opts.ALPN
		if len(alpn) == 0 {
			alpn = []string{"h2", "http/1.1"}
		}
		tc := tls.Client(raw, &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: opts.Insecure,
			MinVersion:         tls.VersionTLS12,
			NextProtos:         alpn,
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return tc, nil
	}

	var conn net.Conn
	var err error
	isGRPC := strings.HasPrefix(mode, "grpc")
	isXHTTP := strings.HasPrefix(mode, "xhttp")
	alpnOverride := opts.ALPN
	if (isGRPC || isXHTTP) && len(alpnOverride) == 0 {
		alpnOverride = []string{"h2"}
	}
	origALPN := opts.ALPN
	opts.ALPN = alpnOverride
	dialBase := func(dCtx context.Context) (net.Conn, error) {
		switch mode {
		case "tcp", "ws", "httpupgrade", "grpc", "xhttp":
			return baseDial(dCtx, "tcp", addr)
		case "tls", "ws+tls", "httpupgrade+tls", "grpc+tls", "xhttp+tls":
			if opts.Fingerprint != "" && !strings.EqualFold(opts.Fingerprint, "go") && !opts.TLSFragment {
				return DialUTLS(dCtx, addr, UTLSOptions{
					ServerName:  sni,
					Fingerprint: opts.Fingerprint,
					ALPN:        opts.ALPN,
					Insecure:    opts.Insecure,
					DialContext: baseDial,
				})
			}
			raw, rErr := baseDial(dCtx, "tcp", addr)
			if rErr != nil {
				return nil, rErr
			}
			raw = wrapTLSFragment(raw, opts)
			alpn := opts.ALPN
			if len(alpn) == 0 {
				alpn = []string{"h2", "http/1.1"}
			}
			tc := tls.Client(raw, &tls.Config{
				ServerName:         sni,
				InsecureSkipVerify: opts.Insecure,
				MinVersion:         tls.VersionTLS12,
				NextProtos:         alpn,
			})
			if hErr := tc.HandshakeContext(dCtx); hErr != nil {
				_ = raw.Close()
				return nil, hErr
			}
			return tc, nil
		case "utls", "ws+utls", "httpupgrade+utls", "grpc+utls", "xhttp+utls":
			if opts.TLSFragment {
				return dialTLS()
			}
			return DialUTLS(dCtx, addr, UTLSOptions{
				ServerName:  sni,
				Fingerprint: opts.Fingerprint,
				ALPN:        opts.ALPN,
				Insecure:    opts.Insecure,
				DialContext: baseDial,
			})
		case "reality", "ws+reality", "httpupgrade+reality", "grpc+reality", "xhttp+reality":
			return DialXTLSReality(dCtx, addr, UTLSOptions{
				ServerName:  sni,
				Fingerprint: opts.Fingerprint,
				ALPN:        opts.ALPN,
				Insecure:    opts.Insecure,
				RealityPub:  opts.RealityPub,
				ShortID:     opts.ShortID,
				DialContext: baseDial,
			})
		default:
			return nil, fmt.Errorf("unsupported outer transport %q", mode)
		}
	}

	if isXHTTP && (opts.XHTTPMaxConns > 0 || opts.XHTTPMaxReuse > 0) {
		xp := opts.XHTTPPath
		if xp == "" {
			xp = opts.WSPath
		}
		poolKey := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s|%s|%s",
			mode, addr, sni, wsHost, xp, opts.XHTTPMode, opts.RealityPub, opts.ShortID, opts.Fingerprint)
		return DialXHTTPPooled(ctx, poolKey, dialBase, XHTTPOptions{
			Host:           wsHost,
			Path:           xp,
			Mode:           opts.XHTTPMode,
			MaxConns:       opts.XHTTPMaxConns,
			MaxReuse:       opts.XHTTPMaxReuse,
			IdleTimeoutSec: opts.XHTTPIdleTimeoutSec,
		})
	}

	switch mode {
	case "tcp", "ws", "httpupgrade", "grpc", "xhttp":
		conn, err = dialRaw()
	case "tls", "ws+tls", "httpupgrade+tls", "grpc+tls", "xhttp+tls":
		conn, err = dialTLS()
	case "utls", "ws+utls", "httpupgrade+utls", "grpc+utls", "xhttp+utls":
		if opts.DialContext != nil || opts.TLSFragment {
			conn, err = dialTLS()
		} else {
			conn, err = DialUTLS(ctx, addr, UTLSOptions{
				ServerName:  sni,
				Fingerprint: opts.Fingerprint,
				ALPN:        opts.ALPN,
				Insecure:    opts.Insecure,
			})
		}
	case "reality", "ws+reality", "httpupgrade+reality", "grpc+reality", "xhttp+reality":
		conn, err = DialXTLSReality(ctx, addr, UTLSOptions{
			ServerName:  sni,
			Fingerprint: opts.Fingerprint,
			ALPN:        opts.ALPN,
			Insecure:    opts.Insecure,
			RealityPub:  opts.RealityPub,
			ShortID:     opts.ShortID,
		})
	case "shadowtls":
		raw, rErr := dialRaw()
		if rErr != nil {
			return nil, rErr
		}
		stSNI := opts.ShadowTLSSNI
		if stSNI == "" {
			stSNI = sni
		}
		conn, err = WrapShadowTLS(ctx, raw, ShadowTLSOptions{
			ServerName: stSNI,
			Password:   opts.ShadowTLSPassword,
			Version:    opts.ShadowTLSVersion,
			Insecure:   opts.Insecure,
		})
		if err != nil {
			_ = raw.Close()
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported outer transport %q", mode)
	}
	if err != nil {
		return nil, err
	}

	if strings.HasPrefix(mode, "ws") {
		wsConn, wErr := DialWebSocket(conn, wsHost, opts.WSPath)
		if wErr != nil {
			_ = conn.Close()
			return nil, wErr
		}
		return wsConn, nil
	}
	if strings.HasPrefix(mode, "httpupgrade") {
		upConn, uErr := DialHTTPUpgrade(conn, wsHost, opts.WSPath)
		if uErr != nil {
			_ = conn.Close()
			return nil, uErr
		}
		return upConn, nil
	}
	if isGRPC {
		gConn, gErr := DialGRPC(ctx, conn, wsHost, opts.GRPCServiceName)
		if gErr != nil {
			_ = conn.Close()
			return nil, gErr
		}
		return gConn, nil
	}
	if isXHTTP {
		xp := opts.XHTTPPath
		if xp == "" {
			xp = opts.WSPath
		}
		xConn, xErr := DialXHTTP(ctx, conn, XHTTPOptions{
			Host: wsHost,
			Path: xp,
			Mode: opts.XHTTPMode,
		})
		if xErr != nil {
			_ = conn.Close()
			return nil, xErr
		}
		return xConn, nil
	}
	_ = origALPN
	return conn, nil
}
