package transport

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/psprt/kwik/pkg/tun"
)

// OuterOptions configures composable outer transport layers:
// "tcp", "tls", "utls", "reality", "ws", "ws+tls", "ws+utls", "ws+reality".
type OuterOptions struct {
	Transport   string
	ServerName  string
	Fingerprint string
	ALPN        []string
	Insecure    bool
	RealityPub  string
	ShortID     string
	WSPath      string
	WSHost      string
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

	dialTLS := func() (net.Conn, error) {
		if opts.Fingerprint != "" && !strings.EqualFold(opts.Fingerprint, "go") {
			return DialUTLS(ctx, addr, UTLSOptions{
				ServerName:  sni,
				Fingerprint: opts.Fingerprint,
				ALPN:        opts.ALPN,
				Insecure:    opts.Insecure,
			})
		}
		alpn := opts.ALPN
		if len(alpn) == 0 {
			alpn = []string{"h2", "http/1.1"}
		}
		return (&tls.Dialer{
			NetDialer: tun.NewProtectedDialer(8 * time.Second),
			Config: &tls.Config{
				ServerName:         sni,
				InsecureSkipVerify: opts.Insecure,
				MinVersion:         tls.VersionTLS12,
				NextProtos:         alpn,
			},
		}).DialContext(ctx, "tcp", addr)
	}

	var conn net.Conn
	var err error
	switch mode {
	case "tcp", "ws":
		conn, err = tun.NewProtectedDialer(8 * time.Second).DialContext(ctx, "tcp", addr)
	case "tls", "ws+tls":
		conn, err = dialTLS()
	case "utls", "ws+utls":
		conn, err = DialUTLS(ctx, addr, UTLSOptions{
			ServerName:  sni,
			Fingerprint: opts.Fingerprint,
			ALPN:        opts.ALPN,
			Insecure:    opts.Insecure,
		})
	case "reality", "ws+reality":
		conn, err = DialXTLSReality(ctx, addr, UTLSOptions{
			ServerName:  sni,
			Fingerprint: opts.Fingerprint,
			ALPN:        opts.ALPN,
			Insecure:    opts.Insecure,
			RealityPub:  opts.RealityPub,
			ShortID:     opts.ShortID,
		})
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
	return conn, nil
}
