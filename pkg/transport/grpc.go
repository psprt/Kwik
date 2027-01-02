package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

const grpcMaxChunk = 32 * 1024

// EncodeGRPCDataFrame wraps raw bytes into a gRPC length-prefixed protobuf message
// whose field 1 (wire type 2, tag 0x0A) carries the payload bytes (standard GunService/Tun framing).
func EncodeGRPCDataFrame(payload []byte) []byte {
	var lenBuf [binary.MaxVarintLen64]byte
	nLen := binary.PutUvarint(lenBuf[:], uint64(len(payload)))
	protoLen := 1 + nLen + len(payload)
	out := make([]byte, 5+protoLen)
	out[0] = 0x00 // uncompressed
	binary.BigEndian.PutUint32(out[1:5], uint32(protoLen))
	out[5] = 0x0A // field 1, length-delimited
	copy(out[6:6+nLen], lenBuf[:nLen])
	copy(out[6+nLen:], payload)
	return out
}

// DecodeGRPCDataFrame reads one gRPC length-prefixed protobuf field-1 frame from r.
func DecodeGRPCDataFrame(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x00 {
		return nil, fmt.Errorf("grpc unsupported compression flag %d", hdr[0])
	}
	msgLen := binary.BigEndian.Uint32(hdr[1:5])
	if msgLen > 16*1024*1024 {
		return nil, fmt.Errorf("grpc frame too large: %d", msgLen)
	}
	if msgLen == 0 {
		return nil, nil
	}
	buf := make([]byte, msgLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	// Parse protobuf fields; extract field 1 bytes (tag 0x0A).
	i := 0
	var out []byte
	for i < len(buf) {
		tag, n := binary.Uvarint(buf[i:])
		if n <= 0 {
			return nil, errors.New("grpc invalid protobuf tag")
		}
		i += n
		wire := tag & 0x07
		field := tag >> 3
		switch wire {
		case 2: // length-delimited
			ln, m := binary.Uvarint(buf[i:])
			if m <= 0 || i+m+int(ln) > len(buf) {
				return nil, errors.New("grpc invalid protobuf bytes length")
			}
			i += m
			if field == 1 {
				out = append(out, buf[i:i+int(ln)]...)
			}
			i += int(ln)
		case 0: // varint (skip)
			_, m := binary.Uvarint(buf[i:])
			if m <= 0 {
				return nil, errors.New("grpc invalid protobuf varint")
			}
			i += m
		case 1: // 64-bit
			i += 8
		case 5: // 32-bit
			i += 4
		default:
			return nil, fmt.Errorf("grpc unsupported protobuf wire type %d", wire)
		}
	}
	return out, nil
}

type grpcStreamConn struct {
	raw    net.Conn
	tr     *http2.Transport
	pw     *io.PipeWriter
	rc     io.ReadCloser
	readMu sync.Mutex
	rBuf   []byte
	wMu    sync.Mutex
	closed bool
	cMu    sync.Mutex
}

func (c *grpcStreamConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for len(c.rBuf) == 0 {
		frame, err := DecodeGRPCDataFrame(c.rc)
		if err != nil {
			return 0, err
		}
		c.rBuf = frame
	}
	n := copy(p, c.rBuf)
	c.rBuf = c.rBuf[n:]
	return n, nil
}

func (c *grpcStreamConn) Write(p []byte) (int, error) {
	c.wMu.Lock()
	defer c.wMu.Unlock()
	total := 0
	for off := 0; off < len(p); off += grpcMaxChunk {
		end := off + grpcMaxChunk
		if end > len(p) {
			end = len(p)
		}
		frame := EncodeGRPCDataFrame(p[off:end])
		if _, err := c.pw.Write(frame); err != nil {
			return total, err
		}
		total += end - off
	}
	return total, nil
}

func (c *grpcStreamConn) Close() error {
	c.cMu.Lock()
	if c.closed {
		c.cMu.Unlock()
		return nil
	}
	c.closed = true
	c.cMu.Unlock()
	_ = c.pw.Close()
	if c.rc != nil {
		_ = c.rc.Close()
	}
	if c.tr != nil {
		c.tr.CloseIdleConnections()
	}
	return c.raw.Close()
}

func (c *grpcStreamConn) LocalAddr() net.Addr                { return c.raw.LocalAddr() }
func (c *grpcStreamConn) RemoteAddr() net.Addr               { return c.raw.RemoteAddr() }
func (c *grpcStreamConn) SetDeadline(t time.Time) error      { return c.raw.SetDeadline(t) }
func (c *grpcStreamConn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *grpcStreamConn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

// DialGRPC opens a pure-Go HTTP/2 bidirectional gRPC Tun stream over a pre-dialed net.Conn.
// It uses standard GunService/Tun framing with zero extra protobuf/grpc-go dependencies.
func DialGRPC(ctx context.Context, conn net.Conn, host, serviceName string) (net.Conn, error) {
	svc := strings.Trim(strings.TrimSpace(serviceName), "/")
	if svc == "" {
		svc = "GunService"
	}
	if host == "" {
		host = "localhost"
	}
	tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(_ context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			return conn, nil
		},
	}
	pr, pw := io.Pipe()
	urlStr := fmt.Sprintf("https://%s/%s/Tun", host, svc)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, urlStr, pr)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.Header.Set("User-Agent", "grpc-go/1.64.0")

	resp, err := tr.RoundTrip(req)
	if err != nil {
		_ = pr.Close()
		_ = pw.Close()
		return nil, fmt.Errorf("grpc roundtrip: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = pr.Close()
		_ = pw.Close()
		return nil, fmt.Errorf("grpc unexpected HTTP status %d", resp.StatusCode)
	}
	return &grpcStreamConn{raw: conn, tr: tr, pw: pw, rc: resp.Body}, nil
}

// NewGRPCHandler returns an http.Handler implementing bidirectional gRPC Tun framing for tests/servers.
func NewGRPCHandler(serviceName string, onStream func(net.Conn)) http.Handler {
	svc := strings.Trim(strings.TrimSpace(serviceName), "/")
	if svc == "" {
		svc = "GunService"
	}
	wantPath := "/" + svc + "/Tun"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != wantPath {
			http.NotFound(w, r)
			return
		}
		fl, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		w.WriteHeader(http.StatusOK)
		fl.Flush()

		c := &grpcServerConn{r: r.Body, w: w, fl: fl, ctx: r.Context()}
		onStream(c)
		w.Header().Set("Grpc-Status", "0")
	})
}

type grpcServerConn struct {
	r      io.ReadCloser
	w      io.Writer
	fl     http.Flusher
	ctx    context.Context
	rBuf   []byte
	rMu    sync.Mutex
	wMu    sync.Mutex
	closed bool
}

func (c *grpcServerConn) Read(p []byte) (int, error) {
	c.rMu.Lock()
	defer c.rMu.Unlock()
	for len(c.rBuf) == 0 {
		frame, err := DecodeGRPCDataFrame(c.r)
		if err != nil {
			return 0, err
		}
		c.rBuf = frame
	}
	n := copy(p, c.rBuf)
	c.rBuf = c.rBuf[n:]
	return n, nil
}

func (c *grpcServerConn) Write(p []byte) (int, error) {
	c.wMu.Lock()
	defer c.wMu.Unlock()
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	total := 0
	for off := 0; off < len(p); off += grpcMaxChunk {
		end := off + grpcMaxChunk
		if end > len(p) {
			end = len(p)
		}
		frame := EncodeGRPCDataFrame(p[off:end])
		if _, err := c.w.Write(frame); err != nil {
			return total, err
		}
		c.fl.Flush()
		total += end - off
	}
	return total, nil
}

func (c *grpcServerConn) Close() error {
	c.wMu.Lock()
	c.closed = true
	c.wMu.Unlock()
	return c.r.Close()
}
func (c *grpcServerConn) LocalAddr() net.Addr                { return dummyAddr("grpc-server") }
func (c *grpcServerConn) RemoteAddr() net.Addr               { return dummyAddr("grpc-client") }
func (c *grpcServerConn) SetDeadline(_ time.Time) error      { return nil }
func (c *grpcServerConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *grpcServerConn) SetWriteDeadline(_ time.Time) error { return nil }

type dummyAddr string

func (d dummyAddr) Network() string { return string(d) }
func (d dummyAddr) String() string  { return string(d) }

var _ = bytes.NewReader
