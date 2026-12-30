package transport

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
)

// WSConn wraps a net.Conn as a pure-Go RFC 6455 binary WebSocket client stream.
type WSConn struct {
	net.Conn
	br  *bufio.Reader
	rmu sync.Mutex
	wmu sync.Mutex
	buf []byte
}

// DialWebSocket upgrades an existing stream (TCP / TLS / uTLS / REALITY) to WebSocket.
func DialWebSocket(conn net.Conn, host, path string) (*WSConn, error) {
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, host, wsKey,
	)
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return nil, fmt.Errorf("ws upgrade read response: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("ws upgrade failed: status %d", resp.StatusCode)
	}
	return &WSConn{Conn: conn, br: br}, nil
}

func (w *WSConn) Write(p []byte) (int, error) {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 32768 {
			chunk = p[:32768]
		}
		if err := w.writeFrame(0x02, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (w *WSConn) writeFrame(opcode byte, payload []byte) error {
	var hdr [14]byte
	hdr[0] = 0x80 | opcode // FIN=1
	n := 2
	pLen := len(payload)
	switch {
	case pLen < 126:
		hdr[1] = 0x80 | byte(pLen)
	case pLen <= 65535:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(pLen))
		n = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(pLen))
		n = 10
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	copy(hdr[n:n+4], mask[:])
	n += 4

	frame := make([]byte, n+pLen)
	copy(frame[:n], hdr[:n])
	for i := 0; i < pLen; i++ {
		frame[n+i] = payload[i] ^ mask[i&3]
	}
	_, err := w.Conn.Write(frame)
	return err
}

func (w *WSConn) Read(p []byte) (int, error) {
	w.rmu.Lock()
	defer w.rmu.Unlock()
	if len(w.buf) > 0 {
		n := copy(p, w.buf)
		w.buf = w.buf[n:]
		return n, nil
	}
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(w.br, hdr[:]); err != nil {
			return 0, err
		}
		opcode := hdr[0] & 0x0f
		masked := hdr[1]&0x80 != 0
		pLen := uint64(hdr[1] & 0x7f)
		switch pLen {
		case 126:
			var b [2]byte
			if _, err := io.ReadFull(w.br, b[:]); err != nil {
				return 0, err
			}
			pLen = uint64(binary.BigEndian.Uint16(b[:]))
		case 127:
			var b [8]byte
			if _, err := io.ReadFull(w.br, b[:]); err != nil {
				return 0, err
			}
			pLen = binary.BigEndian.Uint64(b[:])
		}
		if pLen > 16*1024*1024 {
			return 0, errors.New("ws frame too large")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, mask[:]); err != nil {
				return 0, err
			}
		}
		payload := make([]byte, int(pLen))
		if pLen > 0 {
			if _, err := io.ReadFull(w.br, payload); err != nil {
				return 0, err
			}
			if masked {
				for i := range payload {
					payload[i] ^= mask[i&3]
				}
			}
		}
		switch opcode {
		case 0x08: // close
			return 0, io.EOF
		case 0x09: // ping -> pong
			w.wmu.Lock()
			_ = w.writeFrame(0x0A, payload)
			w.wmu.Unlock()
			continue
		case 0x0A: // pong
			continue
		case 0x00, 0x01, 0x02:
			if len(payload) == 0 {
				continue
			}
			n := copy(p, payload)
			if n < len(payload) {
				w.buf = payload[n:]
			}
			return n, nil
		}
	}
}
