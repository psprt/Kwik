package transport

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

type bufPrefixConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufPrefixConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// DialHTTPUpgrade performs a pure-Go HTTP/1.1 Upgrade handshake over an established conn
// (raw TCP, TLS, uTLS, or REALITY) and returns a raw stream net.Conn.
func DialHTTPUpgrade(conn net.Conn, host, path string) (net.Conn, error) {
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	var keyRaw [16]byte
	if _, err := rand.Read(keyRaw[:]); err != nil {
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(keyRaw[:])
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
		path, host, key,
	)
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, fmt.Errorf("httpupgrade write request: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		return nil, fmt.Errorf("httpupgrade read response: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("httpupgrade unexpected status %d %s", resp.StatusCode, resp.Status)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		return nil, errors.New("httpupgrade missing Upgrade: websocket response header")
	}
	return &bufPrefixConn{Conn: conn, r: br}, nil
}

// AcceptHTTPUpgrade reads an HTTP/1.1 Upgrade request from conn and responds with 101 Switching Protocols.
func AcceptHTTPUpgrade(conn net.Conn) (net.Conn, string, error) {
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return nil, "", fmt.Errorf("httpupgrade accept read: %w", err)
	}
	if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return nil, "", errors.New("httpupgrade accept missing Upgrade header")
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
	if _, err := io.WriteString(conn, resp); err != nil {
		return nil, "", fmt.Errorf("httpupgrade accept write: %w", err)
	}
	return &bufPrefixConn{Conn: conn, r: br}, req.URL.Path, nil
}
