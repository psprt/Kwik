package ktp

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestKTP1CryptoAndFrameRoundTrip(t *testing.T) {
	privA, jwkA, err := GenerateECDHKey()
	if err != nil {
		t.Fatal(err)
	}
	privB, jwkB, err := GenerateECDHKey()
	if err != nil {
		t.Fatal(err)
	}
	keyA, sasA, err := DeriveSession(privA, jwkB)
	if err != nil {
		t.Fatal(err)
	}
	keyB, sasB, err := DeriveSession(privB, jwkA)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keyA, keyB) || sasA != sasB {
		t.Fatalf("ECDH session mismatch: sas %s vs %s", sasA, sasB)
	}

	nonce := NewCounterNonce()
	txID := NewTxID()
	plain := []byte("hello embedded KTP/1 inside Kwik!")
	frame, err := EncryptKTPFrame(keyA, FrameChunk, FlagFirst|FlagLast, txID, 0, nonce, plain)
	if err != nil {
		t.Fatal(err)
	}
	env := WrapRelayEnvelope("peerB", "peerA", frame)
	toID, fromID, inner, ok := UnwrapRelayEnvelope(env)
	if !ok || toID != "peerB" || fromID != "peerA" {
		t.Fatalf("envelope unwrap mismatch: ok=%v to=%s from=%s", ok, toID, fromID)
	}
	dec, err := DecryptKTPFrame(keyB, inner)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec.Plain, plain) || dec.TxID != txID || dec.Type != FrameChunk {
		t.Fatalf("decrypted frame mismatch: %+v", dec)
	}
}

func TestEmbeddedServerHealthEdgePeerStatusDriveAndTCP(t *testing.T) {
	driveDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(driveDir, "hello.txt"), []byte("kwik-drive-data"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.Listen = "127.0.0.1:0"
	cfg.AllowLoopbackTCP = true
	cfg.EdgePeer.Name = "Kwik Test Node"
	cfg.EdgePeer.DriveDir = driveDir
	cfg.EdgePeer.InboxDir = t.TempDir()

	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. /api/health
	resp, err := http.Get("http://" + addr + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var health map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		t.Fatal(err)
	}
	if health["ok"] != true || health["protocol"] != "KTP/1" || health["embedded"] != true {
		t.Fatalf("unexpected health response: %+v", health)
	}

	// 2. WebSocket client connects to /ws, performs E2EE handshake, sends /status and lists Drive
	cPriv, cJWK, err := GenerateECDHKey()
	if err != nil {
		t.Fatal(err)
	}
	ws := dialTestWS(t, addr, "/ws")
	defer ws.close()

	hello, _ := json.Marshal(map[string]any{
		"type":     "hello",
		"deviceId": "test-client-1",
		"name":     "TestClient",
		"os":       "Linux",
		"browser":  "GoTest",
		"pubKey":   cJWK,
	})
	ws.sendText(t, string(hello))

	var welcome struct {
		Type   string       `json:"type"`
		SelfID string       `json:"selfId"`
		Peers  []PublicPeer `json:"peers"`
	}
	raw := ws.readMsg(t)
	if err := json.Unmarshal(raw, &welcome); err != nil || welcome.Type != "welcome" {
		t.Fatalf("expected welcome, got %s err=%v", string(raw), err)
	}
	var edgePub map[string]any
	for _, p := range welcome.Peers {
		if p.ID == edgePeerID {
			edgePub = p.PubKey
		}
	}
	if edgePub == nil {
		t.Fatalf("edge peer not found in welcome peers: %+v", welcome.Peers)
	}
	aesKey, _, err := DeriveSession(cPriv, edgePub)
	if err != nil {
		t.Fatal(err)
	}

	// Send encrypted /status
	statusCipher, err := EncryptJSON(aesKey, map[string]any{"text": "/status"})
	if err != nil {
		t.Fatal(err)
	}
	sigStatus, _ := json.Marshal(map[string]any{
		"type":    "signal",
		"to":      edgePeerID,
		"kind":    "ktp-text",
		"payload": map[string]any{"cipher": statusCipher},
	})
	ws.sendText(t, string(sigStatus))

	// Send encrypted Drive list request
	listCipher, err := EncryptJSON(aesKey, map[string]any{"reqId": "r1", "dirPath": ""})
	if err != nil {
		t.Fatal(err)
	}
	sigList, _ := json.Marshal(map[string]any{
		"type":    "signal",
		"to":      edgePeerID,
		"kind":    "ktp-drive-list-req",
		"payload": map[string]any{"cipher": listCipher},
	})
	ws.sendText(t, string(sigList))

	gotStatus := false
	gotDriveList := false
	deadline := time.Now().Add(3 * time.Second)
	for (!gotStatus || !gotDriveList) && time.Now().Before(deadline) {
		msgBytes := ws.readMsg(t)
		var sig struct {
			Type    string `json:"type"`
			Kind    string `json:"kind"`
			Payload struct {
				Cipher string `json:"cipher"`
			} `json:"payload"`
		}
		if err := json.Unmarshal(msgBytes, &sig); err != nil || sig.Type != "signal" {
			continue
		}
		switch sig.Kind {
		case "ktp-text":
			var body struct {
				Text string `json:"text"`
			}
			if err := DecryptJSON(aesKey, sig.Payload.Cipher, &body); err == nil && strings.Contains(body.Text, "Kwik Test Node") {
				gotStatus = true
			}
		case "ktp-drive-list-res":
			var body struct {
				Entries []struct {
					Name string `json:"name"`
				} `json:"entries"`
			}
			if err := DecryptJSON(aesKey, sig.Payload.Cipher, &body); err == nil && len(body.Entries) == 1 && body.Entries[0].Name == "hello.txt" {
				gotDriveList = true
			}
		}
	}
	if !gotStatus || !gotDriveList {
		t.Fatalf("missing replies: gotStatus=%v gotDriveList=%v", gotStatus, gotDriveList)
	}

	// 3. /tcp WebSocket echo bridge
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		c, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	host, port, _ := net.SplitHostPort(echoLn.Addr().String())
	tcpWS := dialTestWS(t, addr, "/tcp?host="+host+"&port="+port)
	defer tcpWS.close()
	tcpWS.sendBinary(t, []byte("kwik-ktp-tcp-echo"))
	if got := tcpWS.readMsg(t); string(got) != "kwik-ktp-tcp-echo" {
		t.Fatalf("/tcp echo mismatch: %q", string(got))
	}
}

type testWSClient struct {
	conn net.Conn
	br   *bufio.Reader
}

func dialTestWS(t *testing.T, addr, path string) *testWSClient {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])
	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + addr + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + wsKey + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "101") {
		t.Fatalf("ws upgrade failed: %q err=%v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	return &testWSClient{conn: conn, br: br}
}

func (c *testWSClient) sendFrame(opcode byte, payload []byte) {
	var hdr [14]byte
	hdr[0] = 0x80 | opcode
	n := len(payload)
	hLen := 2
	switch {
	case n < 126:
		hdr[1] = 0x80 | byte(n)
	case n < 65536:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hLen = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hLen = 10
	}
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	copy(hdr[hLen:hLen+4], mask[:])
	masked := make([]byte, n)
	for i := range n {
		masked[i] = payload[i] ^ mask[i&3]
	}
	_, _ = c.conn.Write(hdr[:hLen+4])
	if n > 0 {
		_, _ = c.conn.Write(masked)
	}
}

func (c *testWSClient) sendText(t *testing.T, s string) {
	t.Helper()
	c.sendFrame(0x1, []byte(s))
}

func (c *testWSClient) sendBinary(t *testing.T, b []byte) {
	t.Helper()
	c.sendFrame(0x2, b)
}

func (c *testWSClient) readMsg(t *testing.T) []byte {
	t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		t.Fatalf("read ws hdr: %v", err)
	}
	ln := uint64(hdr[1] & 0x7F)
	switch ln {
	case 126:
		var ext [2]byte
		_, _ = io.ReadFull(c.br, ext[:])
		ln = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		_, _ = io.ReadFull(c.br, ext[:])
		ln = binary.BigEndian.Uint64(ext[:])
	}
	out := make([]byte, ln)
	if ln > 0 {
		if _, err := io.ReadFull(c.br, out); err != nil {
			t.Fatalf("read ws payload: %v", err)
		}
	}
	return out
}

func (c *testWSClient) close() { _ = c.conn.Close() }
