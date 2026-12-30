package engine

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/kpp"
)

func TestFullLoopbackE2E(t *testing.T) {
	// 1. Start decoy HTTP server for active-probe fallback verification
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Decoy", "nginx")
		_, _ = w.Write([]byte("welcome-to-decoy-site"))
	}))
	defer decoy.Close()
	decoyAddr := strings.TrimPrefix(decoy.URL, "http://")

	// 2. Start TCP echo target
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpTarget := tcpLn.Addr().String()

	// 3. Start UDP echo target
	udpTargetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpTargetConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, ra, err := udpTargetConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpTargetConn.WriteTo(append([]byte("udp:"), buf[:n]...), ra)
		}
	}()
	udpTarget := udpTargetConn.LocalAddr().(*net.UDPAddr)

	psk, err := kpp.GeneratePSK()
	if err != nil {
		t.Fatal(err)
	}

	// 4. Start Kwik server (TLS 1.3 + KPP/1 + fallback to decoy)
	srvCfg := &config.Config{
		Mode: "server",
		Inbounds: []config.Inbound{{
			Tag:      "kpp-in",
			Type:     "kpp",
			Listen:   "127.0.0.1:0",
			PSK:      psk,
			AutoTLS:  true,
			Fallback: decoyAddr,
		}},
		Outbounds: []config.Outbound{{Tag: "direct", Type: "direct"}},
		Route:     config.Route{Final: "direct"},
	}
	srv, err := New(srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srvBound, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	kppAddr := srvBound["kpp-in"]

	// 5. Start Kwik client (Mixed SOCKS5/HTTP -> KPP/1 server)
	cliCfg := &config.Config{
		Mode: "client",
		Inbounds: []config.Inbound{{
			Tag:    "mixed-in",
			Type:   "mixed",
			Listen: "127.0.0.1:0",
		}},
		Outbounds: []config.Outbound{
			{Tag: "proxy", Type: "kpp", Server: kppAddr, ServerName: "localhost", PSK: psk, Insecure: true},
			{Tag: "direct", Type: "direct"},
		},
		Route: config.Route{
			Rules: []config.Rule{
				{DomainSuffix: []string{".direct.local"}, Outbound: "direct"},
			},
			Final: "proxy",
		},
	}
	cli, err := New(cliCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	cliBound, err := cli.Start()
	if err != nil {
		t.Fatal(err)
	}
	mixedAddr := cliBound["mixed-in"]

	// Test A: HTTP CONNECT tunnel over KPP/1
	t.Run("HTTP_CONNECT_TCP", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", mixedAddr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write([]byte("CONNECT " + tcpTarget + " HTTP/1.1\r\nHost: " + tcpTarget + "\r\n\r\n"))
		br := bufio.NewReader(c)
		status, err := br.ReadString('\n')
		if err != nil || !strings.Contains(status, "200") {
			t.Fatalf("CONNECT failed: %q err=%v", status, err)
		}
		for {
			line, _ := br.ReadString('\n')
			if line == "\r\n" || line == "\n" || line == "" {
				break
			}
		}
		payload := []byte("kwik-http-connect-echo-test")
		_, _ = c.Write(payload)
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(br, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(payload, got) {
			t.Fatalf("echo mismatch: got %q", got)
		}
	})

	// Test B: SOCKS5 TCP CONNECT over KPP/1
	t.Run("SOCKS5_TCP", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", mixedAddr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var greet [2]byte
		if _, err := io.ReadFull(c, greet[:]); err != nil || greet[1] != 0x00 {
			t.Fatalf("socks5 greet failed: %v %v", greet, err)
		}
		host, portStr, _ := net.SplitHostPort(tcpTarget)
		port, _ := strconv.Atoi(portStr)
		ip4 := net.ParseIP(host).To4()
		req := []byte{0x05, 0x01, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(port >> 8), byte(port)}
		_, _ = c.Write(req)
		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x00 {
			t.Fatalf("socks5 connect failed: %v %v", rep, err)
		}
		payload := []byte("kwik-socks5-tcp-ok")
		_, _ = c.Write(payload)
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(payload, got) {
			t.Fatalf("echo mismatch: got %q", got)
		}
	})

	// Test C: SOCKS5 UDP ASSOCIATE over KPP/1
	t.Run("SOCKS5_UDP", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", mixedAddr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = c.Write([]byte{0x05, 0x01, 0x00})
		var greet [2]byte
		_, _ = io.ReadFull(c, greet[:])
		_, _ = c.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0x00 {
			t.Fatalf("socks5 udp associate failed: %v %v", rep, err)
		}
		relayPort := int(binary.BigEndian.Uint16(rep[8:10]))
		uc, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: relayPort})
		if err != nil {
			t.Fatal(err)
		}
		defer uc.Close()
		_ = uc.SetDeadline(time.Now().Add(3 * time.Second))

		pkt := []byte{0, 0, 0, 0x01, 127, 0, 0, 1, byte(udpTarget.Port >> 8), byte(udpTarget.Port)}
		pkt = append(pkt, []byte("ping-udp")...)
		if _, err := uc.Write(pkt); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 512)
		n, err := uc.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if string(buf[10:n]) != "udp:ping-udp" {
			t.Fatalf("unexpected UDP reply: %q", string(buf[10:n]))
		}
	})

	// Test D: Active HTTP probe hits Kwik TLS port directly -> receives decoy HTTP 200 OK
	t.Run("ActiveProbe_DecoyFallback", func(t *testing.T) {
		hc := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		}
		resp, err := hc.Get("https://" + kppAddr + "/")
		if err != nil {
			t.Fatalf("active probe failed: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || resp.Header.Get("X-Decoy") != "nginx" || string(body) != "welcome-to-decoy-site" {
			t.Fatalf("expected decoy response, got status=%d hdr=%q body=%q", resp.StatusCode, resp.Header.Get("X-Decoy"), string(body))
		}
	})
}

func TestDualTransportQUICAndAutoFallback(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	tcpTarget := tcpLn.Addr().String()
	psk, _ := kpp.GeneratePSK()

	// Server binds BOTH TCP TLS and UDP QUIC/H3 on same port ("dual")
	srv, err := New(&config.Config{
		Mode: "server",
		Inbounds: []config.Inbound{{
			Tag:       "kpp-dual",
			Type:      "kpp",
			Transport: "dual",
			Listen:    "127.0.0.1:0",
			PSK:       psk,
			AutoTLS:   true,
		}},
		Outbounds: []config.Outbound{{Tag: "direct", Type: "direct"}},
		Route:     config.Route{Final: "direct"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	sBound, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	srvAddr := sBound["kpp-dual"]

	// Client in "auto" mode connects over QUIC/H3 first
	cli, err := New(&config.Config{
		Mode:     "client",
		Inbounds: []config.Inbound{{Tag: "m", Type: "mixed", Listen: "127.0.0.1:0"}},
		Outbounds: []config.Outbound{{
			Tag: "proxy", Type: "kpp", Transport: "auto", Fingerprint: "chrome",
			Server: srvAddr, ServerName: "localhost", PSK: psk, Insecure: true,
		}},
		Route: config.Route{Final: "proxy"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	cBound, err := cli.Start()
	if err != nil {
		t.Fatal(err)
	}

	c, err := net.DialTimeout("tcp", cBound["m"], 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("CONNECT " + tcpTarget + " HTTP/1.1\r\nHost: " + tcpTarget + "\r\n\r\n"))
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("dual auto CONNECT failed: %q err=%v", status, err)
	}
	for {
		line, _ := br.ReadString('\n')
		if line == "\r\n" || line == "\n" || line == "" {
			break
		}
	}
	msg := []byte("dual-quic-auto-ok")
	_, _ = c.Write(msg)
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msg, got) {
		t.Fatalf("dual echo mismatch: got %q", got)
	}

	// Client in "auto" mode against TCP-only server falls back from QUIC -> uTLS TCP cleanly!
	tcpOnlySrv, err := New(&config.Config{
		Mode: "server",
		Inbounds: []config.Inbound{{
			Tag: "kpp-tls", Type: "kpp", Transport: "tls", Listen: "127.0.0.1:0", PSK: psk, AutoTLS: true,
		}},
		Outbounds: []config.Outbound{{Tag: "direct", Type: "direct"}},
		Route:     config.Route{Final: "direct"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tcpOnlySrv.Close()
	tsBound, err := tcpOnlySrv.Start()
	if err != nil {
		t.Fatal(err)
	}
	fbCli, err := New(&config.Config{
		Mode:     "client",
		Inbounds: []config.Inbound{{Tag: "m2", Type: "mixed", Listen: "127.0.0.1:0"}},
		Outbounds: []config.Outbound{{
			Tag: "proxy", Type: "kpp", Transport: "auto", Fingerprint: "firefox",
			Server: tsBound["kpp-tls"], ServerName: "localhost", PSK: psk, Insecure: true,
		}},
		Route: config.Route{Final: "proxy"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fbCli.Close()
	fcBound, err := fbCli.Start()
	if err != nil {
		t.Fatal(err)
	}
	c2, err := net.DialTimeout("tcp", fcBound["m2"], 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_, _ = c2.Write([]byte("CONNECT " + tcpTarget + " HTTP/1.1\r\nHost: " + tcpTarget + "\r\n\r\n"))
	br2 := bufio.NewReader(c2)
	st2, err := br2.ReadString('\n')
	if err != nil || !strings.Contains(st2, "200") {
		t.Fatalf("auto fallback to uTLS TCP failed: %q err=%v", st2, err)
	}
	for {
		line, _ := br2.ReadString('\n')
		if line == "\r\n" || line == "\n" || line == "" {
			break
		}
	}
	msg2 := []byte("auto-fallback-utls-ok")
	_, _ = c2.Write(msg2)
	got2 := make([]byte, len(msg2))
	if _, err := io.ReadFull(br2, got2); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msg2, got2) {
		t.Fatalf("fallback echo mismatch: got %q", got2)
	}
}
