package outbound

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/ktp"
	"github.com/psprt/kwik/pkg/transport"
)

func TestKTPExitOutboundEndToEndAndSSRF(t *testing.T) {
	// Start local TCP echo server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Start KTP/1 Exit Node with AllowLoopback=true for loopback echo test
	cfg := ktp.DefaultConfig()
	cfg.Listen = "127.0.0.1:0"
	cfg.AuthToken = "test-tok-123"
	cfg.ExitNode = ktp.ExitNodeConfig{
		Enabled:       true,
		AllowLoopback: true,
		MaxStreams:    16,
	}
	srv, err := ktp.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	exitAddr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ob, err := NewKTPExitOutbound(KTPExitOptions{
		Tag:    "home-exit",
		Server: exitAddr,
		Token:  "test-tok-123",
		Outer:  transport.OuterOptions{Transport: "ws"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. E2EE round-trip through /ktp-exit
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := ob.Dial(ctx, echoLn.Addr().String())
	if err != nil {
		t.Fatalf("KTPExitOutbound.Dial failed: %v", err)
	}
	defer conn.Close()

	msg := []byte("hello through KTP/1 Egress Exit Node!")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull failed: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: got %q want %q", got, msg)
	}

	// 2. Cloud metadata IP must ALWAYS be blocked even with AllowLoopback=true
	if _, err := ob.Dial(ctx, "169.254.169.254:80"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected metadata IP blocked, got err=%v", err)
	}

	// 3. Wrong token rejected
	badOB, _ := NewKTPExitOutbound(KTPExitOptions{
		Tag:    "bad-exit",
		Server: exitAddr,
		Token:  "wrong-tok",
		Outer:  transport.OuterOptions{Transport: "ws"},
	})
	if _, err := badOB.Dial(ctx, echoLn.Addr().String()); err == nil {
		t.Fatal("expected error with wrong token")
	}

	// 4. UDP-over-KTP Egress (UoT) end-to-end echo
	udpSrv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpSrv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpSrv.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpSrv.WriteTo(buf[:n], from)
		}
	}()
	uh, err := ob.OpenUDP(ctx)
	if err != nil {
		t.Fatalf("OpenUDP failed: %v", err)
	}
	defer uh.Close()
	uMsg := []byte("udp-over-ktp-egress")
	if err := uh.SendTo(udpSrv.LocalAddr().String(), uMsg); err != nil {
		t.Fatalf("UDP SendTo failed: %v", err)
	}
	fromAddr, gotUDP, err := uh.RecvFrom()
	if err != nil || !bytes.Equal(gotUDP, uMsg) || !strings.HasSuffix(fromAddr, udpSrv.LocalAddr().String()[strings.LastIndex(udpSrv.LocalAddr().String(), ":"):]) {
		t.Fatalf("UDP echo mismatch: from=%q got=%q err=%v", fromAddr, gotUDP, err)
	}

	// 5. KTP Shell (/ktp-ssh) named target tunnel & unknown target denial
	sshCfg := ktp.DefaultConfig()
	sshCfg.Listen = "127.0.0.1:0"
	sshCfg.Grants = []ktp.Grant{
		{ID: "shell-user", Secret: "ssh-secret", Scopes: []string{"ssh"}},
	}
	sshCfg.SSHTargets = []ktp.SSHTarget{
		{Name: "echo-box", Addr: echoLn.Addr().String()},
	}
	sshSrv, err := ktp.NewServer(sshCfg)
	if err != nil {
		t.Fatal(err)
	}
	sshAddr, err := sshSrv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer sshSrv.Close()

	sshConn, err := DialNamedSSH(ctx, KTPExitOptions{
		Tag:    "ssh-client",
		Server: sshAddr,
		Token:  "ssh-secret",
		Outer:  transport.OuterOptions{Transport: "ws"},
	}, "echo-box")
	if err != nil {
		t.Fatalf("DialNamedSSH failed: %v", err)
	}
	defer sshConn.Close()
	sMsg := []byte("SSH-2.0-KTP-Shell")
	if _, err := sshConn.Write(sMsg); err != nil {
		t.Fatal(err)
	}
	sGot := make([]byte, len(sMsg))
	if _, err := io.ReadFull(sshConn, sGot); err != nil || !bytes.Equal(sGot, sMsg) {
		t.Fatalf("SSH tunnel echo mismatch: got=%q err=%v", sGot, err)
	}
	if _, err := DialNamedSSH(ctx, KTPExitOptions{
		Tag:    "ssh-client",
		Server: sshAddr,
		Token:  "ssh-secret",
		Outer:  transport.OuterOptions{Transport: "ws"},
	}, "forbidden-box"); err == nil {
		t.Fatal("expected unknown SSH target rejected")
	}
}

func TestKTPDirectUpgradeAndFallback(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 1. Direct UDP enabled -> upgrades cleanly on loopback
	cfg := ktp.DefaultConfig()
	cfg.Listen = "127.0.0.1:0"
	cfg.AuthToken = "dir-tok"
	cfg.ExitNode = ktp.ExitNodeConfig{
		Enabled:       true,
		AllowLoopback: true,
		DirectEnabled: true,
		MaxStreams:    16,
	}
	srv, err := ktp.NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ob, err := NewKTPExitOutbound(KTPExitOptions{
		Tag:          "direct-exit",
		Server:       addr,
		Token:        "dir-tok",
		EnableDirect: true,
		Outer:        transport.OuterOptions{Transport: "ws"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := ob.DialTCP(ctx, echoLn.Addr().String())
	if err != nil {
		t.Fatalf("direct DialTCP failed: %v", err)
	}
	defer conn.Close()
	kc, ok := conn.(*ktpExitConn)
	if !ok || !kc.IsDirect() {
		t.Fatalf("expected KTP Direct UDP upgrade to succeed on loopback")
	}
	msg := []byte("hello-over-ktp-direct-udp")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("direct echo mismatch: got=%q err=%v", got, err)
	}

	// 2. Direct UDP disabled on server -> client gracefully falls back to WebSocket relay
	fbCfg := ktp.DefaultConfig()
	fbCfg.Listen = "127.0.0.1:0"
	fbCfg.AuthToken = "fb-tok"
	fbCfg.ExitNode = ktp.ExitNodeConfig{
		Enabled:       true,
		AllowLoopback: true,
		DirectEnabled: false,
	}
	fbSrv, err := ktp.NewServer(fbCfg)
	if err != nil {
		t.Fatal(err)
	}
	fbAddr, err := fbSrv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer fbSrv.Close()

	fbOB, _ := NewKTPExitOutbound(KTPExitOptions{
		Tag:          "fb-exit",
		Server:       fbAddr,
		Token:        "fb-tok",
		EnableDirect: true,
		Outer:        transport.OuterOptions{Transport: "ws"},
	})
	fbConn, err := fbOB.DialTCP(ctx, echoLn.Addr().String())
	if err != nil {
		t.Fatalf("fallback DialTCP failed: %v", err)
	}
	defer fbConn.Close()
	if fkc, ok := fbConn.(*ktpExitConn); !ok || fkc.IsDirect() {
		t.Fatalf("expected fallback to WS relay when direct disabled")
	}
	if _, err := fbConn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got2 := make([]byte, len(msg))
	if _, err := io.ReadFull(fbConn, got2); err != nil || !bytes.Equal(got2, msg) {
		t.Fatalf("fallback echo mismatch: got=%q err=%v", got2, err)
	}
}
