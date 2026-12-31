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
}
