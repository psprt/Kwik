package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"net/http"
)

func TestHTTPUpgradeBidirectional(t *testing.T) {
	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	payload := make([]byte, 80*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		sc, path, err := AcceptHTTPUpgrade(sSide)
		if err != nil {
			errCh <- err
			return
		}
		if path != "/hu-test" {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		_, err = io.Copy(sc, sc)
		errCh <- err
	}()

	cc, err := DialHTTPUpgrade(cSide, "example.com", "/hu-test")
	if err != nil {
		t.Fatalf("DialHTTPUpgrade: %v", err)
	}

	go func() {
		_, _ = cc.Write(payload)
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(cc, got); err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("httpupgrade payload mismatch")
	}
	_ = cc.Close()
	select {
	case <-errCh:
	case <-time.After(2 * time.Second):
	}
}

func TestGRPCBidirectionalStream(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	h2s := &http2.Server{}
	srv := &http.Server{
		Handler: h2c.NewHandler(NewGRPCHandler("CustomGun", func(c net.Conn) {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}), h2s),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	raw, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cc, err := DialGRPC(ctx, raw, "example.com", "CustomGun")
	if err != nil {
		t.Fatalf("DialGRPC: %v", err)
	}
	defer cc.Close()

	payload := make([]byte, 96*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = cc.Write(payload)
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(cc, got); err != nil {
		t.Fatalf("grpc ReadFull: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("grpc bidirectional payload mismatch")
	}
}
