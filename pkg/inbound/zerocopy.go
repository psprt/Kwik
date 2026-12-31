package inbound

import (
	"io"
	"net"
	"sync"
)

var relayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

type netConnUnwrapper interface {
	NetConn() net.Conn
}

type rawUnwrapper interface {
	Unwrap() io.ReadWriteCloser
}

func unwrapTCPConn(rw io.ReadWriteCloser) (*net.TCPConn, bool) {
	cur := any(rw)
	for i := 0; i < 4; i++ {
		if tc, ok := cur.(*net.TCPConn); ok {
			return tc, true
		}
		if u, ok := cur.(netConnUnwrapper); ok {
			if next := u.NetConn(); next != nil {
				cur = next
				continue
			}
		}
		if u, ok := cur.(rawUnwrapper); ok {
			if next := u.Unwrap(); next != nil {
				cur = next
				continue
			}
		}
		break
	}
	return nil, false
}

func copyStream(dst, src io.ReadWriteCloser) (int64, error) {
	// When both endpoints unwrap to *net.TCPConn, pass raw *net.TCPConn directly to
	// io.Copy so Go's stdlib invokes Linux splice(2) kernel-to-kernel zero-copy.
	if dt, dok := unwrapTCPConn(dst); dok {
		if st, sok := unwrapTCPConn(src); sok {
			return io.Copy(dt, st)
		}
	}
	bp := relayBufPool.Get().(*[]byte)
	defer relayBufPool.Put(bp)
	return io.CopyBuffer(dst, src, *bp)
}

func closeWriteIfPossible(w io.ReadWriteCloser) bool {
	if cw, ok := w.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return true
	}
	if tc, ok := unwrapTCPConn(w); ok {
		_ = tc.CloseWrite()
		return true
	}
	return false
}

// RelayBidirectional relays traffic between a and b concurrently, using Linux splice(2)
// zero-copy when both sides are raw TCP sockets and 64 KiB pooled buffers otherwise.
func RelayBidirectional(a, b io.ReadWriteCloser) (up, down int64) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		up, _ = copyStream(b, a)
		if !closeWriteIfPossible(b) {
			_ = b.Close()
		}
	}()
	go func() {
		defer wg.Done()
		down, _ = copyStream(a, b)
		if tc, ok := unwrapTCPConn(a); ok {
			_ = tc.CloseWrite()
		} else {
			_ = a.Close()
		}
	}()
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
	return up, down
}
