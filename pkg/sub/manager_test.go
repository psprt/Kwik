package sub

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/psprt/kwik/pkg/config"
)

func TestSubscriptionManagerRollbackOnBadUpdate(t *testing.T) {
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fail.Load() {
			_, _ = w.Write([]byte("not-a-valid-subscription"))
			return
		}
		_, _ = w.Write([]byte("ss://YWVzLTEyOC1nY206c2VjcmV0@1.2.3.4:8388#node-1\n"))
	}))
	defer srv.Close()

	cachePath := filepath.Join(t.TempDir(), "sub.txt")
	mgr := NewManager([]config.SubscriptionConfig{
		{Tag: "demo", URL: srv.URL, CachePath: cachePath},
	})

	// 1. Valid refresh succeeds and writes cache atomically.
	nodes, err := mgr.Refresh(context.Background(), "demo")
	if err != nil || len(nodes) != 1 {
		t.Fatalf("first refresh failed: err=%v nodes=%d", err, len(nodes))
	}

	// 2. Broken upstream payload MUST retain last-known-good node & mark RolledBack.
	fail.Store(true)
	kept, err := mgr.Refresh(context.Background(), "demo")
	if err == nil {
		t.Fatal("expected parse error on corrupted payload")
	}
	if len(kept) != 1 {
		t.Fatalf("expected rollback to keep 1 node, got %d", len(kept))
	}
	st := mgr.Status()
	if len(st) != 1 || !st[0].RolledBack || st[0].NodeCount != 1 {
		t.Fatalf("unexpected feed status after rollback: %+v", st)
	}
}
