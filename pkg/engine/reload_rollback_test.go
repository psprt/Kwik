package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/psprt/kwik/pkg/config"
)

func TestReloadDryRunRollbackKeepsOldRouter(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "kwik.jsonc")
	initial := `{
		"mode": "client",
		"inbounds": [ { "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:0" } ],
		"outbounds": [
			{ "tag": "direct", "type": "direct" },
			{ "tag": "block", "type": "block" }
		],
		"route": {
			"rules": [ { "domain_suffix": ["blocked.example"], "outbound": "block" } ],
			"final": "direct"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	eng.SetConfigSource(cfgPath, "", nil)

	evCh, unsub := eng.tracker.Subscribe()
	defer unsub()

	// 1. Invalid JSONC must fail and keep the existing active router intact.
	if err := os.WriteFile(cfgPath, []byte(`{ invalid jsonc`), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := eng.ReloadRules(context.Background())
	if err == nil || res.OK {
		t.Fatalf("expected reload failure on invalid JSONC, got res=%+v err=%v", res, err)
	}
	if got := eng.MatchRoute("blocked.example", 443, "tcp", ""); got != "block" {
		t.Fatalf("expected old route retained after invalid reload, got %q", got)
	}
	select {
	case ev := <-evCh:
		if ev.Type != "reload_error" {
			t.Fatalf("expected reload_error SSE event, got %q", ev.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for reload_error event")
	}

	// 2. Valid JSONC referencing an outbound tag missing from the live engine must fail dry-run rollback.
	badRef := `{
		"mode": "client",
		"inbounds": [ { "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:0" } ],
		"outbounds": [
			{ "tag": "direct", "type": "direct" },
			{ "tag": "ghost-ob", "type": "direct" }
		],
		"route": {
			"rules": [ { "domain_suffix": ["ok.example"], "outbound": "ghost-ob" } ],
			"final": "direct"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(badRef), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err := eng.ReloadRules(context.Background()); err == nil || res.OK {
		t.Fatalf("expected dry-run failure for unknown live outbound, got res=%+v err=%v", res, err)
	}
	if got := eng.MatchRoute("blocked.example", 443, "tcp", ""); got != "block" {
		t.Fatalf("expected old route retained after dry-run failure, got %q", got)
	}

	// 3. Valid reload updates router atomically.
	updated := `{
		"mode": "client",
		"inbounds": [ { "tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:0" } ],
		"outbounds": [
			{ "tag": "direct", "type": "direct" },
			{ "tag": "block", "type": "block" }
		],
		"route": {
			"rules": [ { "domain_suffix": ["new.example"], "outbound": "block" } ],
			"final": "direct"
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	if res, err := eng.ReloadRules(context.Background()); err != nil || !res.OK {
		t.Fatalf("expected valid reload success, got res=%+v err=%v", res, err)
	}
	if got := eng.MatchRoute("new.example", 443, "tcp", ""); got != "block" {
		t.Fatalf("expected new.example -> block after reload, got %q", got)
	}
	if got := eng.MatchRoute("blocked.example", 443, "tcp", ""); got != "direct" {
		t.Fatalf("expected blocked.example -> direct after reload, got %q", got)
	}
}
