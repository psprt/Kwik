package libkwik

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/engine"
	"github.com/psprt/kwik/pkg/sub"
	"github.com/psprt/kwik/pkg/tun"
)

// SocketProtector is implemented by Android VpnService.protect(int fd) via gomobile.
type SocketProtector interface {
	Protect(fd int32) bool
}

var (
	mu     sync.Mutex
	active *engine.Engine
)

// StartEngine parses JSONC config, registers Android VpnService socket protection,
// starts Kwik, and optionally attaches a TUN stack directly to tunFD (OpenFromFD).
func StartEngine(configJSONC string, tunFD int32, protector SocketProtector) error {
	mu.Lock()
	defer mu.Unlock()
	if active != nil {
		_ = active.Close()
		active = nil
	}

	if protector != nil {
		tun.SetSocketProtector(func(fd int) error {
			if !protector.Protect(int32(fd)) {
				return errors.New("socket protect rejected by Android VpnService")
			}
			return nil
		})
	} else {
		tun.SetSocketProtector(nil)
	}

	cfg, err := config.Parse([]byte(configJSONC))
	if err != nil {
		return err
	}
	eng, err := engine.New(cfg)
	if err != nil {
		return err
	}
	if _, err := eng.Start(); err != nil {
		_ = eng.Close()
		return err
	}

	if tunFD >= 0 {
		dev, err := tun.OpenFromFD(int(tunFD), "kwik-android0", 1500, false)
		if err != nil {
			_ = eng.Close()
			return err
		}
		if _, err := eng.StartTUNWithDevice(config.Inbound{
			Tag:   "tun-android",
			Type:  "tun",
			MTU:   1500,
			Sniff: true,
		}, dev); err != nil {
			_ = dev.Close()
			_ = eng.Close()
			return err
		}
	}

	active = eng
	return nil
}

// StopEngine shuts down the running Kwik engine instance cleanly.
func StopEngine() error {
	mu.Lock()
	eng := active
	active = nil
	mu.Unlock()
	if eng == nil {
		return nil
	}
	tun.SetSocketProtector(nil)
	return eng.Close()
}

// HealthJSON returns the engine health payload as a JSON string for Kotlin/Java UI.
func HealthJSON() string {
	mu.Lock()
	eng := active
	mu.Unlock()
	if eng == nil {
		return `{"ok":false,"running":false}`
	}
	b, _ := json.Marshal(eng.HealthJSON())
	return string(b)
}

// SelectOutbound switches the active member of a selector/fallback/urltest group.
func SelectOutbound(group, member string) error {
	mu.Lock()
	eng := active
	mu.Unlock()
	if eng == nil {
		return errors.New("kwik engine not running")
	}
	return eng.SelectOutbound(group, member)
}

// SetOutboundMode switches the active runtime outbound mode ("rule", "global", "direct", or custom).
func SetOutboundMode(mode string) error {
	mu.Lock()
	eng := active
	mu.Unlock()
	if eng == nil {
		return errors.New("kwik engine not running")
	}
	return eng.SetOutboundMode(mode)
}

// ReloadRules atomically reloads route rules and rule-sets without dropping connections.
func ReloadRules() error {
	mu.Lock()
	eng := active
	mu.Unlock()
	if eng == nil {
		return errors.New("kwik engine not running")
	}
	_, err := eng.ReloadRules(context.Background())
	return err
}

// FormatConfig formats a JSONC configuration string while preserving comments.
func FormatConfig(src string) (string, error) {
	out, err := config.FormatJSONC([]byte(src))
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// ValidateConfig checks JSONC syntax and Kwik config schema semantics.
func ValidateConfig(src string) error {
	cfg, err := config.Parse([]byte(src))
	if err != nil {
		return err
	}
	return cfg.Validate()
}

// ImportURI parses a share URI (ss://, hy2://, tuic://, anytls://, vless://, trojan://, kpp://, socks5://, http://, ssh://)
// and returns a runnable Kwik config.Outbound JSON object string.
func ImportURI(uri string) (string, error) {
	node, err := sub.ParseURI(strings.TrimSpace(uri))
	if err != nil {
		return "", err
	}
	ob, err := node.ToOutbound(node.Name)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(ob)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ProbeGroup concurrently probes all members of groupTag on the running engine and returns JSON delay map.
func ProbeGroup(groupTag string) string {
	mu.Lock()
	eng := active
	mu.Unlock()
	if eng == nil {
		return `{"ok":false,"error":"engine not running"}`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	delays := eng.ProbeGroup(ctx, groupTag, "")
	b, _ := json.Marshal(map[string]any{"ok": true, "group": groupTag, "delays": delays})
	return string(b)
}

// DoctorJSON runs end-to-end diagnostics for host:port on the running engine.
func DoctorJSON(host string, port int32) string {
	mu.Lock()
	eng := active
	mu.Unlock()
	if eng == nil {
		return `{"ok":false,"diagnosis":"engine not running"}`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, _ := json.Marshal(eng.DoctorJSON(ctx, host, uint16(port)))
	return string(b)
}
