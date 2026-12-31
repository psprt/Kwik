package libkwik

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/engine"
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
