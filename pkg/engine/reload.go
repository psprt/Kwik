package engine

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/router"
)

// ReloadResult summarizes an atomic route & rule-set hot-reload.
type ReloadResult struct {
	OK          bool   `json:"ok"`
	ReloadCount uint64 `json:"reload_count"`
	RuleSets    int    `json:"rule_sets"`
	Rules       int    `json:"rules"`
	DurationMS  int64  `json:"duration_ms"`
	Error       string `json:"error,omitempty"`
}

// SetConfigPath records the source JSONC config file path for SIGHUP / WatchConfig / /reload.
func (e *Engine) SetConfigPath(path string) {
	e.mu.Lock()
	e.cfgPath = path
	e.mu.Unlock()
}

// ReloadRules reloads rule_sets (and route rules if a config path is configured)
// and atomically swaps the live Router pointer with zero connection drop.
func (e *Engine) ReloadRules(_ context.Context) (ReloadResult, error) {
	start := time.Now()
	e.mu.Lock()
	cfgPath := e.cfgPath
	routeCfg := e.cfg.Route
	e.mu.Unlock()

	if cfgPath != "" {
		newCfg, err := config.LoadFile(cfgPath)
		if err != nil {
			e.lastReloadErr.Store(err.Error())
			return ReloadResult{OK: false, Error: err.Error(), DurationMS: time.Since(start).Milliseconds()}, err
		}
		routeCfg = newCfg.Route
	}

	sets, err := loadRuleSets(routeCfg.RuleSets)
	if err != nil {
		e.lastReloadErr.Store(err.Error())
		return ReloadResult{OK: false, Error: err.Error(), DurationMS: time.Since(start).Milliseconds()}, err
	}
	newRT, err := router.NewWithRuleSets(routeCfg, sets)
	if err != nil {
		e.lastReloadErr.Store(err.Error())
		return ReloadResult{OK: false, Error: err.Error(), DurationMS: time.Since(start).Milliseconds()}, err
	}

	e.rt.Store(newRT)
	e.mu.Lock()
	e.cfg.Route = routeCfg
	e.mu.Unlock()
	cnt := e.reloadCount.Add(1)
	e.lastReloadAt.Store(time.Now().Format(time.RFC3339))
	e.lastReloadErr.Store("")

	res := ReloadResult{
		OK:          true,
		ReloadCount: cnt,
		RuleSets:    len(routeCfg.RuleSets),
		Rules:       len(routeCfg.Rules),
		DurationMS:  time.Since(start).Milliseconds(),
	}
	if e.tracker != nil {
		e.tracker.Publish(TrackerEvent{Type: "reload", Data: res})
	}
	log.Printf("[kwik] rules reloaded (#%d): %d rule_sets, %d rules in %dms", cnt, res.RuleSets, res.Rules, res.DurationMS)
	return res, nil
}

// startReloadLoops launches optional periodic remote rule-set refresh and config mtime watcher.
func (e *Engine) startReloadLoops() {
	if e.cfg.Route.RuleSetUpdateSec > 0 {
		interval := time.Duration(e.cfg.Route.RuleSetUpdateSec) * time.Second
		if interval < 10*time.Second {
			interval = 10 * time.Second
		}
		go func() {
			tk := time.NewTicker(interval)
			defer tk.Stop()
			for {
				select {
				case <-e.stopCh:
					return
				case <-tk.C:
					if _, err := e.ReloadRules(context.Background()); err != nil {
						log.Printf("[kwik] scheduled rule reload failed: %v", err)
					}
				}
			}
		}()
	}
	if e.cfg.Route.WatchConfig {
		go func() {
			var lastMod time.Time
			e.mu.Lock()
			p := e.cfgPath
			e.mu.Unlock()
			if p != "" {
				if fi, err := os.Stat(p); err == nil {
					lastMod = fi.ModTime()
				}
			}
			tk := time.NewTicker(3 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-e.stopCh:
					return
				case <-tk.C:
					e.mu.Lock()
					curPath := e.cfgPath
					e.mu.Unlock()
					if curPath == "" {
						continue
					}
					fi, err := os.Stat(curPath)
					if err != nil {
						continue
					}
					if !lastMod.IsZero() && fi.ModTime().After(lastMod) {
						lastMod = fi.ModTime()
						if _, rerr := e.ReloadRules(context.Background()); rerr != nil {
							log.Printf("[kwik] watch config reload failed: %v", rerr)
						}
					} else if lastMod.IsZero() {
						lastMod = fi.ModTime()
					}
				}
			}
		}()
	}
}

func (e *Engine) reloadStatusMap() map[string]any {
	lastAt, _ := e.lastReloadAt.Load().(string)
	lastErr, _ := e.lastReloadErr.Load().(string)
	return map[string]any{
		"count":       e.reloadCount.Load(),
		"last_at":     lastAt,
		"last_error":  lastErr,
		"watch":       e.cfg.Route.WatchConfig,
		"update_sec":  e.cfg.Route.RuleSetUpdateSec,
		"config_path": fmt.Sprintf("%s", e.cfgPath),
	}
}
