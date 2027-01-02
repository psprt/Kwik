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

// SetConfigSource records the source JSONC config file path plus profile/--set overrides
// so hot-reloads reproduce the exact startup configuration.
func (e *Engine) SetConfigSource(path, profile string, sets []string) {
	e.mu.Lock()
	e.cfgPath = path
	e.cfgProfile = profile
	if len(sets) > 0 {
		e.cfgSets = append([]string(nil), sets...)
	} else {
		e.cfgSets = nil
	}
	e.mu.Unlock()
}

func (e *Engine) failReload(start time.Time, err error) (ReloadResult, error) {
	msg := err.Error()
	e.lastReloadErr.Store(msg)
	res := ReloadResult{
		OK:         false,
		Error:      msg,
		DurationMS: time.Since(start).Milliseconds(),
	}
	if e.tracker != nil {
		e.tracker.Publish(TrackerEvent{Type: "reload_error", Data: res})
	}
	return res, err
}

func (e *Engine) validateRouteOutbounds(routeCfg config.Route) error {
	known := func(tag string) bool {
		if tag == "" {
			return true
		}
		switch tag {
		case "direct", "block", "reject":
			return true
		}
		if _, ok := e.outbounds[tag]; ok {
			return true
		}
		if _, ok := e.groups[tag]; ok {
			return true
		}
		return false
	}
	if routeCfg.Final != "" && !known(routeCfg.Final) {
		return fmt.Errorf("reload dry-run: route.final references unknown live outbound %q", routeCfg.Final)
	}
	for i, r := range routeCfg.Rules {
		if r.Outbound != "" && !known(r.Outbound) {
			return fmt.Errorf("reload dry-run: route.rules[%d] references unknown live outbound %q", i, r.Outbound)
		}
	}
	return nil
}

// ReloadRules reloads rule_sets (and route rules if a config path is configured)
// and atomically swaps the live Router pointer only after dry-run validation succeeds.
func (e *Engine) ReloadRules(_ context.Context) (ReloadResult, error) {
	start := time.Now()
	e.mu.Lock()
	cfgPath := e.cfgPath
	cfgProfile := e.cfgProfile
	cfgSets := append([]string(nil), e.cfgSets...)
	routeCfg := e.cfg.Route
	e.mu.Unlock()

	if cfgPath != "" {
		var (
			newCfg *config.Config
			err    error
		)
		if cfgProfile == "" && len(cfgSets) == 0 {
			newCfg, err = config.LoadFile(cfgPath)
		} else {
			raw, rerr := os.ReadFile(cfgPath)
			if rerr != nil {
				return e.failReload(start, rerr)
			}
			if cfgProfile != "" {
				raw, rerr = config.ApplyProfile(raw, cfgProfile)
				if rerr != nil {
					return e.failReload(start, rerr)
				}
			}
			if len(cfgSets) > 0 {
				raw, rerr = config.ApplyOverrides(raw, cfgSets)
				if rerr != nil {
					return e.failReload(start, rerr)
				}
			}
			newCfg, err = config.Parse(raw)
		}
		if err != nil {
			return e.failReload(start, err)
		}
		routeCfg = newCfg.Route
	}

	e.mu.Lock()
	refErr := e.validateRouteOutbounds(routeCfg)
	e.mu.Unlock()
	if refErr != nil {
		return e.failReload(start, refErr)
	}

	sets, err := loadRuleSets(routeCfg.RuleSets)
	if err != nil {
		return e.failReload(start, err)
	}
	newRT, err := router.NewWithRuleSets(routeCfg, sets)
	if err != nil {
		return e.failReload(start, err)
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
