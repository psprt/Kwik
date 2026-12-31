//go:build !windows

package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/psprt/kwik/pkg/engine"
)

func setupReloadSignal(eng *engine.Engine) func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				signal.Stop(ch)
				return
			case <-ch:
				res, err := eng.ReloadRules(context.Background())
				if err != nil {
					log.Printf("[kwik] SIGHUP reload failed: %v", err)
				} else {
					log.Printf("[kwik] SIGHUP reloaded #%d (%d rule_sets, %d rules in %dms)",
						res.ReloadCount, res.RuleSets, res.Rules, res.DurationMS)
				}
			}
		}
	}()
	return func() { close(done) }
}
