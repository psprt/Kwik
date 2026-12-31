//go:build windows

package main

import "github.com/psprt/kwik/pkg/engine"

func setupReloadSignal(_ *engine.Engine) func() {
	return func() {}
}
