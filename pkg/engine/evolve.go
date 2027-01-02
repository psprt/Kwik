package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/psprt/kwik/pkg/config"
	"github.com/psprt/kwik/pkg/nlrule"
)

// EvolveRequest describes a natural-language intent-driven config evolution.
type EvolveRequest struct {
	Intent string `json:"intent"`
	Apply  bool   `json:"apply,omitempty"`
}

// EvolveResult reports the compiled rule, diff summary, and whether it was applied on disk & hot-reloaded.
type EvolveResult struct {
	OK          bool           `json:"ok"`
	Applied     bool           `json:"applied"`
	BackupPath  string         `json:"backup_path,omitempty"`
	Rule        *nlrule.Result `json:"rule,omitempty"`
	Summary     string         `json:"summary"`
	ConfigPath  string         `json:"config_path,omitempty"`
	ReloadError string         `json:"reload_error,omitempty"`
	Error       string         `json:"error,omitempty"`
}

// EvolveConfig compiles a natural-language intent into a route rule.
// When apply=true and cfgPath is set, it backs up the config, writes the updated JSONC/JSON,
// validates via dry-run, hot-reloads, and rolls back automatically on any failure.
func (e *Engine) EvolveConfig(ctx context.Context, req EvolveRequest) (EvolveResult, error) {
	intent := strings.TrimSpace(req.Intent)
	if intent == "" {
		return EvolveResult{Error: "intent is required"}, fmt.Errorf("intent is required")
	}
	compiled, err := nlrule.Compile(intent)
	if err != nil {
		return EvolveResult{Error: err.Error()}, err
	}
	res := EvolveResult{
		OK:         true,
		Rule:       &compiled,
		ConfigPath: e.cfgPath,
		Summary:    fmt.Sprintf("Compiled route rule -> outbound %q", compiled.Rule.Outbound),
	}
	if !req.Apply {
		return res, nil
	}
	if e.cfgPath == "" {
		res.OK = false
		res.Error = "no config file path associated with running engine"
		return res, fmt.Errorf("%s", res.Error)
	}

	origRaw, err := os.ReadFile(e.cfgPath)
	if err != nil {
		res.OK = false
		res.Error = fmt.Sprintf("read config: %v", err)
		return res, err
	}

	// Parse stripped JSON so we can safely prepend the compiled route rule.
	stripped, err := config.StripJSONC(origRaw)
	if err != nil {
		res.OK = false
		res.Error = fmt.Sprintf("strip jsonc: %v", err)
		return res, err
	}
	var doc map[string]any
	if err := json.Unmarshal(stripped, &doc); err != nil {
		res.OK = false
		res.Error = fmt.Sprintf("parse config: %v", err)
		return res, err
	}
	routeObj, _ := doc["route"].(map[string]any)
	if routeObj == nil {
		routeObj = make(map[string]any)
		doc["route"] = routeObj
	}
	var existingRules []any
	if cur, ok := routeObj["rules"].([]any); ok {
		existingRules = cur
	}
	newRuleRaw, err := json.Marshal(compiled.Rule)
	if err != nil {
		res.OK = false
		res.Error = err.Error()
		return res, err
	}
	var newRuleObj map[string]any
	if err := json.Unmarshal(newRuleRaw, &newRuleObj); err != nil {
		res.OK = false
		res.Error = err.Error()
		return res, err
	}
	routeObj["rules"] = append([]any{newRuleObj}, existingRules...)

	updatedRaw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		res.OK = false
		res.Error = err.Error()
		return res, err
	}

	// Dry-run validate before touching disk.
	diag := config.ValidateJSONCWithDiag(updatedRaw)
	if !diag.Valid {
		msg := diag.Error
		if msg == "" {
			msg = "dry-run validation failed"
		}
		res.OK = false
		res.Error = msg
		return res, fmt.Errorf("%s", msg)
	}

	backupPath := fmt.Sprintf("%s.bak.%s", e.cfgPath, time.Now().UTC().Format("20060102T150405Z"))
	if err := os.WriteFile(backupPath, origRaw, 0o600); err != nil {
		res.OK = false
		res.Error = fmt.Sprintf("write backup: %v", err)
		return res, err
	}
	res.BackupPath = backupPath

	tmpPath := e.cfgPath + ".evolve.tmp"
	if err := os.WriteFile(tmpPath, append(updatedRaw, '\n'), 0o600); err != nil {
		res.OK = false
		res.Error = fmt.Sprintf("write temp config: %v", err)
		return res, err
	}
	if err := os.Rename(tmpPath, e.cfgPath); err != nil {
		_ = os.Remove(tmpPath)
		res.OK = false
		res.Error = fmt.Sprintf("replace config: %v", err)
		return res, err
	}

	if _, rerr := e.ReloadRules(ctx); rerr != nil {
		// Automatic rollback on hot-reload failure.
		_ = os.WriteFile(e.cfgPath, origRaw, 0o600)
		res.OK = false
		res.Applied = false
		res.ReloadError = rerr.Error()
		res.Error = fmt.Sprintf("reload failed (rolled back): %v", rerr)
		return res, rerr
	}

	res.Applied = true
	res.Summary = fmt.Sprintf("Applied route rule -> outbound %q (backup: %s)", compiled.Rule.Outbound, backupPath)
	return res, nil
}
