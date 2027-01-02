package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"reflect"
	"sort"

	"github.com/psprt/kwik/pkg/config"
)

// diffEntry describes one structural JSON configuration difference.
type diffEntry struct {
	Op     string `json:"op"` // "+", "-", "~"
	Path   string `json:"path"`
	Before any    `json:"before,omitempty"`
	After  any    `json:"after,omitempty"`
}

func parseJSONCToAny(raw []byte) (any, error) {
	clean, err := config.StripJSONC(raw)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(clean, &v); err != nil {
		return nil, err
	}
	return v, nil
}

func computeDiff(path string, a, b any, out *[]diffEntry) {
	if reflect.DeepEqual(a, b) {
		return
	}
	ma, aIsMap := a.(map[string]any)
	mb, bIsMap := b.(map[string]any)
	if aIsMap && bIsMap {
		keys := make([]string, 0, len(ma)+len(mb))
		seen := make(map[string]bool, len(ma)+len(mb))
		for k := range ma {
			keys = append(keys, k)
			seen[k] = true
		}
		for k := range mb {
			if !seen[k] {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			sub := k
			if path != "" {
				sub = path + "." + k
			}
			va, okA := ma[k]
			vb, okB := mb[k]
			switch {
			case okA && !okB:
				*out = append(*out, diffEntry{Op: "-", Path: sub, Before: va})
			case !okA && okB:
				*out = append(*out, diffEntry{Op: "+", Path: sub, After: vb})
			default:
				computeDiff(sub, va, vb, out)
			}
		}
		return
	}

	sa, aIsSlice := a.([]any)
	sb, bIsSlice := b.([]any)
	if aIsSlice && bIsSlice {
		maxLen := len(sa)
		if len(sb) > maxLen {
			maxLen = len(sb)
		}
		for i := 0; i < maxLen; i++ {
			sub := fmt.Sprintf("%s[%d]", path, i)
			switch {
			case i >= len(sa):
				*out = append(*out, diffEntry{Op: "+", Path: sub, After: sb[i]})
			case i >= len(sb):
				*out = append(*out, diffEntry{Op: "-", Path: sub, Before: sa[i]})
			default:
				computeDiff(sub, sa[i], sb[i], out)
			}
		}
		return
	}

	*out = append(*out, diffEntry{Op: "~", Path: path, Before: a, After: b})
}

func formatDiffVal(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(b)
}

func runDiffCommand(args []string) {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	cfgPath := fs.String("c", "", "base JSONC config file for profile/override comparison")
	profile := fs.String("profile", "", "compare base config against this merged profile")
	profileA := fs.String("profile-a", "", "left profile name (requires -c)")
	profileB := fs.String("profile-b", "", "right profile name (requires -c)")
	rawJSON := fs.Bool("json", false, "emit diff entries as JSON array")
	exitCode := fs.Bool("exit-code", false, "exit with status 1 if differences exist")
	var sets stringSliceFlag
	fs.Var(&sets, "set", "override key=value applied to right-hand side (repeatable)")
	_ = fs.Parse(args)

	var (
		rawA, rawB []byte
		err        error
	)
	if *cfgPath != "" {
		base, rerr := os.ReadFile(*cfgPath)
		if rerr != nil {
			log.Fatalf("diff read %s: %v", *cfgPath, rerr)
		}
		rawA = base
		if *profileA != "" {
			rawA, err = config.ApplyProfile(base, *profileA)
			if err != nil {
				log.Fatalf("diff apply profile-a %q: %v", *profileA, err)
			}
		}
		rawB = base
		targetProfile := *profileB
		if targetProfile == "" {
			targetProfile = *profile
		}
		if targetProfile != "" {
			rawB, err = config.ApplyProfile(base, targetProfile)
			if err != nil {
				log.Fatalf("diff apply profile %q: %v", targetProfile, err)
			}
		}
		if len(sets) > 0 {
			rawB, err = config.ApplyOverrides(rawB, sets)
			if err != nil {
				log.Fatalf("diff apply --set overrides: %v", err)
			}
		}
	} else {
		if fs.NArg() != 2 {
			log.Fatal("usage: kwik diff [-json] [-exit-code] (<a.jsonc> <b.jsonc> | -c <cfg.jsonc> [-profile p | -profile-a a -profile-b b] [-set k=v])")
		}
		rawA, err = os.ReadFile(fs.Arg(0))
		if err != nil {
			log.Fatalf("diff read %s: %v", fs.Arg(0), err)
		}
		rawB, err = os.ReadFile(fs.Arg(1))
		if err != nil {
			log.Fatalf("diff read %s: %v", fs.Arg(1), err)
		}
	}

	valA, err := parseJSONCToAny(rawA)
	if err != nil {
		log.Fatalf("diff parse left config: %v", err)
	}
	valB, err := parseJSONCToAny(rawB)
	if err != nil {
		log.Fatalf("diff parse right config: %v", err)
	}

	entries := make([]diffEntry, 0)
	computeDiff("", valA, valB, &entries)

	if *rawJSON {
		b, _ := json.MarshalIndent(entries, "", "  ")
		fmt.Println(string(b))
	} else if len(entries) == 0 {
		fmt.Println("(no differences)")
	} else {
		for _, e := range entries {
			switch e.Op {
			case "+":
				fmt.Printf("+ %s = %s\n", e.Path, formatDiffVal(e.After))
			case "-":
				fmt.Printf("- %s = %s\n", e.Path, formatDiffVal(e.Before))
			case "~":
				fmt.Printf("~ %s: %s -> %s\n", e.Path, formatDiffVal(e.Before), formatDiffVal(e.After))
			}
		}
	}
	if *exitCode && len(entries) > 0 {
		os.Exit(1)
	}
}
