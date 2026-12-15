package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/bomhound/internal/cache"
	"github.com/bonjoski/bomhound/internal/config"
	"github.com/bonjoski/bomhound/pkg/ux"
)

func runCacheIO(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (len(args) == 1 && isBomhoundHelpArg(args[0])) {
		printCacheUsage(stdout)
		return 0
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "inspect", "vacuum", "clean":
	default:
		asJSON := wantsBomhoundJSON(args, os.Getenv)
		showWhy := wantsBomhoundWhy(args)
		msg := fmt.Sprintf("Unknown cache subcommand %q (expected inspect, vacuum, or clean)", sub)
		if strings.HasPrefix(sub, "-") {
			msg = fmt.Sprintf("Specify cache subcommand (inspect, vacuum, clean) before flag %q", sub)
		}
		ffe := &ux.FixForwardError{
			Tool:           "bomhound",
			Code:           "BOMHOUND_CACHE_SUBCOMMAND",
			Summary:        msg,
			RemediationCmd: "bomhound cache inspect --json",
			WhyOneLiner:    "Bomhound manages a per-key content-addressed XDG cache under ~/.cache/bomhound/entries/.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 2
	}

	fs := flag.NewFlagSet("bomhound cache "+sub, flag.ContinueOnError)
	dirFlag := fs.String("dir", "", "Override cache directory path (default: ~/.cache/bomhound)")
	maxAge := fs.Duration("max-age", 0, "Optional maximum entry age for vacuum (e.g. 168h)")
	asJSON := fs.Bool("json", false, "Emit structured JSON output to stdout")
	fs.BoolVar(asJSON, "j", false, "Alias for --json")
	quiet := fs.Bool("quiet", false, "Suppress non-error human output")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	showWhy := fs.Bool("why", false, "Include progressive-disclosure context on errors")

	reordered := reorderFlagsBeforePositional(rest, map[string]bool{
		"json": true, "j": true, "quiet": true, "q": true, "why": true, "h": true, "help": true,
	})
	if handled, code := parseFlagSetSafe(fs, reordered, "bomhound cache "+sub, printCacheUsage, stdout, stderr); handled {
		return code
	}

	jsonOut := *asJSON || wantsBomhoundJSON(rest, os.Getenv)
	targetDir := strings.TrimSpace(*dirFlag)
	if targetDir == "" {
		if cfg, err := config.LoadConfig(""); err == nil && cfg != nil && cfg.Cache.Dir != "" {
			if cfg.Cache.Dir != ".cache/bomhound" {
				targetDir = cfg.Cache.Dir
			}
		}
		if targetDir == "" {
			if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
				targetDir = filepath.Join(home, ".cache", "bomhound")
			}
		}
	}
	if targetDir == "" {
		return emitFixForward(stderr, jsonOut, *showWhy, "BOMHOUND_CACHE_DIR_UNSET",
			"Cannot resolve cache directory (~/.cache/bomhound) when $HOME is unset",
			"bomhound cache "+sub+" --dir /path/to/cache",
			"Refusing to fall back to current working directory on cache operations.", "", 2)
	}

	switch sub {
	case "inspect":
		stats, err := cache.InspectDir(targetDir)
		if err != nil {
			ffe := &ux.FixForwardError{
				Tool:           "bomhound",
				Code:           "BOMHOUND_CACHE_ERROR",
				Summary:        fmt.Sprintf("Failed inspecting cache %s: %v", targetDir, err),
				RemediationCmd: "bomhound doctor --fix",
				ExitCode:       1,
			}
			_ = ffe.Render(stderr, jsonOut, *showWhy)
			return 1
		}
		if jsonOut {
			enc := json.NewEncoder(stdout)
			enc.SetEscapeHTML(false)
			_ = enc.Encode(stats)
			return 0
		}
		if !*quiet {
			_, _ = fmt.Fprintf(stdout, "Cache Directory: %s (exists=%t, mode=%s)\n", stats.Dir, stats.Exists, stats.DirMode)
			_, _ = fmt.Fprintf(stdout, "Content-Addressed Entries: %d (%d bytes, stale temp/locks=%d, expired negative=%d)\n",
				stats.EntryCount, stats.TotalBytes, stats.StaleTempFiles, stats.ExpiredNegative)
			if stats.LegacyCacheFile {
				_, _ = fmt.Fprintf(stdout, "Legacy cache.json present: %d bytes\n", stats.LegacyCacheBytes)
			}
		}
		return 0

	case "vacuum":
		removed, err := cache.VacuumDir(targetDir, *maxAge)
		if err != nil {
			ffe := &ux.FixForwardError{
				Tool:           "bomhound",
				Code:           "BOMHOUND_CACHE_ERROR",
				Summary:        fmt.Sprintf("Failed vacuuming cache %s: %v", targetDir, err),
				RemediationCmd: "bomhound doctor --fix",
				ExitCode:       1,
			}
			_ = ffe.Render(stderr, jsonOut, *showWhy)
			return 1
		}
		if jsonOut {
			enc := json.NewEncoder(stdout)
			enc.SetEscapeHTML(false)
			_ = enc.Encode(map[string]any{
				"status":          "ok",
				"action":          "vacuum",
				"dir":             targetDir,
				"max_age_seconds": int64((*maxAge) / time.Second),
				"removed":         removed,
			})
			return 0
		}
		if !*quiet {
			_, _ = fmt.Fprintf(stdout, "Vacuumed %d stale/expired cache item(s) in %s\n", removed, targetDir)
		}
		return 0

	case "clean":
		removed, err := cache.CleanDir(targetDir)
		if err != nil {
			ffe := &ux.FixForwardError{
				Tool:           "bomhound",
				Code:           "BOMHOUND_CACHE_ERROR",
				Summary:        fmt.Sprintf("Failed cleaning cache %s: %v", targetDir, err),
				RemediationCmd: "bomhound cache inspect",
				ExitCode:       1,
			}
			_ = ffe.Render(stderr, jsonOut, *showWhy)
			return 1
		}
		if jsonOut {
			enc := json.NewEncoder(stdout)
			enc.SetEscapeHTML(false)
			_ = enc.Encode(map[string]any{
				"status":  "ok",
				"action":  "clean",
				"dir":     targetDir,
				"removed": removed,
			})
			return 0
		}
		if !*quiet {
			_, _ = fmt.Fprintf(stdout, "Cleaned %d cache item(s) in %s\n", removed, targetDir)
		}
		return 0
	}
	return 0
}

func printCacheUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `bomhound cache — Inspect, Vacuum, or Clean the Content-Addressed XDG Cache

Usage:
  bomhound cache inspect [--dir <path>] [--json]
  bomhound cache vacuum  [--dir <path>] [--max-age 168h] [--json]
  bomhound cache clean   [--dir <path>] [--json]

Flags:
  --dir              Override cache directory path (default: ~/.cache/bomhound)
  --max-age          Max age threshold for vacuum (e.g. 168h)
  --json, -j         Emit structured JSON output to stdout
  --quiet, -q        Suppress non-error output
  --why              Include progressive-disclosure context on errors`)
}
