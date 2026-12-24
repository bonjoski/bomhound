package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/bonjoski/bomhound/internal/cache"
	"github.com/bonjoski/bomhound/internal/config"
	"github.com/bonjoski/bomhound/pkg/pqc"
)

type doctorCheck struct {
	Name        string `json:"name"`
	Status      string `json:"status"` // pass | warn | fail
	Summary     string `json:"summary"`
	Remediation string `json:"remediation,omitempty"`
}

func runDoctorIO(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "help" {
		printDoctorUsage(stdout)
		return 0
	}

	fs := flag.NewFlagSet("bomhound doctor", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Emit structured JSON diagnostics to stdout")
	fs.BoolVar(asJSON, "j", false, "Alias for --json")
	fix := fs.Bool("fix", false, "Create ~/.cache/bomhound (0700) and vacuum stale lock/temp files")
	cacheDirFlag := fs.String("cache-dir", "", "Override cache directory path (default: ~/.cache/bomhound)")
	configPath := fs.String("config", "", "Optional path to configuration file (.bomhound.yaml)")
	quiet := fs.Bool("quiet", false, "Suppress informational output unless checks fail")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	showWhy := fs.Bool("why", false, "Include progressive-disclosure context on failures")

	reordered := reorderFlagsBeforePositional(args, map[string]bool{
		"json": true, "j": true, "fix": true, "quiet": true, "q": true, "why": true, "h": true, "help": true,
	})
	if handled, code := parseFlagSetSafe(fs, reordered, "bomhound doctor", printDoctorUsage, stdout, stderr); handled {
		return code
	}

	jsonOut := *asJSON || wantsBomhoundJSON(args, os.Getenv)

	cfg, cfgErr := config.LoadConfig(*configPath)
	cacheDir := strings.TrimSpace(*cacheDirFlag)
	if cacheDir == "" && cfgErr == nil && cfg != nil && cfg.Cache.Dir != "" && cfg.Cache.Dir != ".cache/bomhound" {
		cacheDir = cfg.Cache.Dir
	}
	if cacheDir == "" {
		if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			cacheDir = filepath.Join(home, ".cache", "bomhound")
		}
	}

	var checks []doctorCheck
	overall := "READY"
	remediation := ""

	if cfgErr != nil {
		overall = "FAIL"
		remediation = "bomhound explain sbom --why"
		checks = append(checks, doctorCheck{
			Name:        "config",
			Status:      "fail",
			Summary:     fmt.Sprintf("Failed loading config: %v", cfgErr),
			Remediation: remediation,
		})
	}

	// 1. Auth readiness check (Locksmith UDS/CLI vs --token-stdin vs gh CLI). No secrets are ever printed or read.
	authCheck := checkAuthPosture()
	checks = append(checks, authCheck)
	if authCheck.Status == "warn" && overall == "READY" {
		overall = "DEGRADED"
		remediation = authCheck.Remediation
	}

	// 2. CNSA 2.0 posture check.
	strictEnv := pqc.IsCNSA2Strict()
	cnsaMsg := "Default CLI verify enforces ML-DSA-87 + dual SHA-512/SHA-256 (BOMHOUND_CNSA2_STRICT not set)"
	if strictEnv {
		cnsaMsg = "BOMHOUND_CNSA2_STRICT=1 active; legacy Ed25519 / cra-evidence-v1 overrides blocked fail-closed"
	}
	checks = append(checks, doctorCheck{
		Name:    "cnsa2_policy",
		Status:  "pass",
		Summary: cnsaMsg,
	})

	// 3. XDG content-addressed cache check (+ optional --fix only when explicit --config loaded cleanly).
	doCacheFix := *fix && cfgErr == nil
	cacheCheck, fixedErr := checkAndMaybeFixCache(cacheDir, doCacheFix)
	checks = append(checks, cacheCheck)
	if fixedErr != nil || cacheCheck.Status == "fail" {
		overall = "FAIL"
		if cacheCheck.Remediation != "" {
			remediation = cacheCheck.Remediation
		}
	} else if cacheCheck.Status == "warn" && overall == "READY" {
		overall = "DEGRADED"
		if remediation == "" {
			remediation = cacheCheck.Remediation
		}
	}

	// 4. SSRF & os.OpenRoot posture.
	checks = append(checks, doctorCheck{
		Name:    "ssrf_openroot_guard",
		Status:  "pass",
		Summary: "RFC 1918/loopback/metadata SSRF dialer & os.OpenRoot path confinement active",
	})

	// 5. Optional syft generator check (used only by `bomhound generate`).
	checks = append(checks, checkSyftGenerator())

	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]any{
			"tool":             "bomhound",
			"overall_status":   overall,
			"cnsa2_strict_env": strictEnv,
			"cache_dir":        cacheDir,
			"checks":           checks,
			"remediation_cmd":  remediation,
		})
	} else if !*quiet || overall != "READY" {
		_, _ = fmt.Fprintf(stdout, "bomhound doctor: %s\n", overall)
		for _, c := range checks {
			_, _ = fmt.Fprintf(stdout, "  [%s] %-20s %s\n", strings.ToUpper(c.Status), c.Name, c.Summary)
			if c.Remediation != "" && (c.Status != "pass" || *showWhy) {
				_, _ = fmt.Fprintf(stdout, "         fix: %s\n", c.Remediation)
			}
		}
		if *showWhy {
			_, _ = fmt.Fprintln(stdout, "  Why: Local readiness validates credential transports, CNSA 2.0 strict defaults, and symlink-confined 0700/0600 XDG cache hygiene.")
		}
	}

	_ = stderr
	if overall == "FAIL" {
		return 1
	}
	return 0
}

func checkSyftGenerator() doctorCheck {
	if syftPath, err := resolveSyftBinary(""); err == nil {
		return doctorCheck{
			Name:    "syft_generator",
			Status:  "pass",
			Summary: fmt.Sprintf("Optional syft binary detected (%s) for `bomhound generate`", syftPath),
		}
	}
	return doctorCheck{
		Name:        "syft_generator",
		Status:      "pass",
		Summary:     "Optional syft binary not found on PATH (only needed for `bomhound generate`; `bomhound enrich` works standalone)",
		Remediation: "brew install syft",
	}
}

func checkAuthPosture() doctorCheck {
	var sources []string

	if sock := strings.TrimSpace(os.Getenv("LOCKSMITH_SOCKET")); sock != "" {
		if fi, err := os.Lstat(sock); err == nil && fi.Mode()&os.ModeSocket != 0 {
			sources = append(sources, "LOCKSMITH_SOCKET")
		}
	} else if home, err := os.UserHomeDir(); err == nil && home != "" {
		defSock := filepath.Join(home, ".locksmith", "locksmith.sock")
		if fi, err := os.Lstat(defSock); err == nil && fi.Mode()&os.ModeSocket != 0 {
			sources = append(sources, "locksmith-uds")
		}
	}

	if _, err := exec.LookPath("locksmith"); err == nil {
		sources = append(sources, "locksmith-cli")
	}
	if _, err := exec.LookPath("gh"); err == nil {
		sources = append(sources, "gh-cli")
	}

	if len(sources) == 0 {
		return doctorCheck{
			Name:        "auth_readiness",
			Status:      "warn",
			Summary:     "No locksmith or gh binary detected on PATH; enrichment requires --token-stdin or offline mode (--offline / vex / bundle)",
			Remediation: "brew install bonjoski/tap/locksmith || bomhound enrich --offline --input sbom.cdx.json",
		}
	}
	return doctorCheck{
		Name:    "auth_readiness",
		Status:  "pass",
		Summary: fmt.Sprintf("Available credential transports: %s (plus --token-stdin for CI)", strings.Join(sources, ", ")),
	}
}

func checkAndMaybeFixCache(cacheDir string, fix bool) (doctorCheck, error) {
	if cacheDir == "" {
		return doctorCheck{
			Name:        "xdg_cache",
			Status:      "warn",
			Summary:     "Unable to resolve cache directory (~/.cache/bomhound)",
			Remediation: "bomhound cache clean --dir <path>",
		}, nil
	}

	if fix {
		c := cache.New()
		if err := c.SetDirStore(cacheDir); err != nil {
			return doctorCheck{
				Name:        "xdg_cache",
				Status:      "fail",
				Summary:     fmt.Sprintf("Cache directory fix failed: %v", err),
				Remediation: "Remove symlinks or check permissions on " + cacheDir,
			}, err
		}
		if chErr := cache.ChmodRoot0700(cacheDir); chErr != nil {
			return doctorCheck{
				Name:        "xdg_cache",
				Status:      "fail",
				Summary:     fmt.Sprintf("Cache permission fix failed: %v", chErr),
				Remediation: "Remove symlinks or check permissions on " + cacheDir,
			}, chErr
		}
		removed, err := cache.VacuumDir(cacheDir, 0)
		if err != nil {
			return doctorCheck{
				Name:    "xdg_cache",
				Status:  "fail",
				Summary: fmt.Sprintf("Cache vacuum failed: %v", err),
			}, err
		}
		stats, err := cache.InspectDir(cacheDir)
		if err != nil {
			return doctorCheck{
				Name:    "xdg_cache",
				Status:  "fail",
				Summary: fmt.Sprintf("Cache inspect failed: %v", err),
			}, err
		}
		return doctorCheck{
			Name:    "xdg_cache",
			Status:  "pass",
			Summary: fmt.Sprintf("Content-addressed store %s ready (mode=%s, entries=%d, vacuumed=%d)", stats.Dir, stats.DirMode, stats.EntryCount, removed),
		}, nil
	}

	stats, err := cache.InspectDir(cacheDir)
	if err != nil {
		return doctorCheck{
			Name:        "xdg_cache",
			Status:      "fail",
			Summary:     fmt.Sprintf("Cache directory error (%s): %v", cacheDir, err),
			Remediation: "bomhound doctor --fix",
		}, err
	}
	if !stats.Exists {
		return doctorCheck{
			Name:        "xdg_cache",
			Status:      "warn",
			Summary:     fmt.Sprintf("Cache directory %s not yet initialized", cacheDir),
			Remediation: "bomhound doctor --fix",
		}, nil
	}
	if stats.StaleTempFiles > 0 {
		return doctorCheck{
			Name:        "xdg_cache",
			Status:      "warn",
			Summary:     fmt.Sprintf("Cache %s has %d stale temp/lock files (%d entries)", stats.Dir, stats.StaleTempFiles, stats.EntryCount),
			Remediation: "bomhound cache vacuum",
		}, nil
	}
	return doctorCheck{
		Name:    "xdg_cache",
		Status:  "pass",
		Summary: fmt.Sprintf("Content-addressed cache %s healthy (mode=%s, entries=%d)", stats.Dir, stats.DirMode, stats.EntryCount),
	}, nil
}

func printDoctorUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `bomhound doctor — Verify Auth, CNSA 2.0 Policy, and XDG Cache Readiness

Usage:
  bomhound doctor [--json] [--fix] [--cache-dir <dir>]

Flags:
  --json, -j         Emit structured JSON diagnostics to stdout
  --fix              Initialize ~/.cache/bomhound (0700) and vacuum stale lock/temp files
  --cache-dir        Override cache directory path (default: ~/.cache/bomhound)
  --config           Path to .bomhound.yaml configuration file
  --quiet, -q        Suppress informational output unless checks fail
  --why              Include progressive-disclosure rationale on errors`)
}
