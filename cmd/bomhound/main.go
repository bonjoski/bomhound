//go:debug tlskex=no256ecc

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/bonjoski/bomhound/internal/auth"
	"github.com/bonjoski/bomhound/internal/cache"
	"github.com/bonjoski/bomhound/internal/config"
	"github.com/bonjoski/bomhound/internal/copyright"
	"github.com/bonjoski/bomhound/internal/enricher"
	"github.com/bonjoski/bomhound/internal/parser"
	"github.com/bonjoski/bomhound/internal/resolver"
	"github.com/bonjoski/bomhound/internal/safehttp"
	"github.com/bonjoski/bomhound/internal/utils"
	"github.com/bonjoski/bomhound/pkg/bomhound"
	"github.com/bonjoski/bomhound/pkg/epvp"
	"github.com/bonjoski/bomhound/pkg/ux"
	"golang.org/x/term"
)

func main() {
	// Direct slog output to Stderr so Stdout can be reserved exclusively for clean SBOM streams
	if logger, err := configureLogger("text", "info", os.Stderr); err == nil {
		slog.SetDefault(logger)
	}

	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func printRootUsage(w io.Writer, fs *flag.FlagSet) {
	_, _ = fmt.Fprintln(w, `bomhound — High-performance CycloneDX SBOM Legal Attribution & EU CRA Evidence Engine

Usage:
  bomhound [flags] <sbom-file-or-dir>
  cat sbom.json | bomhound [flags] > enriched.json
  bomhound <command> [flags]

Everyday Attribution:
  generate [flags]     Generate a CycloneDX SBOM via syft and enrich it in one command
  enrich [flags]       Enrich CycloneDX SBOMs with legal attribution and optional CycloneDX 1.6 AI-BOM metadata
  cache <subcmd>       Inspect, vacuum, or clean the per-key content-addressed XDG cache (~/.cache/bomhound)

CRA & VEX Attestation:
  vex [flags]          Generate, ML-DSA-87 DSSE-sign, and verify OpenVEX v0.2.0 statements (dual SHA-512+SHA-256)
  bundle [flags]       Assemble and verify offline EU CRA (BS EN 40000-1-1 / 1-2) lifecycle evidence bundles
  policy [subcmd]      Emit PPMS v1 manifest or validate EPVP v1 policy envelopes

Diagnose & Learn:
  doctor [flags]       Check Locksmith auth, CNSA 2.0 posture, and XDG cache health [--json] [--fix]
  explain [topic]      Explain attribution, cyclonedx, apache-4c, dmca-1202, or sbom (--why / --json)
  completion <shell>   Generate shell completion scripts (bash, zsh, fish)
  version              Print version information and exit

Start Here:
  1. bomhound doctor
  2. bomhound enrich --offline --input sbom.cdx.json --ai-bom .ai-bom.yaml --output enriched.cdx.json
  3. bomhound explain attribution --why

Exit Codes:
  0  ok | 1  runtime error | 2  usage/flag error | 5  compliance gate error | 10  verification/policy denial

Flags:`)
	if fs != nil {
		prev := fs.Output()
		fs.SetOutput(w)
		fs.PrintDefaults()
		fs.SetOutput(prev)
	}
}

func runCLI(cliArgs []string, stdin io.Reader, stdout, stderr io.Writer) int {
	lf, cliArgs, logErr := extractLogFlags(cliArgs)
	if logErr != nil {
		_, _ = fmt.Fprintf(stderr, "Error: %v\n", logErr)
		return 2
	}
	if lf.formatSet || lf.levelSet {
		logger, err := configureLoggerFromFlags(lf, stderr)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "Error: %v\n", err)
			return 2
		}
		slog.SetDefault(logger)
	}

	if preCode := startupPolicyPreflight(cliArgs, stderr); preCode != 0 {
		return preCode
	}

	if len(cliArgs) > 0 {
		switch cliArgs[0] {
		case "generate":
			return runGenerateIO(cliArgs[1:], stdin, stdout, stderr)
		case "enrich":
			return runEnrichIO(cliArgs[1:], stdin, stdout, stderr)
		case "vex":
			return runVEXIO(cliArgs[1:], stdout, stderr)
		case "bundle":
			return runBundleIO(cliArgs[1:], stdout, stderr)
		case "doctor":
			return runDoctorIO(cliArgs[1:], stdout, stderr)
		case "cache":
			return runCacheIO(cliArgs[1:], stdout, stderr)
		case "explain":
			return runExplain(cliArgs[1:], stdout, stderr)
		case "policy":
			return runPolicyIO(cliArgs[1:], stdin, stdout, stderr)
		case "completion":
			return runCompletionIO(cliArgs[1:], stdout, stderr)
		}
	}

	fs := flag.NewFlagSet("bomhound", flag.ContinueOnError)
	outputDir := fs.String("output-dir", "output", "Directory to save enriched SBOMs")
	fs.StringVar(outputDir, "o", "output", "Alias for --output-dir")
	inPlace := fs.Bool("in-place", false, "Overwrite input SBOM files in-place")
	fs.BoolVar(inPlace, "i", false, "Alias for --in-place")
	concurrency := fs.Int("concurrency", 5, "Number of concurrent workers")
	fs.IntVar(concurrency, "c", 5, "Alias for --concurrency")
	configPath := fs.String("config", "", "Path to configuration file (.bomhound.yaml)")
	cacheFlag := fs.String("cache", "", "Path to legacy monolithic cache JSON file (default: per-key XDG store under ~/.cache/bomhound)")
	locksmithKey := fs.String("locksmith-key", "", "Key name for GitHub token in Locksmith vault (overrides config)")
	tokenStdin := fs.Bool("token-stdin", false, "Read GitHub token from standard input")
	dryRun := fs.Bool("dry-run", false, "Preview enrichment plan without writing or overwriting files")
	diffMode := fs.Bool("diff", false, "Print per-file target diff summary to stderr without mutating inputs")
	nonInteractive := fs.Bool("non-interactive", false, "Fail fast with exit 2 if required input is missing on a TTY")
	quiet := fs.Bool("quiet", false, "Suppress informational summaries on stderr")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	showVersion := fs.Bool("version", false, "Print version information and exit")
	fs.BoolVar(showVersion, "v", false, "Print version information and exit (shorthand)")
	showWhy := fs.Bool("why", false, "Show progressive-disclosure Apache-2.0 §4c / 17 U.S.C. §1202 context")
	jsonFlag := fs.Bool("json", false, "Emit structured JSON report/errors")
	fs.BoolVar(jsonFlag, "j", false, "Alias for --json")

	reordered := reorderFlagsBeforePositional(cliArgs, map[string]bool{
		"in-place": true, "i": true, "token-stdin": true, "dry-run": true, "diff": true,
		"non-interactive": true, "quiet": true, "q": true, "version": true, "v": true,
		"why": true, "json": true, "j": true, "h": true, "help": true,
	})
	if handled, code := parseFlagSetSafe(fs, reordered, "bomhound", func(w io.Writer) {
		printRootUsage(w, fs)
	}, stdout, stderr); handled {
		return code
	}

	jsonFlagSet := flagWasExplicit(fs, "json", "j")
	asJSON := *jsonFlag
	if !jsonFlagSet {
		asJSON = wantsBomhoundJSON(nil, os.Getenv)
	}

	if *showVersion {
		if asJSON {
			writeJSONStdout(stdout, map[string]string{"tool": "bomhound", "version": bomhound.FormattedVersion()})
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "bomhound %s\n", bomhound.FormattedVersion())
		return 0
	}

	args := fs.Args()
	if len(args) > 0 && args[0] == "version" {
		if asJSON {
			writeJSONStdout(stdout, map[string]string{"tool": "bomhound", "version": bomhound.FormattedVersion()})
			return 0
		}
		_, _ = fmt.Fprintf(stdout, "bomhound %s\n", bomhound.FormattedVersion())
		return 0
	}
	if len(args) > 0 && args[0] == "help" {
		printRootUsage(stdout, fs)
		return 0
	}

	// Detect if input should be read from STDIN (pipe mode)
	stdinIsTerm := false
	if f, ok := stdin.(*os.File); ok {
		stdinIsTerm = term.IsTerminal(int(f.Fd()))
	}
	if *nonInteractive && len(args) == 0 && stdinIsTerm {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_NON_INTERACTIVE_NO_INPUT",
			"No SBOM input path provided in --non-interactive mode with TTY stdin",
			"bomhound --input sbom.cdx.json --output enriched.cdx.json",
			"Pass a file/directory argument or pipe CycloneDX JSON over stdin.",
			"", 2)
	}

	filePath := "."
	if len(args) > 0 {
		filePath = args[0]
	}

	isStdin := filePath == "-" || (len(args) == 0 && !stdinIsTerm)
	if err := auth.ValidateStdinMode(*tokenStdin, isStdin); err != nil {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_STDIN_COLLISION",
			err.Error(), "cat sbom.cdx.json | bomhound -",
			"Cannot read both --token-stdin and CycloneDX SBOM from standard input simultaneously.", "", 2)
	}

	// Load configuration
	cfg, err := config.LoadConfig(*configPath)
	if err != nil {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_CONFIG_ERROR",
			fmt.Sprintf("Failed to load configuration: %v", err), "bomhound explain sbom --why", "", "", 1)
	}

	// Get GitHub Token via hardware-bound Locksmith vault (or stdin/gh fallback)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	key := *locksmithKey
	if key == "" {
		key = cfg.Auth.LocksmithKey
	}

	token, err := auth.GetGitHubToken(ctx, auth.TokenOptions{
		LocksmithKey: key,
		TokenStdin:   *tokenStdin,
		Stdin:        stdin,
	})
	if err != nil {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_AUTH_REQUIRED",
			fmt.Sprintf("Authentication failed: %v", err),
			"locksmith add GH-Read",
			"Bomhound fetches tokens from Locksmith, --token-stdin, or `gh auth token` (never plaintext env vars).",
			"Reading GITHUB_TOKEN from ambient environment variables leaks credentials into /proc tables, subshells, and AI agent transcripts. Store a read-only PAT in Locksmith or pipe via --token-stdin in CI.",
			2)
	}

	// Initialize Cache with pre-embedded mappings and XDG per-key content-addressed dir store.
	c, err := bomhound.GetDefaultCache()
	if err != nil || c == nil {
		c = cache.New()
	}
	if cfg.Cache.Dir != "" {
		if err := c.SetDirStore(cfg.Cache.Dir); err != nil {
			slog.Warn("Failed to initialize cache directory", "dir", cfg.Cache.Dir, "error", err)
		}
	}
	if *cacheFlag != "" {
		if err := c.Load(*cacheFlag); err != nil {
			slog.Warn("Failed to load local cache", "error", err)
		}
		defer func() {
			if err := c.Save(*cacheFlag); err != nil {
				slog.Error("Failed to save cache", "error", err)
			}
		}()
	}

	// Initialize Dependencies
	finder := copyright.NewFinder(token)
	res := enricher.ResolverFunc(resolver.ResolveRepoURL)
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return renderInvalidPolicyError(cliArgs, stderr, envErr)
	}
	if epvpActive {
		res = enricher.ResolverFunc(resolver.NewResolveFunc(safehttp.NewSafeHTTPClientWithMaxRedirects(10*time.Second, epvpPol.MaxRedirectHops)))
	}

	// Initialize Enricher
	e := enricher.NewEnricher(finder, res, *concurrency, c, cfg)

	// 1. Process STDIN Stream Mode (UNIX Pipe)
	if isStdin {
		cdxBOM, cdxFormat, pErr := parser.ParseSBOMReader(stdin)
		if pErr != nil {
			slog.Error("Stream decoding failed", "error", pErr)
			return 1
		}
		stats, err := e.EnrichBOM(ctx, cdxBOM)
		if err != nil {
			slog.Error("Stream enrichment failed", "error", err)
			return 1
		}
		if code := enforceEPVPOnBOM(cdxBOM, epvpPol, epvpActive, stderr, asJSON, *showWhy); code != 0 {
			return code
		}
		if err := parser.EncodeSBOM(cdxBOM, cdxFormat, stdout); err != nil {
			slog.Error("Stream encoding failed", "error", err)
			return 1
		}
		slog.Info("Stream enrichment complete", "found", stats.Found, "missing", stats.Missing)

		// Compliance gates
		if cfg.Compliance.FailOnMissing && stats.Missing > 0 {
			slog.Error("Compliance policy failed: missing copyrights detected", "missing", stats.Missing)
			return 5
		}
		return 0
	}

	// 2. Process File / Directory Mode
	inputFiles, err := utils.FindSBOMFiles(filePath)
	if err != nil {
		slog.Error("Failed to find input files", "error", err)
		return 1
	}

	if len(inputFiles) == 0 {
		return emitFixForward(stderr, asJSON, *showWhy,
			"BOMHOUND_NO_INPUT_FILES",
			"No CycloneDX .json or .xml SBOM files found at target path",
			"bomhound explain sbom --why",
			"Pass a CycloneDX SBOM file, a directory containing SBOMs, or `-` to stream via stdin.",
			"Generate a CycloneDX SBOM first (e.g. `syft . -o cyclonedx-json=sbom.cdx.json`) and then run `bomhound --in-place sbom.cdx.json` to enrich multi-author copyrights.",
			1)
	}
	if !*quiet {
		slog.Info("Found input files", "count", len(inputFiles))
	}

	// Aggregated Statistics
	totalFound := 0
	totalMissing := 0

	type fileStats struct {
		filename string
		target   string
		found    int
		missing  int
		stats    *enricher.Stats
	}
	var perFileStats []fileStats

	for _, inputPath := range inputFiles {
		filename := filepath.Base(inputPath)
		var outputPath string
		if *inPlace {
			outputPath = inputPath
		} else {
			outputPath = filepath.Join(*outputDir, filename)
		}

		if *dryRun || *diffMode {
			if epvpActive {
				cdxBOM, _, pErr := parser.ParseSBOM(inputPath)
				if pErr != nil {
					slog.Error("Error parsing SBOM", "file", inputPath, "error", pErr)
					return 1
				}
				if code := enforceEPVPOnBOM(cdxBOM, epvpPol, epvpActive, stderr, asJSON, *showWhy); code != 0 {
					return code
				}
			}
			_, _ = fmt.Fprintf(stderr, "[DRY-RUN] %s -> %s (no files modified)\n", inputPath, outputPath)
			perFileStats = append(perFileStats, fileStats{
				filename: filename,
				target:   outputPath,
				stats:    &enricher.Stats{},
			})
			continue
		}

		// Run Enrichment
		cdxBOM, cdxFormat, err := parser.ParseSBOM(inputPath)
		if err != nil {
			slog.Error("Error parsing SBOM", "file", inputPath, "error", err)
			continue
		}
		stats, err := e.EnrichBOM(ctx, cdxBOM)
		if err != nil {
			slog.Error("Error enriching SBOM", "file", inputPath, "error", err)
			continue
		}
		if code := enforceEPVPOnBOM(cdxBOM, epvpPol, epvpActive, stderr, asJSON, *showWhy); code != 0 {
			return code
		}
		if err := parser.SaveSBOM(cdxBOM, cdxFormat, outputPath); err != nil {
			slog.Error("Error saving SBOM", "file", inputPath, "error", err)
			continue
		}

		totalFound += stats.Found
		totalMissing += stats.Missing
		perFileStats = append(perFileStats, fileStats{
			filename: filename,
			target:   outputPath,
			found:    stats.Found,
			missing:  stats.Missing,
			stats:    stats,
		})
		if !*quiet {
			slog.Info("Saved enriched SBOM", "path", outputPath)
		}
	}

	// Display per-file statistics on Stderr unless quiet or JSON stdout is requested.
	if !*quiet && !asJSON {
		fmt.Fprintln(stderr, "\n========================================")
		fmt.Fprintln(stderr, "Per-SBOM Statistics")
		fmt.Fprintln(stderr, "========================================")
		for _, fs := range perFileStats {
			total := fs.found + fs.missing
			successRate := 0.0
			if total > 0 {
				successRate = float64(fs.found) / float64(total) * 100
			}
			fmt.Fprintf(stderr, "%-30s  Found: %4d  Missing: %4d  Success: %5.1f%%\n",
				fs.filename, fs.found, fs.missing, successRate)

			if fs.missing > 0 {
				if fs.stats.SkippedExcluded > 0 {
					fmt.Fprintf(stderr, "  └─ Skipped (Excluded Policy): %4d\n", fs.stats.SkippedExcluded)
				}
				if fs.stats.SkippedRPM > 0 {
					fmt.Fprintf(stderr, "  └─ Skipped (RPM):             %4d\n", fs.stats.SkippedRPM)
				}
				if fs.stats.SkippedNonGitHub > 0 {
					fmt.Fprintf(stderr, "  └─ Skipped (Non-GitHub):      %4d\n", fs.stats.SkippedNonGitHub)
				}
				if fs.stats.FailedCopyright > 0 {
					fmt.Fprintf(stderr, "  └─ Failed (No Copyright):     %4d\n", fs.stats.FailedCopyright)
				}
				if fs.stats.FailedResolution > 0 {
					fmt.Fprintf(stderr, "  └─ Failed (No Resolution):    %4d\n", fs.stats.FailedResolution)
				}
			}
		}

		fmt.Fprintln(stderr, "\n========================================")
		fmt.Fprintln(stderr, "Combined Statistics")
		fmt.Fprintln(stderr, "========================================")
		fmt.Fprintf(stderr, "Total Copyrights Found:   %d\n", totalFound)
		fmt.Fprintf(stderr, "Total Copyrights Missing: %d\n", totalMissing)
	}
	total := totalFound + totalMissing
	rate := 0.0
	if total > 0 {
		rate = float64(totalFound) / float64(total) * 100
		if !*quiet && !asJSON {
			fmt.Fprintf(stderr, "Overall Success Rate:     %.1f%%\n", rate)
		}
	}

	if !*quiet && !asJSON {
		fmt.Fprint(stderr, "\n"+ux.FormatEnrichmentSummary(ux.EnrichmentSummary{
			FilesProcessed: len(perFileStats),
			Found:          totalFound,
			Missing:        totalMissing,
			OutputTarget:   *outputDir,
		}, *showWhy))
	}

	// Compliance Gate Checks (Exit code 5)
	if !*dryRun && !*diffMode && cfg.Compliance.FailOnMissing && totalMissing > 0 {
		return emitFixForward(stderr, asJSON, *showWhy,
			"BOMHOUND_COMPLIANCE_GATE_FAILED",
			fmt.Sprintf("Compliance gate paused: %d component(s) missing copyright attribution", totalMissing),
			"bomhound explain attribution --why",
			"Missing copyright attributions can violate Apache-2.0 §4c and 17 U.S.C. §1202 redistribution rules.",
			"Review unmatched PURLs in .bomhound.yaml (add vanity_urls for custom Go domains or exclude internal private modules) and re-run bomhound.",
			5)
	}
	if !*dryRun && !*diffMode && cfg.Compliance.MinCoveragePercent > 0 && total > 0 && rate < cfg.Compliance.MinCoveragePercent {
		return emitFixForward(stderr, asJSON, *showWhy,
			"BOMHOUND_COMPLIANCE_COVERAGE_BELOW_MIN",
			fmt.Sprintf("Compliance gate paused: %.1f%% copyright coverage is below required %.1f%%", rate, cfg.Compliance.MinCoveragePercent),
			"bomhound explain apache-4c --why",
			"Your .bomhound.yaml enforces a minimum copyright coverage threshold for release SBOMs.",
			"Add custom vanity_urls or internal exclude rules in .bomhound.yaml to resolve remaining components before release.",
			5)
	}
	if asJSON {
		files := make([]map[string]any, 0, len(perFileStats))
		for _, item := range perFileStats {
			files = append(files, map[string]any{
				"file":    item.filename,
				"target":  item.target,
				"found":   item.found,
				"missing": item.missing,
			})
		}
		writeJSONStdout(stdout, map[string]any{
			"status":          "ok",
			"dry_run":         *dryRun || *diffMode,
			"files_processed": len(perFileStats),
			"found":           totalFound,
			"missing":         totalMissing,
			"coverage_pct":    rate,
			"files":           files,
		})
	}
	return 0
}

func isPolicyExemptCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	cmd := args[0]
	var sub string
	if len(args) > 1 {
		sub = args[1]
	}
	switch cmd {
	case "help", "-h", "-help", "--help", "version", "-v", "-version", "--version", "doctor":
		return true
	case "policy":
		return sub == "manifest" || sub == "validate" || sub == "help" || sub == "-h" || sub == "-help" || sub == "--help"
	}
	if len(args) == 2 && (sub == "-h" || sub == "-help" || sub == "--help") {
		switch cmd {
		case "generate", "enrich", "vex", "bundle", "cache", "explain", "completion":
			return true
		}
	}
	return false
}

func wantsStartupJSON(args []string, _ io.Writer) bool {
	return wantsBomhoundJSON(args, os.Getenv)
}

func renderInvalidPolicyError(args []string, stderr io.Writer, pErr error) int {
	field := "$"
	var pe *epvp.PolicyError
	if errors.As(pErr, &pe) && pe.Field != "" {
		field = pe.Field
	}
	ffe := &ux.FixForwardError{
		Tool:           "bomhound",
		Code:           "BOMHOUND_POLICY_INVALID",
		EnvVar:         epvp.PolicyEnvVar,
		Field:          field,
		Summary:        ux.SanitizeSingleLine(pErr.Error()),
		RemediationCmd: "bomhound policy validate --stdin",
		WhyOneLiner:    "BONJOSKI_POLICY_BOMHOUND failed fail-closed PPMS v1 schema validation at startup.",
		ExitCode:       10,
	}
	_ = ffe.Render(stderr, wantsStartupJSON(args, stderr), wantsBomhoundWhy(args))
	return 10
}

func startupPolicyPreflight(args []string, stderr io.Writer) int {
	if isPolicyExemptCommand(args) {
		return 0
	}
	if _, _, pErr := epvp.LoadFromEnv(); pErr != nil {
		return renderInvalidPolicyError(args, stderr, pErr)
	}
	return 0
}
