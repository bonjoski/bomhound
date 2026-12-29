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
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/bonjoski/bomhound/internal/auth"
	"github.com/bonjoski/bomhound/internal/cache"
	"github.com/bonjoski/bomhound/internal/config"
	"github.com/bonjoski/bomhound/internal/copyright"
	"github.com/bonjoski/bomhound/internal/enricher"
	"github.com/bonjoski/bomhound/internal/parser"
	"github.com/bonjoski/bomhound/internal/resolver"
	"github.com/bonjoski/bomhound/internal/safehttp"
	"github.com/bonjoski/bomhound/pkg/aibom"
	"github.com/bonjoski/bomhound/pkg/bomhound"
	"github.com/bonjoski/bomhound/pkg/epvp"
	"github.com/bonjoski/bomhound/pkg/ux"
	"golang.org/x/term"
)

func runEnrich(args []string) int {
	return runEnrichIO(args, os.Stdin, os.Stdout, os.Stderr)
}

type enrichExecOptions struct {
	inputLabel   string
	outFile      string
	aiCfg        *aibom.AIBOMConfig
	offline      bool
	concurrency  int
	configPath   string
	cacheFlag    string
	locksmithKey string
	tokenStdin   bool
	dryRun       bool
	diffMode     bool
	quiet        bool
	asJSON       bool
	showWhy      bool
}

func runEnrichIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 1 && isBomhoundHelpArg(args[0]) {
		printEnrichUsage(stdout)
		return 0
	}

	fs := flag.NewFlagSet("bomhound enrich", flag.ContinueOnError)
	inputPath := fs.String("input", "", "Path to input CycloneDX SBOM JSON/XML file (or '-' for stdin)")
	fs.StringVar(inputPath, "i", "", "Alias for --input")
	outputPath := fs.String("output", "", "Path to write enriched CycloneDX SBOM (default: stdout)")
	fs.StringVar(outputPath, "o", "", "Alias for --output")
	inPlace := fs.Bool("in-place", false, "Overwrite input SBOM file in-place")
	aiBomPath := fs.String("ai-bom", "", "Optional path to .ai-bom.yaml for CycloneDX 1.6 AI-BOM component injection")
	rootDir := fs.String("root", "", "Workspace root directory for os.OpenRoot confinement of --ai-bom")
	offline := fs.Bool("offline", false, "Skip remote copyright lookups (inject AI-BOM metadata offline)")
	concurrency := fs.Int("concurrency", 5, "Number of concurrent workers")
	fs.IntVar(concurrency, "c", 5, "Alias for --concurrency")
	configPath := fs.String("config", "", "Path to configuration file (.bomhound.yaml)")
	cacheFlag := fs.String("cache", "", "Path to legacy cache JSON file (default: ~/.cache/bomhound)")
	locksmithKey := fs.String("locksmith-key", "", "Key name for GitHub token in Locksmith vault")
	tokenStdin := fs.Bool("token-stdin", false, "Read GitHub token from standard input")
	dryRun := fs.Bool("dry-run", false, "Preview enrichment plan without mutating target files")
	diffMode := fs.Bool("diff", false, "Show summary diff preview on stderr without overwriting files")
	nonInteractive := fs.Bool("non-interactive", false, "Fail fast with exit 2 if input is missing or stdin is a TTY")
	quiet := fs.Bool("quiet", false, "Suppress non-error informational output")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	jsonFlag := fs.Bool("json", false, "Emit structured JSON report/errors (when --output is set or on failures)")
	fs.BoolVar(jsonFlag, "j", false, "Alias for --json")
	showWhy := fs.Bool("why", false, "Include progressive-disclosure context on stderr failures")

	reordered := reorderFlagsBeforePositional(args, map[string]bool{
		"in-place": true, "offline": true, "token-stdin": true, "dry-run": true, "diff": true,
		"non-interactive": true, "quiet": true, "q": true, "json": true, "j": true,
		"why": true, "h": true, "help": true,
	})
	if handled, code := parseFlagSetSafe(fs, reordered, "bomhound enrich", printEnrichUsage, stdout, stderr); handled {
		return code
	}

	jsonSet := flagWasExplicit(fs, "json", "j")
	asJSON := *jsonFlag
	if !jsonSet {
		asJSON = wantsBomhoundJSON(nil, os.Getenv)
	}

	inFile := *inputPath
	if inFile == "" && fs.NArg() > 0 {
		inFile = fs.Arg(0)
	}
	stdinIsTerm := false
	if f, ok := stdin.(*os.File); ok {
		stdinIsTerm = term.IsTerminal(int(f.Fd()))
	}
	if inFile == "" {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_ENRICH_MISSING_INPUT",
			"--input <sbom.cdx.json> (or positional SBOM path) is required",
			"bomhound enrich --offline --input sbom.cdx.json --output enriched.cdx.json",
			"Specify a CycloneDX JSON/XML input path or pass '-' for stdin.", "", 2)
	}
	if *nonInteractive && inFile == "-" && stdinIsTerm {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_NON_INTERACTIVE_NO_INPUT",
			"stdin ('-') cannot be empty TTY in --non-interactive mode",
			"cat sbom.cdx.json | bomhound enrich --offline -i - -o enriched.cdx.json",
			"Pipe CycloneDX SBOM bytes into stdin or pass a file path.", "", 2)
	}
	if !*offline {
		if err := auth.ValidateStdinMode(*tokenStdin, inFile == "-"); err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_STDIN_COLLISION",
				err.Error(), "cat sbom.cdx.json | bomhound enrich --offline -i -",
				"Cannot read both --token-stdin and CycloneDX SBOM from standard input simultaneously.", "", 2)
		}
	}

	var aiCfg *aibom.AIBOMConfig
	if strings.TrimSpace(*aiBomPath) != "" {
		var err error
		aiCfg, err = loadAIBOMConfined(*rootDir, *aiBomPath)
		if err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_AIBOM_ERROR",
				fmt.Sprintf("Error loading AI-BOM config: %v", err),
				"bomhound explain sbom --why", "", "", 1)
		}
	}

	outFile := *outputPath
	if *inPlace && inFile != "-" {
		outFile = inFile
	}

	// Parse input SBOM (from stdin or file).
	cdxBOM, cdxFormat, err := parseEnrichInput(inFile, stdin)
	if err != nil {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_PARSE_ERROR",
			fmt.Sprintf("Error parsing input SBOM: %v", err),
			"bomhound explain cyclonedx --why", "", "", 1)
	}

	return enrichParsedBOM(enrichExecOptions{
		inputLabel:   inFile,
		outFile:      outFile,
		aiCfg:        aiCfg,
		offline:      *offline,
		concurrency:  *concurrency,
		configPath:   *configPath,
		cacheFlag:    *cacheFlag,
		locksmithKey: *locksmithKey,
		tokenStdin:   *tokenStdin,
		dryRun:       *dryRun,
		diffMode:     *diffMode,
		quiet:        *quiet,
		asJSON:       asJSON,
		showWhy:      *showWhy,
	}, cdxBOM, cdxFormat, stdin, stdout, stderr)
}

func enrichParsedBOM(
	opts enrichExecOptions,
	cdxBOM *cdx.BOM,
	cdxFormat cdx.BOMFileFormat,
	stdin io.Reader,
	stdout, stderr io.Writer,
) int {
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		field := "$"
		var pe *epvp.PolicyError
		if errors.As(envErr, &pe) && pe.Field != "" {
			field = pe.Field
		}
		ffe := &ux.FixForwardError{
			Tool:           "bomhound",
			Code:           "BOMHOUND_POLICY_INVALID",
			EnvVar:         epvp.PolicyEnvVar,
			Field:          field,
			Summary:        ux.SanitizeSingleLine(envErr.Error()),
			RemediationCmd: "bomhound policy validate --stdin",
			WhyOneLiner:    "BONJOSKI_POLICY_BOMHOUND failed fail-closed PPMS v1 schema validation.",
			ExitCode:       10,
		}
		_ = ffe.Render(stderr, opts.asJSON, opts.showWhy)
		return 10
	}

	var stats enricher.Stats
	var cfg *config.Config
	// Online copyright enrichment unless --offline is specified.
	if !opts.offline {
		var err error
		cfg, err = config.LoadConfig(opts.configPath)
		if err != nil {
			return emitFixForward(stderr, opts.asJSON, opts.showWhy, "BOMHOUND_CONFIG_ERROR",
				fmt.Sprintf("Error loading config: %v", err),
				"bomhound explain sbom --why", "", "", 1)
		}
		key := opts.locksmithKey
		if key == "" {
			key = cfg.Auth.LocksmithKey
		}
		ctx := context.Background()
		token, err := auth.GetGitHubToken(ctx, auth.TokenOptions{
			LocksmithKey: key,
			TokenStdin:   opts.tokenStdin,
			Stdin:        stdin,
		})
		if err != nil {
			return emitFixForward(stderr, opts.asJSON, opts.showWhy, "BOMHOUND_AUTH_REQUIRED",
				fmt.Sprintf("Error authenticating (pass --offline to inject --ai-bom without GitHub lookups): %v", err),
				"bomhound enrich --offline --input sbom.cdx.json", "", "", 2)
		}

		c, err := bomhound.GetDefaultCache()
		if err != nil || c == nil {
			c = cache.New()
		}
		if cfg.Cache.Dir != "" {
			if err := c.SetDirStore(cfg.Cache.Dir); err != nil {
				slog.Warn("Failed to initialize cache directory", "dir", cfg.Cache.Dir, "error", err)
			}
		}
		if opts.cacheFlag != "" {
			if err := c.Load(opts.cacheFlag); err != nil {
				slog.Warn("Failed to load local cache", "error", err)
			}
			defer func() {
				if err := c.Save(opts.cacheFlag); err != nil {
					slog.Error("Failed to save cache", "error", err)
				}
			}()
		}

		finder := copyright.NewFinder(token)
		res := enricher.ResolverFunc(resolver.ResolveRepoURL)
		if epvpActive {
			res = enricher.ResolverFunc(resolver.NewResolveFunc(safehttp.NewSafeHTTPClientWithMaxRedirects(10*time.Second, epvpPol.MaxRedirectHops)))
		}
		e := enricher.NewEnricher(finder, res, opts.concurrency, c, cfg)
		gotStats, err := e.EnrichBOM(ctx, cdxBOM)
		if err != nil {
			return emitFixForward(stderr, opts.asJSON, opts.showWhy, "BOMHOUND_ENRICH_FAILED",
				fmt.Sprintf("Error enriching SBOM: %v", err),
				"bomhound doctor", "", "", 1)
		}
		if gotStats != nil {
			stats = *gotStats
		}
		if !opts.quiet {
			slog.Info("Copyright enrichment complete", "found", stats.Found, "missing", stats.Missing)
		}
	}

	// Inject CycloneDX 1.6 AI-BOM components without mutating existing hashes or copyrights.
	aiInjected := false
	if opts.aiCfg != nil {
		if err := aibom.InjectAIBOM(cdxBOM, opts.aiCfg); err != nil {
			return emitFixForward(stderr, opts.asJSON, opts.showWhy, "BOMHOUND_AIBOM_INJECT_FAILED",
				fmt.Sprintf("Error injecting AI-BOM metadata: %v", err),
				"bomhound explain sbom --why", "", "", 1)
		}
		aiInjected = true
	}

	if code := enforceEPVPOnBOM(cdxBOM, epvpPol, epvpActive, stderr, opts.asJSON, opts.showWhy); code != 0 {
		return code
	}

	if opts.dryRun || opts.diffMode {
		target := opts.outFile
		if target == "" {
			target = "<stdout>"
		}
		if !opts.quiet {
			_, _ = fmt.Fprintf(stderr, "[DRY-RUN] enrich %s -> %s (offline=%t, ai_bom=%t, components=%d)\n",
				opts.inputLabel, target, opts.offline, aiInjected, componentCount(cdxBOM))
		}
		if opts.asJSON {
			writeJSONStdout(stdout, map[string]any{
				"status":           "ok",
				"dry_run":          true,
				"input":            opts.inputLabel,
				"output":           target,
				"offline":          opts.offline,
				"ai_bom_injected":  aiInjected,
				"components_total": componentCount(cdxBOM),
				"found":            stats.Found,
				"missing":          stats.Missing,
			})
		}
		return 0
	}

	if opts.outFile == "" || opts.outFile == "-" {
		if err := parser.EncodeSBOM(cdxBOM, cdxFormat, stdout); err != nil {
			return emitFixForward(stderr, opts.asJSON, opts.showWhy, "BOMHOUND_ENCODE_ERROR",
				fmt.Sprintf("Error encoding enriched SBOM: %v", err),
				"bomhound explain cyclonedx --why", "", "", 1)
		}
		return checkEnrichCompliance(cfg, stats, opts.asJSON, opts.showWhy, stderr)
	}

	if err := parser.SaveSBOM(cdxBOM, cdxFormat, opts.outFile); err != nil {
		return emitFixForward(stderr, opts.asJSON, opts.showWhy, "BOMHOUND_SAVE_ERROR",
			fmt.Sprintf("Error saving enriched SBOM: %v", err),
			"bomhound doctor --fix", "", "", 1)
	}
	cleanedOut := filepath.Clean(opts.outFile)
	if !opts.quiet {
		_, _ = fmt.Fprintf(stderr, "Enriched SBOM saved to %s\n", cleanedOut)
	}
	if code := checkEnrichCompliance(cfg, stats, opts.asJSON, opts.showWhy, stderr); code != 0 {
		return code
	}
	if opts.asJSON {
		writeJSONStdout(stdout, map[string]any{
			"status":           "ok",
			"dry_run":          false,
			"input":            opts.inputLabel,
			"output":           cleanedOut,
			"offline":          opts.offline,
			"ai_bom_injected":  aiInjected,
			"components_total": componentCount(cdxBOM),
			"found":            stats.Found,
			"missing":          stats.Missing,
		})
	}
	return 0
}

func checkEnrichCompliance(cfg *config.Config, stats enricher.Stats, asJSON, showWhy bool, stderr io.Writer) int {
	if cfg == nil {
		return 0
	}
	total := stats.Found + stats.Missing
	rate := 0.0
	if total > 0 {
		rate = (float64(stats.Found) / float64(total)) * 100.0
	}
	if cfg.Compliance.FailOnMissing && stats.Missing > 0 {
		return emitFixForward(stderr, asJSON, showWhy,
			"BOMHOUND_COMPLIANCE_GATE_FAILED",
			fmt.Sprintf("Compliance gate paused: %d component(s) missing copyright attribution", stats.Missing),
			"bomhound explain attribution --why",
			"Missing copyright attributions can violate Apache-2.0 §4c and 17 U.S.C. §1202 redistribution rules.",
			"Review unmatched PURLs in .bomhound.yaml (add vanity_urls for custom Go domains or exclude internal private modules) and re-run bomhound.",
			5)
	}
	if cfg.Compliance.MinCoveragePercent > 0 && total > 0 && rate < cfg.Compliance.MinCoveragePercent {
		return emitFixForward(stderr, asJSON, showWhy,
			"BOMHOUND_COMPLIANCE_COVERAGE_BELOW_MIN",
			fmt.Sprintf("Compliance gate paused: %.1f%% copyright coverage is below required %.1f%%", rate, cfg.Compliance.MinCoveragePercent),
			"bomhound explain apache-4c --why",
			"Your .bomhound.yaml enforces a minimum copyright coverage threshold for release SBOMs.",
			"Add custom vanity_urls or internal exclude rules in .bomhound.yaml to resolve remaining components before release.",
			5)
	}
	return 0
}

func componentCount(bom *cdx.BOM) int {
	if bom == nil || bom.Components == nil {
		return 0
	}
	return len(*bom.Components)
}

func enforceEPVPOnBOM(cdxBOM *cdx.BOM, epvpPol epvp.Policy, epvpActive bool, stderr io.Writer, asJSON, showWhy bool) int {
	if !epvpActive {
		return 0
	}
	comps, depthErr := bomComponentsToCompliance(cdxBOM)
	pErr := depthErr
	if pErr == nil {
		pErr = epvpPol.CheckComponents(comps)
	}
	if pErr != nil {
		field := "$"
		var pe *epvp.PolicyError
		if errors.As(pErr, &pe) && pe.Field != "" {
			field = pe.Field
		}
		ffe := &ux.FixForwardError{
			Tool:           "bomhound",
			Code:           "BOMHOUND_POLICY_BLOCK",
			EnvVar:         epvp.PolicyEnvVar,
			Field:          field,
			Summary:        ux.SanitizeSingleLine(pErr.Error()),
			RemediationCmd: "bomhound policy manifest",
			WhyOneLiner:    "BONJOSKI_POLICY_BOMHOUND enforces fail-closed license attribution, disallowed-license, and copyright gates.",
			ExitCode:       10,
		}
		_ = ffe.Render(stderr, asJSON, showWhy)
		return 10
	}
	return 0
}

func bomComponentsToCompliance(bom *cdx.BOM) ([]epvp.ComponentCompliance, error) {
	if bom == nil {
		return nil, nil
	}
	var out []epvp.ComponentCompliance
	if bom.Metadata != nil && bom.Metadata.Component != nil {
		if err := collectComponentCompliance(bom.Metadata.Component, 0, &out); err != nil {
			return nil, err
		}
	}
	if bom.Components != nil {
		for i := range *bom.Components {
			if err := collectComponentCompliance(&(*bom.Components)[i], 0, &out); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func collectComponentCompliance(comp *cdx.Component, depth int, out *[]epvp.ComponentCompliance) error {
	if comp == nil {
		return nil
	}
	if depth > 32 {
		return &epvp.PolicyError{
			Field:   "$",
			Code:    "LIMIT_EXCEEDED",
			Message: "SBOM component nesting depth exceeds 32 levels",
		}
	}
	var lics []string
	if comp.Licenses != nil {
		for _, c := range *comp.Licenses {
			if c.Expression != "" {
				lics = append(lics, c.Expression)
			}
			if c.License != nil {
				if c.License.ID != "" {
					lics = append(lics, c.License.ID)
				} else if c.License.Name != "" {
					lics = append(lics, c.License.Name)
				}
			}
		}
	}
	hasCopy := strings.TrimSpace(comp.Copyright) != ""
	if !hasCopy && comp.Evidence != nil && comp.Evidence.Copyright != nil {
		for _, ec := range *comp.Evidence.Copyright {
			if strings.TrimSpace(ec.Text) != "" {
				hasCopy = true
				break
			}
		}
	}
	*out = append(*out, epvp.ComponentCompliance{
		Name:         comp.Name,
		Licenses:     lics,
		HasCopyright: hasCopy,
	})
	if comp.Components != nil {
		for i := range *comp.Components {
			if err := collectComponentCompliance(&(*comp.Components)[i], depth+1, out); err != nil {
				return err
			}
		}
	}
	return nil
}

func printEnrichUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `bomhound enrich — CycloneDX Legal Attribution & AI-BOM Enrichment

Usage:
  bomhound enrich --input <sbom.cdx.json> [--ai-bom .ai-bom.yaml] --output <enriched.cdx.json>

Flags:
  --input, -i        Path to input CycloneDX SBOM file (or '-' for stdin)
  --output, -o       Path to output enriched CycloneDX SBOM (default: stdout)
  --in-place         Overwrite input SBOM in-place
  --ai-bom           Path to repo-local .ai-bom.yaml (confined via os.OpenRoot)
  --root             Workspace root directory for os.OpenRoot confinement (default: cwd)
  --offline          Skip remote copyright lookups and inject AI-BOM metadata offline
  --concurrency, -c  Number of concurrent copyright workers (default: 5)
  --config           Path to .bomhound.yaml configuration file
  --cache            Path to legacy cache JSON file (default: ~/.cache/bomhound)
  --locksmith-key    Key name for GitHub token in Locksmith vault
  --token-stdin      Read GitHub token from standard input
  --dry-run          Preview enrichment plan without writing files
  --diff             Show target diff summary without mutating files
  --non-interactive  Fail fast with exit 2 if stdin is a TTY with no file input
  --json, -j         Emit structured JSON summary (with --output) and FixForwardError JSON on stderr
  --quiet, -q        Suppress informational stderr output`)
}

func loadAIBOMConfined(rootDir, aiBomPath string) (*aibom.AIBOMConfig, error) {
	// Reject explicit '..' traversal segments before any resolution.
	for _, seg := range strings.Split(strings.ReplaceAll(aiBomPath, "\\", "/"), "/") {
		if seg == ".." {
			return nil, fmt.Errorf("%w: parent traversal '..' not allowed in --ai-bom path %q", aibom.ErrPathTraversal, aiBomPath)
		}
	}

	if strings.TrimSpace(rootDir) != "" {
		return aibom.LoadAIBOMConfig(rootDir, aiBomPath)
	}

	if filepath.IsAbs(aiBomPath) {
		cleaned := filepath.Clean(aiBomPath)
		return aibom.LoadAIBOMConfig(filepath.Dir(cleaned), filepath.Base(cleaned))
	}

	cwd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("resolve working directory: %w", err)
	}
	return aibom.LoadAIBOMConfig(cwd, aiBomPath)
}

func parseEnrichInput(inFile string, stdin io.Reader) (*cdx.BOM, cdx.BOMFileFormat, error) {
	if inFile == "-" {
		if stdin == nil {
			stdin = os.Stdin
		}
		return parser.ParseSBOMReader(stdin)
	}
	return parser.ParseSBOM(inFile)
}

// Helper utilities shared by CLI subcommands.

func readRegularFileBounded(path string, maxBytes int64) ([]byte, error) {
	cleaned := filepath.Clean(path)
	fi, err := os.Lstat(cleaned)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to read symlink: %s", cleaned)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %s", cleaned)
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds maximum allowed size (%d bytes)", cleaned, maxBytes)
	}
	f, err := os.Open(cleaned)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds maximum allowed size (%d bytes)", cleaned, maxBytes)
	}
	return data, nil
}

func writeFileAtomicNoSymlink(outputPath string, data []byte, perm os.FileMode) error {
	cleaned := filepath.Clean(outputPath)
	if fi, err := os.Lstat(cleaned); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write to symlink: %s", cleaned)
	}
	dir := filepath.Dir(cleaned)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".bomhound-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if fi, err := os.Lstat(cleaned); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to overwrite symlink: %s", cleaned)
	}
	if err := os.Rename(tmpName, cleaned); err != nil {
		return err
	}
	renamed = true
	return nil
}

// reorderFlagsBeforePositional allows Go's flag.FlagSet to accept flags placed after
// positional arguments (e.g., `bomhound bundle --verify dist/bundle.tar.gz --pubkey pub.pem`).
func reorderFlagsBeforePositional(args []string, boolFlags map[string]bool) []string {
	var flags []string
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			flags = append(flags, arg)
			if strings.Contains(arg, "=") {
				continue
			}
			name := strings.TrimLeft(arg, "-")
			if !boolFlags[name] && i+1 < len(args) && args[i+1] != "--" {
				flags = append(flags, args[i+1])
				i++
			}
		} else {
			positional = append(positional, arg)
		}
	}
	return append(flags, positional...)
}
