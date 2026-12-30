package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/bonjoski/bomhound/internal/parser"
	"github.com/bonjoski/bomhound/pkg/aibom"
	kitproc "github.com/bonjoski/kit/proc"
)

const (
	defaultSyftTimeout   = 5 * time.Minute
	maxSyftStderrBytes   = 64 << 10
	maxSyftStderrSnippet = 1024
)

const defaultMaxSyftOutputBytes int64 = parser.MaxSBOMSizeBytes

var allowedSyftEnvKeys = []string{
	"PATH",
	"HOME",
	"TMPDIR",
	"TEMP",
	"TMP",
	"USER",
	"LOGNAME",
	"XDG_CACHE_HOME",
	"XDG_CONFIG_HOME",
	"XDG_DATA_HOME",
	"LANG",
	"LC_ALL",
	"LC_CTYPE",
	"TERM",
	"TZ",
	"DOCKER_HOST",
	"CONTAINERD_ADDRESS",
	"SSL_CERT_FILE",
	"SSL_CERT_DIR",
}

var proxySyftEnvKeys = []string{
	"HTTP_PROXY",
	"HTTPS_PROXY",
	"NO_PROXY",
	"http_proxy",
	"https_proxy",
	"no_proxy",
}

var windowsCoreSyftEnvKeys = []string{
	"SYSTEMROOT",
	"COMSPEC",
	"USERPROFILE",
	"LOCALAPPDATA",
	"APPDATA",
	"PATHEXT",
}

var allowedOfflineSchemes = []string{
	"dir:",
	"file:",
	"oci-dir:",
	"oci-archive:",
	"docker-archive:",
	"sbom:",
}

var rejectedOfflineSchemes = []string{
	"registry:",
	"docker:",
	"podman:",
	"oci-registry:",
	"http://",
	"https://",
}

func runGenerateIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 1 && isBomhoundHelpArg(args[0]) {
		printGenerateUsage(stdout)
		return 0
	}

	fs := flag.NewFlagSet("bomhound generate", flag.ContinueOnError)
	targetFlag := fs.String("target", "", "Directory, archive, or image reference to scan with syft (default: '.')")
	fs.StringVar(targetFlag, "t", "", "Alias for --target")
	outputPath := fs.String("output", "", "Path to write enriched CycloneDX SBOM (default: stdout)")
	fs.StringVar(outputPath, "o", "", "Alias for --output")
	aiBomPath := fs.String("ai-bom", "", "Optional path to .ai-bom.yaml for CycloneDX 1.6 AI-BOM component injection")
	rootDir := fs.String("root", "", "Workspace root directory for os.OpenRoot confinement of --ai-bom")
	offline := fs.Bool("offline", false, "Enforce local-only syft scan (no remote schemes/proxies) and skip copyright lookups")
	concurrency := fs.Int("concurrency", 5, "Number of concurrent copyright workers")
	fs.IntVar(concurrency, "c", 5, "Alias for --concurrency")
	configPath := fs.String("config", "", "Path to configuration file (.bomhound.yaml)")
	cacheFlag := fs.String("cache", "", "Path to legacy cache JSON file (default: ~/.cache/bomhound)")
	locksmithKey := fs.String("locksmith-key", "", "Key name for GitHub token in Locksmith vault")
	tokenStdin := fs.Bool("token-stdin", false, "Read GitHub token from standard input")
	syftBin := fs.String("syft-bin", "", "Optional explicit path to the syft binary (default: lookup on PATH)")
	timeout := fs.Duration("timeout", defaultSyftTimeout, "Maximum duration allowed for syft execution")
	dryRun := fs.Bool("dry-run", false, "Validate target and syft resolution without executing syft or writing files")
	quiet := fs.Bool("quiet", false, "Suppress non-error informational output")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	jsonFlag := fs.Bool("json", false, "Emit structured JSON report/errors (when --output or --dry-run is set, or on failures)")
	fs.BoolVar(jsonFlag, "j", false, "Alias for --json")
	showWhy := fs.Bool("why", false, "Include progressive-disclosure context on stderr failures")

	reordered := reorderFlagsBeforePositional(args, map[string]bool{
		"offline": true, "token-stdin": true, "dry-run": true,
		"quiet": true, "q": true, "json": true, "j": true,
		"why": true, "h": true, "help": true,
	})
	if handled, code := parseFlagSetSafe(fs, reordered, "bomhound generate", printGenerateUsage, stdout, stderr); handled {
		return code
	}

	jsonSet := flagWasExplicit(fs, "json", "j")
	asJSON := *jsonFlag
	if !jsonSet {
		asJSON = wantsBomhoundJSON(nil, os.Getenv)
	}

	if *timeout <= 0 {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_GENERATE_INVALID_TIMEOUT",
			fmt.Sprintf("Invalid --timeout %v (must be > 0)", *timeout),
			"bomhound generate --timeout 5m .",
			"A positive timeout bounds syft execution and prevents hung CI pipelines.", "", 2)
	}

	targetExplicit := flagWasExplicit(fs, "target", "t")
	if fs.NArg() > 1 {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_GENERATE_INVALID_TARGET",
			fmt.Sprintf("Expected at most one target argument, got %d", fs.NArg()),
			"bomhound generate --output enriched.cdx.json .",
			"Pass a single directory, archive, or image reference as target.", "", 2)
	}
	if targetExplicit && fs.NArg() == 1 {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_GENERATE_INVALID_TARGET",
			"Cannot specify both --target and a positional target argument",
			"bomhound generate --output enriched.cdx.json .",
			"Provide the scan target either via --target or as a single positional argument.", "", 2)
	}

	var target string
	switch {
	case targetExplicit:
		target = strings.TrimSpace(*targetFlag)
	case fs.NArg() == 1:
		target = strings.TrimSpace(fs.Arg(0))
	default:
		target = "."
	}
	if err := validateSyftTarget(target); err != nil {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_GENERATE_INVALID_TARGET",
			sanitizeStderrText(err.Error()),
			"bomhound generate --output enriched.cdx.json .",
			"Targets starting with '-', empty/whitespace, or containing NUL bytes are rejected to prevent CLI option injection.", "", 2)
	}
	if *offline {
		if err := validateOfflineSyftTarget(target); err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_GENERATE_OFFLINE_REMOTE_TARGET",
				sanitizeStderrText(err.Error()),
				"bomhound generate --offline --output enriched.cdx.json .",
				"In --offline mode only local paths and local archive/dir schemes are permitted, and HTTP(S) proxy env vars are stripped.", "", 2)
		}
	}

	syftPath, explicitErr := resolveSyftBinary(*syftBin)
	if explicitErr != nil {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_SYFT_NOT_FOUND",
			sanitizeStderrText(explicitErr.Error()),
			"brew install syft",
			"bomhound generate wraps syft to build a base CycloneDX JSON SBOM before running bomhound enrichment. Use `bomhound enrich` when you already have an SBOM.",
			"", 2)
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
	if *dryRun {
		dest := outFile
		if dest == "" || dest == "-" {
			dest = "<stdout>"
		}
		if !*quiet {
			_, _ = fmt.Fprintf(stderr, "[DRY-RUN] generate %s -> %s (syft=%s, offline=%t, ai_bom=%t, timeout=%s)\n",
				sanitizeStderrText(target), sanitizeStderrText(dest), sanitizeStderrText(syftPath), *offline, aiCfg != nil, *timeout)
		}
		if asJSON {
			writeJSONStdout(stdout, map[string]any{
				"status":   "ok",
				"dry_run":  true,
				"target":   target,
				"output":   dest,
				"syft_bin": syftPath,
				"offline":  *offline,
				"ai_bom":   aiCfg != nil,
				"timeout":  timeout.String(),
			})
		}
		return 0
	}

	rawSBOM, errCode, errMsg := runSyftGenerate(syftPath, target, *timeout, *offline, defaultMaxSyftOutputBytes)
	if errCode != "" {
		return emitFixForward(stderr, asJSON, *showWhy, errCode,
			sanitizeStderrText(errMsg),
			"bomhound doctor",
			"syft must succeed and emit CycloneDX JSON within the configured --timeout and size limit.", "", 1)
	}

	cdxBOM, cdxFormat, err := parser.ParseSBOMReader(bytes.NewReader(rawSBOM))
	if err != nil {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_PARSE_ERROR",
			fmt.Sprintf("Error parsing syft CycloneDX output: %v", err),
			"bomhound explain cyclonedx --why", "", "", 1)
	}
	if cdxFormat != cdx.BOMFileFormatJSON {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_PARSE_ERROR",
			fmt.Sprintf("Expected CycloneDX JSON output from syft, got format %v", cdxFormat),
			"bomhound explain cyclonedx --why",
			"bomhound generate invokes syft with `-o cyclonedx-json` and fails closed on non-JSON output.", "", 1)
	}

	return enrichParsedBOM(enrichExecOptions{
		inputLabel:   "syft:" + target,
		outFile:      outFile,
		aiCfg:        aiCfg,
		offline:      *offline,
		concurrency:  *concurrency,
		configPath:   *configPath,
		cacheFlag:    *cacheFlag,
		locksmithKey: *locksmithKey,
		tokenStdin:   *tokenStdin,
		quiet:        *quiet,
		asJSON:       asJSON,
		showWhy:      *showWhy,
	}, cdxBOM, cdxFormat, stdin, stdout, stderr)
}

func validateSyftTarget(target string) error {
	if target == "" {
		return errors.New("scan target must not be empty")
	}
	if strings.ContainsRune(target, '\x00') {
		return errors.New("scan target must not contain NUL bytes")
	}
	if strings.HasPrefix(target, "-") {
		return fmt.Errorf("scan target %q must not start with '-'", target)
	}
	return nil
}

func validateOfflineSyftTarget(target string) error {
	lower := strings.ToLower(target)
	for _, prefix := range rejectedOfflineSchemes {
		if strings.HasPrefix(lower, prefix) {
			return fmt.Errorf("remote target scheme %q is not allowed with --offline", prefix)
		}
	}
	for _, prefix := range allowedOfflineSchemes {
		if strings.HasPrefix(lower, prefix) {
			rest := strings.TrimSpace(target[len(prefix):])
			if rest == "" {
				return fmt.Errorf("offline target %q is missing a local path", target)
			}
			return nil
		}
	}
	if _, err := os.Stat(target); err != nil {
		return fmt.Errorf("target %q does not exist locally (remote references are disallowed with --offline)", target)
	}
	return nil
}

func resolveSyftBinary(explicitPath string) (string, error) {
	candidate := strings.TrimSpace(explicitPath)
	if explicitPath != "" && candidate == "" {
		return "", errors.New("--syft-bin must not be empty or whitespace")
	}
	if candidate != "" {
		for _, seg := range strings.Split(strings.ReplaceAll(candidate, "\\", "/"), "/") {
			if seg == ".." {
				return "", fmt.Errorf("refusing '..' path traversal in --syft-bin %q", candidate)
			}
		}
	} else {
		lookedUp, err := exec.LookPath("syft")
		if err != nil {
			return "", errors.New("syft binary not found on PATH (install syft or pass --syft-bin <path>)")
		}
		candidate = lookedUp
	}

	absCandidate, err := filepath.Abs(candidate)
	if err != nil {
		return "", fmt.Errorf("failed to absolutize syft binary %q: %w", candidate, err)
	}
	resolved, err := filepath.EvalSymlinks(absCandidate)
	if err != nil {
		return "", fmt.Errorf("failed to resolve syft binary %q: %w", absCandidate, err)
	}
	fi, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("failed to stat syft binary %q: %w", resolved, err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("syft binary %q is not a regular file", resolved)
	}
	if runtime.GOOS == "windows" {
		ext := strings.ToLower(filepath.Ext(resolved))
		if ext != ".exe" {
			return "", fmt.Errorf("syft binary %q must be a .exe executable on Windows", resolved)
		}
	} else {
		if fi.Mode()&0o111 == 0 {
			return "", fmt.Errorf("syft binary %q is not executable", resolved)
		}
		if fi.Mode()&0o002 != 0 {
			return "", fmt.Errorf("refusing world-writable syft binary %q", resolved)
		}
	}
	return resolved, nil
}

func buildSafeSyftEnv(getenv func(string) string, offline bool) []string {
	env := make([]string, 0, len(allowedSyftEnvKeys)+len(proxySyftEnvKeys)+len(windowsCoreSyftEnvKeys)+1)
	for _, key := range allowedSyftEnvKeys {
		if val := getenv(key); val != "" {
			env = append(env, key+"="+val)
		}
	}
	if !offline {
		for _, key := range proxySyftEnvKeys {
			if val := getenv(key); val != "" {
				env = append(env, key+"="+val)
			}
		}
	}
	if runtime.GOOS == "windows" {
		for _, key := range windowsCoreSyftEnvKeys {
			if val := getenv(key); val != "" {
				env = append(env, key+"="+val)
			}
		}
	}
	env = append(env, "SYFT_CHECK_FOR_APP_UPDATE=false")
	return env
}

func createNeutralSyftConfig() (string, error) {
	f, err := os.CreateTemp("", "bomhound-syft-config-*.yaml")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if _, err := f.WriteString("{}\n"); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

func sanitizeStderrText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inEscape := false
	for _, r := range s {
		if inEscape {
			// Consume ANSI CSI sequences up to final byte (@..~).
			if r >= '@' && r <= '~' {
				inEscape = false
			}
			continue
		}
		if r == '\x1b' {
			inEscape = true
			continue
		}
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

type boundedBuffer struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	limit    int64
	exceeded bool
	onExceed func()
}

func newBoundedBuffer(limit int64, onExceed func()) *boundedBuffer {
	return &boundedBuffer{limit: limit, onExceed: onExceed}
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	remaining := b.limit - int64(b.buf.Len())
	if int64(len(p)) > remaining {
		if remaining > 0 {
			_, _ = b.buf.Write(p[:remaining])
		}
		first := !b.exceeded
		b.exceeded = true
		cb := b.onExceed
		b.mu.Unlock()
		if first && cb != nil {
			cb()
		}
		return len(p), nil
	}
	n, err := b.buf.Write(p)
	b.mu.Unlock()
	return n, err
}

func (b *boundedBuffer) TakeBytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.buf.Bytes()
	b.buf = bytes.Buffer{}
	return out
}

func (b *boundedBuffer) Exceeded() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.exceeded
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func runSyftGenerate(syftPath, target string, timeout time.Duration, offline bool, maxOutputBytes int64) ([]byte, string, string) {
	neutralCfg, err := createNeutralSyftConfig()
	if err != nil {
		return nil, "BOMHOUND_SYFT_CONFIG_INIT_FAILED", fmt.Sprintf("failed to create isolated syft config: %v", err)
	}
	defer func() { _ = os.Remove(neutralCfg) }()

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Never invoke a shell; isolate CWD .syft.yaml via neutral config and terminate args before target.
	cmd, err := kitproc.Command(ctx, syftPath, []string{"-q", "-o", "cyclonedx-json", "-c", neutralCfg, "--", target}, kitproc.Options{
		EnvAllowlist: []string{},
		ExtraEnv:     buildSafeSyftEnv(os.Getenv, offline),
		WaitDelay:    250 * time.Millisecond,
		Setpgid:      true,
	})
	if err != nil {
		return nil, "BOMHOUND_SYFT_FAILED", fmt.Sprintf("failed to configure syft command: %v", err)
	}
	setKillGroupCancel(cmd)
	cmd.Stdin = nil // keep stdin exclusive for bomhound --token-stdin

	stdoutBuf := newBoundedBuffer(maxOutputBytes, cancel)
	stderrBuf := newBoundedBuffer(maxSyftStderrBytes, nil)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	err = cmd.Run()
	if stdoutBuf.Exceeded() {
		return nil, "BOMHOUND_SYFT_OUTPUT_TOO_LARGE",
			fmt.Sprintf("syft output exceeded maximum allowed size (%d bytes)", maxOutputBytes)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, "BOMHOUND_SYFT_TIMEOUT",
			fmt.Sprintf("syft timed out after %s", timeout)
	}
	if err != nil {
		snippet := truncateUTF8(strings.TrimSpace(sanitizeStderrText(stderrBuf.String())), maxSyftStderrSnippet)
		if snippet != "" {
			return nil, "BOMHOUND_SYFT_FAILED", fmt.Sprintf("syft failed: %v: %s", err, snippet)
		}
		return nil, "BOMHOUND_SYFT_FAILED", fmt.Sprintf("syft failed: %v", err)
	}
	return stdoutBuf.TakeBytes(), "", ""
}

func printGenerateUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `bomhound generate — Generate CycloneDX SBOM via syft & Enrich with bomhound

Usage:
  bomhound generate [flags] [target]

Examples:
  bomhound generate --offline --output enriched.cdx.json .
  bomhound generate --offline --ai-bom .ai-bom.yaml --output enriched.cdx.json .
  bomhound generate --locksmith-key GH-Read . > enriched.cdx.json

Flags:
  --target, -t       Directory, archive, or image reference to scan (default: '.')
  --output, -o       Path to output enriched CycloneDX SBOM (default: stdout)
  --ai-bom           Path to repo-local .ai-bom.yaml (confined via os.OpenRoot)
  --root             Workspace root directory for os.OpenRoot confinement (default: cwd)
  --offline          Enforce local-only syft scan (blocks remote schemes/proxies) and skip copyright lookups
  --concurrency, -c  Number of concurrent copyright workers (default: 5)
  --config           Path to .bomhound.yaml configuration file
  --cache            Path to legacy cache JSON file (default: ~/.cache/bomhound)
  --locksmith-key    Key name for GitHub token in Locksmith vault
  --token-stdin      Read GitHub token from standard input
  --syft-bin         Optional explicit path to syft binary (default: PATH lookup)
  --timeout          Maximum duration for syft execution (default: 5m)
  --dry-run          Validate target and syft resolution without running syft
  --json, -j         Emit structured JSON summary (with --output/--dry-run) and FixForwardError JSON on stderr (or BOMHOUND_OUTPUT=json)
  --quiet, -q        Suppress informational stderr output
  --why              Include progressive-disclosure context on stderr failures`)
}
