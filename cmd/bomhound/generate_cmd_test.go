package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

const sampleGeneratedCDX = `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "components": [
    {
      "type": "library",
      "name": "example-lib",
      "version": "1.0.0",
      "purl": "pkg:golang/example.com/lib@v1.0.0"
    }
  ]
}`

func writeFakeSyft(t *testing.T, dir, body string) string {
	t.Helper()
	path := filepath.Join(dir, "syft")
	content := "#!/bin/sh\n" + body + "\n"
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write fake syft: %v", err)
	}
	return path
}

func TestGenerateMissingSyft(t *testing.T) {
	t.Setenv("PATH", t.TempDir())

	t.Run("text", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"generate", "--offline", "."}, strings.NewReader(""), &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2, got %d (stderr=%q)", code, errBuf.String())
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty stdout, got %q", out.String())
		}
		if !strings.Contains(errBuf.String(), "syft binary not found on PATH") {
			t.Fatalf("expected missing syft message in stderr, got %q", errBuf.String())
		}
	})

	t.Run("json", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"generate", "--offline", "--json", "."}, strings.NewReader(""), &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2, got %d (stderr=%q)", code, errBuf.String())
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty stdout, got %q", out.String())
		}
		var env map[string]any
		if err := json.Unmarshal(errBuf.Bytes(), &env); err != nil {
			t.Fatalf("expected valid JSON error on stderr, got %q (%v)", errBuf.String(), err)
		}
		if env["code"] != "BOMHOUND_SYFT_NOT_FOUND" {
			t.Fatalf("expected code BOMHOUND_SYFT_NOT_FOUND, got %v", env["code"])
		}
	})
}

func TestGenerateOptionInjectionAndWhitespaceRejected(t *testing.T) {
	cases := []string{"--config=/etc/passwd", "-o=evil", "-", "   "}
	for _, target := range cases {
		t.Run(target, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runCLI([]string{"generate", "--offline", "--json", "--target", target}, strings.NewReader(""), &out, &errBuf)
			if code != 2 {
				t.Fatalf("target=%q: expected exit 2, got %d (stderr=%q)", target, code, errBuf.String())
			}
			if out.Len() != 0 {
				t.Fatalf("target=%q: expected empty stdout, got %q", target, out.String())
			}
			if !strings.Contains(errBuf.String(), "BOMHOUND_GENERATE_INVALID_TARGET") {
				t.Fatalf("target=%q: expected BOMHOUND_GENERATE_INVALID_TARGET, got %q", target, errBuf.String())
			}
		})
	}

	// Whitespace-only --target must NOT silently fall back to positional target.
	var out, errBuf bytes.Buffer
	code := runCLI([]string{"generate", "--offline", "--json", "--target", "   ", "."}, strings.NewReader(""), &out, &errBuf)
	if code != 2 || !strings.Contains(errBuf.String(), "BOMHOUND_GENERATE_INVALID_TARGET") {
		t.Fatalf("expected exit 2 for --target whitespace + positional, got code=%d stderr=%q", code, errBuf.String())
	}
}

func TestGenerateOfflineRejectsRemoteTargets(t *testing.T) {
	cases := []string{"registry:alpine:latest", "docker:ubuntu:latest", "alpine:latest"}
	for _, target := range cases {
		t.Run(target, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runCLI([]string{"generate", "--offline", "--json", target}, strings.NewReader(""), &out, &errBuf)
			if code != 2 {
				t.Fatalf("target=%q: expected exit 2, got %d (stderr=%q)", target, code, errBuf.String())
			}
			if out.Len() != 0 {
				t.Fatalf("target=%q: expected empty stdout, got %q", target, out.String())
			}
			if !strings.Contains(errBuf.String(), "BOMHOUND_GENERATE_OFFLINE_REMOTE_TARGET") {
				t.Fatalf("target=%q: expected BOMHOUND_GENERATE_OFFLINE_REMOTE_TARGET, got %q", target, errBuf.String())
			}
		})
	}
}

func TestGenerateInvalidTimeout(t *testing.T) {
	for _, dur := range []string{"0s", "-1s"} {
		t.Run(dur, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runCLI([]string{"generate", "--offline", "--timeout", dur, "."}, strings.NewReader(""), &out, &errBuf)
			if code != 2 {
				t.Fatalf("timeout=%s: expected exit 2, got %d (stderr=%q)", dur, code, errBuf.String())
			}
			if out.Len() != 0 {
				t.Fatalf("timeout=%s: expected empty stdout, got %q", dur, out.String())
			}
		})
	}
}

func TestResolveSyftBinaryAbsolutizesBareNameAndRejectsWorldWritable(t *testing.T) {
	dir := t.TempDir()
	fake := writeFakeSyft(t, dir, `exit 0`)

	t.Chdir(dir)
	resolved, err := resolveSyftBinary("syft")
	if err != nil {
		t.Fatalf("resolveSyftBinary bare name failed: %v", err)
	}
	if !filepath.IsAbs(resolved) {
		t.Fatalf("expected absolute path from resolveSyftBinary, got %q", resolved)
	}
	want, err := filepath.EvalSymlinks(fake)
	if err != nil {
		t.Fatalf("EvalSymlinks(fake): %v", err)
	}
	if resolved != want {
		t.Fatalf("resolved=%q, want=%q", resolved, want)
	}

	if err := os.Chmod(fake, 0o777); err != nil {
		t.Fatalf("chmod 0777: %v", err)
	}
	if _, err := resolveSyftBinary(fake); err == nil || !strings.Contains(err.Error(), "world-writable") {
		t.Fatalf("expected world-writable rejection, got err=%v", err)
	}
}

func TestGenerateEndToEndFileAndEnvSanitization(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args.txt")
	envFile := filepath.Join(dir, "env.txt")
	outFile := filepath.Join(dir, "enriched.cdx.json")

	fakeSyft := writeFakeSyft(t, dir, `
printf '%s\n' "$@" > "`+argsFile+`"
printf 'GITHUB_TOKEN=%s\nGH_TOKEN=%s\nHTTP_PROXY=%s\nHTTPS_PROXY=%s\nSYFT_CHECK_FOR_APP_UPDATE=%s\n' "${GITHUB_TOKEN:-}" "${GH_TOKEN:-}" "${HTTP_PROXY:-}" "${HTTPS_PROXY:-}" "${SYFT_CHECK_FOR_APP_UPDATE:-}" > "`+envFile+`"
cat <<'EOF'
`+sampleGeneratedCDX+`
EOF`)

	t.Setenv("GITHUB_TOKEN", "ghp_super_secret_should_not_leak")
	t.Setenv("GH_TOKEN", "gho_super_secret_should_not_leak")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9999")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9999")

	var out, errBuf bytes.Buffer
	code := runCLI([]string{
		"generate", "--offline",
		"--syft-bin", fakeSyft,
		"--output", outFile,
		"--json",
		".",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%q)", code, errBuf.String())
	}

	gotArgsBytes, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read args file: %v", err)
	}
	gotArgs := strings.Split(strings.TrimSpace(string(gotArgsBytes)), "\n")
	if len(gotArgs) != 7 || gotArgs[0] != "-q" || gotArgs[1] != "-o" || gotArgs[2] != "cyclonedx-json" || gotArgs[3] != "-c" || gotArgs[5] != "--" || gotArgs[6] != "." {
		t.Fatalf("unexpected syft args: %q", gotArgs)
	}
	if !strings.Contains(filepath.Base(gotArgs[4]), "bomhound-syft-config-") {
		t.Fatalf("expected isolated neutral syft config file, got %q", gotArgs[4])
	}
	if _, err := os.Stat(gotArgs[4]); !os.IsNotExist(err) {
		t.Fatalf("expected neutral temp config %q to be removed after run", gotArgs[4])
	}

	gotEnvBytes, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatalf("read env file: %v", err)
	}
	gotEnv := string(gotEnvBytes)
	for _, wantLine := range []string{
		"GITHUB_TOKEN=\n",
		"GH_TOKEN=\n",
		"HTTP_PROXY=\n",
		"HTTPS_PROXY=\n",
		"SYFT_CHECK_FOR_APP_UPDATE=false\n",
	} {
		if !strings.Contains(gotEnv, wantLine) {
			t.Fatalf("expected %q in child env, got %q", wantLine, gotEnv)
		}
	}

	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read output SBOM: %v", err)
	}
	bom := cdx.NewBOM()
	if err := cdx.NewBOMDecoder(bytes.NewReader(data), cdx.BOMFileFormatJSON).Decode(bom); err != nil {
		t.Fatalf("decode output CycloneDX JSON: %v", err)
	}
	if bom.Components == nil || len(*bom.Components) != 1 || (*bom.Components)[0].Name != "example-lib" {
		t.Fatalf("unexpected decoded components: %+v", bom.Components)
	}

	var summary map[string]any
	if err := json.Unmarshal(out.Bytes(), &summary); err != nil {
		t.Fatalf("expected JSON summary on stdout, got %q (%v)", out.String(), err)
	}
	if summary["status"] != "ok" || summary["input"] != "syft:." {
		t.Fatalf("unexpected JSON summary: %+v", summary)
	}
}

func TestGenerateStdinIsolationForTokenStdin(t *testing.T) {
	dir := t.TempDir()
	stdinCapture := filepath.Join(dir, "stdin.txt")
	fakeSyft := writeFakeSyft(t, dir, `
cat > "`+stdinCapture+`"
cat <<'EOF'
`+sampleGeneratedCDX+`
EOF`)

	// Using --token-stdin without --offline ensures syft gets empty stdin while bomhound reads stdin.
	var out, errBuf bytes.Buffer
	_ = runCLI([]string{
		"generate",
		"--syft-bin", fakeSyft,
		"--token-stdin",
		"--cache", filepath.Join(dir, "cache.json"),
		"--config", filepath.Join(dir, "missing.yaml"),
		".",
	}, strings.NewReader("fake-token-never-seen-by-syft\n"), &out, &errBuf)

	captured, err := os.ReadFile(stdinCapture)
	if err != nil {
		t.Fatalf("read stdin capture: %v", err)
	}
	if len(captured) != 0 {
		t.Fatalf("syft must not receive stdin token bytes, got %q", string(captured))
	}
}

func TestGenerateRejectsUnexpectedXMLOutput(t *testing.T) {
	dir := t.TempDir()
	fakeSyft := writeFakeSyft(t, dir, `printf '<?xml version="1.0"?><bom xmlns="http://cyclonedx.org/schema/bom/1.6"/>'`)

	var out, errBuf bytes.Buffer
	code := runCLI([]string{"generate", "--offline", "--json", "--syft-bin", fakeSyft, "."}, strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1, got %d (stderr=%q)", code, errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout, got %q", out.String())
	}
	if !strings.Contains(errBuf.String(), "BOMHOUND_PARSE_ERROR") {
		t.Fatalf("expected BOMHOUND_PARSE_ERROR, got %q", errBuf.String())
	}
}

func TestGenerateStdoutPipeMode(t *testing.T) {
	dir := t.TempDir()
	fakeSyft := writeFakeSyft(t, dir, `cat <<'EOF'
`+sampleGeneratedCDX+`
EOF`)

	var out, errBuf bytes.Buffer
	code := runCLI([]string{"generate", "--offline", "--syft-bin", fakeSyft, "."}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%q)", code, errBuf.String())
	}

	bom := cdx.NewBOM()
	if err := cdx.NewBOMDecoder(bytes.NewReader(out.Bytes()), cdx.BOMFileFormatJSON).Decode(bom); err != nil {
		t.Fatalf("stdout is not valid CycloneDX JSON: %v (stdout=%q)", err, out.String())
	}
	if bom.Components == nil || len(*bom.Components) != 1 {
		t.Fatalf("expected 1 component, got %+v", bom.Components)
	}
}

func TestGenerateAIBOMInjection(t *testing.T) {
	dir := t.TempDir()
	aiBomPath := filepath.Join(dir, ".ai-bom.yaml")
	aiYAML := `version: "1.0"
components:
  - name: "local-test-model"
    type: "machine-learning-model"
    version: "1.0.0"
    provider: "local"
    airgap_capable: true
`
	if err := os.WriteFile(aiBomPath, []byte(aiYAML), 0o600); err != nil {
		t.Fatalf("write .ai-bom.yaml: %v", err)
	}
	outFile := filepath.Join(dir, "enriched-ai.cdx.json")
	fakeSyft := writeFakeSyft(t, dir, `cat <<'EOF'
`+sampleGeneratedCDX+`
EOF`)

	var out, errBuf bytes.Buffer
	code := runCLI([]string{
		"generate", "--offline",
		"--syft-bin", fakeSyft,
		"--ai-bom", ".ai-bom.yaml",
		"--root", dir,
		"--output", outFile,
		".",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%q)", code, errBuf.String())
	}

	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	bom := cdx.NewBOM()
	if err := cdx.NewBOMDecoder(bytes.NewReader(data), cdx.BOMFileFormatJSON).Decode(bom); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if bom.Components == nil || len(*bom.Components) < 2 {
		t.Fatalf("expected AI-BOM component injected (>=2 total), got %+v", bom.Components)
	}
}

func TestGenerateDryRunJSON(t *testing.T) {
	dir := t.TempDir()
	sentinel := filepath.Join(dir, "ran")
	outFile := filepath.Join(dir, "never-created.cdx.json")
	fakeSyft := writeFakeSyft(t, dir, `echo yes > "`+sentinel+`"`)

	var out, errBuf bytes.Buffer
	code := runCLI([]string{
		"generate", "--offline",
		"--dry-run", "--json",
		"--syft-bin", fakeSyft,
		"--output", outFile,
		".",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%q)", code, errBuf.String())
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("syft should not have been executed during --dry-run")
	}
	if _, err := os.Stat(outFile); !os.IsNotExist(err) {
		t.Fatalf("output file should not have been created during --dry-run")
	}

	var plan map[string]any
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatalf("expected valid JSON plan on stdout, got %q (%v)", out.String(), err)
	}
	if plan["dry_run"] != true || plan["target"] != "." || plan["offline"] != true {
		t.Fatalf("unexpected dry-run plan: %+v", plan)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI([]string{
		"generate", "--offline",
		"--dry-run", "--json",
		"--syft-bin", fakeSyft,
		"--output", "-",
		".",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("dry-run --output - failed: code=%d stderr=%q", code, errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil || plan["output"] != "<stdout>" {
		t.Fatalf("expected output '<stdout>' for --output -, got %+v (err=%v)", plan, err)
	}
}

func TestGenerateSyftFailureAndStderrSanitization(t *testing.T) {
	dir := t.TempDir()
	fakeSyft := writeFakeSyft(t, dir, `printf '\033[31mboom detail\033[0m\r\n' >&2; exit 42`)

	var out, errBuf bytes.Buffer
	code := runCLI([]string{"generate", "--offline", "--json", "--syft-bin", fakeSyft, "."}, strings.NewReader(""), &out, &errBuf)
	if code != 1 {
		t.Fatalf("expected exit 1, got %d (stderr=%q)", code, errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout, got %q", out.String())
	}
	if !strings.Contains(errBuf.String(), "BOMHOUND_SYFT_FAILED") || !strings.Contains(errBuf.String(), "boom detail") {
		t.Fatalf("expected BOMHOUND_SYFT_FAILED with stderr snippet, got %q", errBuf.String())
	}
	if strings.Contains(errBuf.String(), "\\u001b") || strings.Contains(errBuf.String(), "\x1b") {
		t.Fatalf("expected ANSI escape stripped from stderr, got %q", errBuf.String())
	}

	// Rune-safe truncation check.
	longUTF8 := strings.Repeat("é", 600)
	got := truncateUTF8(longUTF8, maxSyftStderrSnippet)
	if !utf8.ValidString(got) || !strings.HasSuffix(got, "...") {
		t.Fatalf("expected valid UTF-8 truncated string, got len=%d valid=%t", len(got), utf8.ValidString(got))
	}
}

func TestGenerateSyftTimeoutKillsProcessGroup(t *testing.T) {
	dir := t.TempDir()
	fakeSyft := writeFakeSyft(t, dir, `sleep 5`)

	start := time.Now()
	var out, errBuf bytes.Buffer
	code := runCLI([]string{
		"generate", "--offline", "--json",
		"--syft-bin", fakeSyft,
		"--timeout", "150ms",
		".",
	}, strings.NewReader(""), &out, &errBuf)
	elapsed := time.Since(start)
	if code != 1 {
		t.Fatalf("expected exit 1, got %d (stderr=%q)", code, errBuf.String())
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout, got %q", out.String())
	}
	if !strings.Contains(errBuf.String(), "BOMHOUND_SYFT_TIMEOUT") {
		t.Fatalf("expected BOMHOUND_SYFT_TIMEOUT, got %q", errBuf.String())
	}
	if elapsed > 2*time.Second {
		t.Fatalf("timeout took too long (%v); process group was likely not killed", elapsed)
	}
}

func TestGenerateSyftOutputTooLarge(t *testing.T) {
	dir := t.TempDir()
	fakeSyft := writeFakeSyft(t, dir, `printf '%0200d' 0`)

	_, errCode, errMsg := runSyftGenerate(fakeSyft, ".", 5*time.Second, true, 64)
	if errCode != "BOMHOUND_SYFT_OUTPUT_TOO_LARGE" {
		t.Fatalf("expected BOMHOUND_SYFT_OUTPUT_TOO_LARGE, got code=%q msg=%q", errCode, errMsg)
	}
}

func TestRunSyftGenerateKillsGrandchildOnCancel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX trap test")
	}
	dir := t.TempDir()
	fakeSyft := writeFakeSyft(t, dir, "trap '' TERM\n(trap '' TERM; sleep 30) &\nwait")

	start := time.Now()
	_, errCode, _ := runSyftGenerate(fakeSyft, ".", 120*time.Millisecond, true, 1<<20)
	if errCode != "BOMHOUND_SYFT_TIMEOUT" {
		t.Fatalf("expected BOMHOUND_SYFT_TIMEOUT, got %q", errCode)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("SIGTERM-resistant syft grandchild delayed exit beyond 2s: %v", elapsed)
	}
}
