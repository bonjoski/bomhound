package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/bonjoski/bomhound/pkg/ux"
)

func TestPipeSafety_InvalidFlagsNeverCorruptStdoutAndEmitFixForwardJSON(t *testing.T) {
	cases := []struct {
		name      string
		args      []string
		wantHint  string
		wantJSON  bool
		wantCode  string
		checkExit int
	}{
		{
			name:      "root unknown flag text stderr only",
			args:      []string{"--outpt-dir", "/tmp"},
			wantHint:  "--output-dir",
			wantJSON:  false,
			checkExit: 2,
		},
		{
			name:      "root unknown flag with --json emits FixForwardError JSON on stderr",
			args:      []string{"--bogus-flag", "--json"},
			wantJSON:  true,
			wantCode:  "BOMHOUND_INVALID_FLAGS",
			checkExit: 2,
		},
		{
			name:      "root unknown flag with -json emits FixForwardError JSON on stderr",
			args:      []string{"-json", "--bogus-flag"},
			wantJSON:  true,
			wantCode:  "BOMHOUND_INVALID_FLAGS",
			checkExit: 2,
		},
		{
			name:      "enrich unknown flag keeps stdout empty and emits JSON on stderr",
			args:      []string{"enrich", "--inpt", "sbom.json", "--json"},
			wantHint:  "--input",
			wantJSON:  true,
			wantCode:  "BOMHOUND_INVALID_FLAGS",
			checkExit: 2,
		},
		{
			name:      "bundle unknown flag keeps stdout empty and emits JSON on stderr",
			args:      []string{"bundle", "--bogus-bundle-flag", "--json"},
			wantJSON:  true,
			wantCode:  "BOMHOUND_INVALID_FLAGS",
			checkExit: 2,
		},
		{
			name:      "vex unknown flag keeps stdout empty and emits JSON on stderr",
			args:      []string{"vex", "--bogus-vex-flag", "--json"},
			wantJSON:  true,
			wantCode:  "BOMHOUND_INVALID_FLAGS",
			checkExit: 2,
		},
		{
			name:      "vex kernel unknown flag keeps stdout empty and emits JSON on stderr",
			args:      []string{"vex", "kernel", "--bogus-kconfig", "--json"},
			wantJSON:  true,
			wantCode:  "BOMHOUND_INVALID_FLAGS",
			checkExit: 2,
		},
		{
			name:      "policy manifest unknown flag keeps stdout empty and emits JSON on stderr",
			args:      []string{"policy", "manifest", "--bogus-policy-flag", "--json"},
			wantJSON:  true,
			wantCode:  "BOMHOUND_INVALID_FLAGS",
			checkExit: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runCLI(tc.args, strings.NewReader(`{"bomFormat":"CycloneDX"}`), &stdout, &stderr)
			if code != tc.checkExit {
				t.Fatalf("expected exit %d, got %d (stdout=%q stderr=%q)", tc.checkExit, code, stdout.String(), stderr.String())
			}
			// CRITICAL UNIX PIPE INVARIANT: stdout MUST be strictly empty on parse errors.
			if stdout.Len() != 0 {
				t.Fatalf("PIPE CORRUPTION: expected empty stdout on flag parse error, got %d bytes: %q", stdout.Len(), stdout.String())
			}
			// Full --help wall must NOT be dumped on parse errors.
			if strings.Contains(stderr.String(), "Subcommands:") || strings.Contains(stderr.String(), "Flags:") {
				t.Fatalf("unexpected full --help dump on stderr parse error: %q", stderr.String())
			}
			if tc.wantHint != "" && !strings.Contains(stderr.String(), tc.wantHint) {
				t.Fatalf("expected closest-flag hint %q in stderr, got: %q", tc.wantHint, stderr.String())
			}
			if tc.wantJSON {
				var ffe ux.FixForwardError
				if err := json.Unmarshal(stderr.Bytes(), &ffe); err != nil {
					t.Fatalf("expected valid FixForwardError JSON on stderr, got %v: %q", err, stderr.String())
				}
				if ffe.Code != tc.wantCode || ffe.ExitCode != 2 {
					t.Fatalf("unexpected FixForwardError: %+v", ffe)
				}
			}
		})
	}
}

func TestHelpFlags_RouteToStdoutExitZero(t *testing.T) {
	helpInvocations := [][]string{
		{"--help"},
		{"-h"},
		{"-help"},
		{"help"},
		{"enrich", "--help"},
		{"enrich", "-h"},
		{"bundle", "--help"},
		{"vex", "--help"},
		{"vex", "kernel", "--help"},
		{"policy", "--help"},
		{"policy", "manifest", "--help"},
		{"policy", "validate", "--help"},
	}

	for _, args := range helpInvocations {
		var stdout, stderr bytes.Buffer
		code := runCLI(args, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("%v: expected exit 0, got %d (stderr=%q)", args, code, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("%v: expected empty stderr on help, got %q", args, stderr.String())
		}
		if stdout.Len() == 0 {
			t.Fatalf("%v: expected non-empty help on stdout", args)
		}
	}
}

func TestJSONEnvPrecedence_ExplicitJSONFalseOverridesEnv(t *testing.T) {
	t.Setenv("BOMHOUND_OUTPUT", "json")
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"--json=false", "--bogus-flag"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 || stdout.Len() != 0 {
		t.Fatalf("expected exit 2 with empty stdout, got code=%d stdout=%q", code, stdout.String())
	}
	if strings.HasPrefix(strings.TrimSpace(stderr.String()), "{") {
		t.Fatalf("--json=false failed to override BOMHOUND_OUTPUT=json: %q", stderr.String())
	}
}
