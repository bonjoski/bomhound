package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/bonjoski/kit/redact"
)

func TestConfigureLogger_RedactionAndFormats(t *testing.T) {
	val := "ghp_" + "test" + "SecretValue12345"
	wrapped := redact.NewSecret(val)

	if got := wrapped.String(); got != "[REDACTED]" {
		t.Fatalf("wrapped.String() got %q, want [REDACTED]", got)
	}
	if got := fmt.Sprintf("%v", wrapped); got != "[REDACTED]" {
		t.Fatalf("fmt %%v got %q, want [REDACTED]", got)
	}
	if got := fmt.Sprintf("%#v", wrapped); got != "[REDACTED]" {
		t.Fatalf("fmt %%#v got %q, want [REDACTED]", got)
	}
	rawJSON, err := json.Marshal(map[string]any{"cred": wrapped})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(rawJSON), val) || !strings.Contains(string(rawJSON), "[REDACTED]") {
		t.Fatalf("json.Marshal leaked or missed redaction: %s", rawJSON)
	}

	for _, format := range []string{"json", "text"} {
		var buf bytes.Buffer
		logger, err := configureLogger(format, "debug", &buf)
		if err != nil {
			t.Fatalf("configureLogger(%q): %v", format, err)
		}
		logger.Info("auth check", "cred", wrapped, "raw", "bearer "+val)
		out := buf.String()
		if strings.Contains(out, val) {
			t.Fatalf("format %q leaked credential in slog output: %s", format, out)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Fatalf("format %q missing [REDACTED] in slog output: %s", format, out)
		}
	}
}

func TestConfigureLogger_Validation(t *testing.T) {
	for _, tc := range []struct {
		format  string
		level   string
		wantErr bool
	}{
		{"json", "info", false},
		{"TEXT", "DEBUG", false},
		{"", "", false},
		{"xml", "info", true},
		{"json", "verbose", true},
		{"json", "info+2", true},
		{"text", "debug-4", true},
	} {
		var buf bytes.Buffer
		logger, err := configureLogger(tc.format, tc.level, &buf)
		if (err != nil) != tc.wantErr {
			t.Fatalf("configureLogger(%q, %q) err=%v wantErr=%v", tc.format, tc.level, err, tc.wantErr)
		}
		if !tc.wantErr && logger == nil {
			t.Fatalf("configureLogger(%q, %q) returned nil logger", tc.format, tc.level)
		}
	}
}

func TestRunCLI_LogFlagsValidation(t *testing.T) {
	orig := slog.Default()
	t.Cleanup(func() { slog.SetDefault(orig) })

	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"--log-format=xml", "--version"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("invalid --log-format exit=%d, want 2 (stderr=%q)", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runCLI([]string{"--log-level=trace", "--version"}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 {
		t.Fatalf("invalid --log-level exit=%d, want 2 (stderr=%q)", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runCLI([]string{"--log-format=json", "--log-level=warn", "--version"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("valid log flags exit=%d, want 0 (stderr=%q)", code, stderr.String())
	}
}

func TestExtractLogFlagsRejectsExplicitEmpty(t *testing.T) {
	orig := slog.Default()
	t.Cleanup(func() { slog.SetDefault(orig) })

	for _, args := range [][]string{
		{"--log-format=", "--version"},
		{"--log-level=", "--version"},
	} {
		var stdout, stderr bytes.Buffer
		code := runCLI(args, strings.NewReader(""), &stdout, &stderr)
		if code != 2 {
			t.Fatalf("runCLI(%v) exit=%d, want 2 (stderr=%q)", args, code, stderr.String())
		}
	}
}
