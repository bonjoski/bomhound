package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestBomhoundDocsParityAndZeroPrivateRefs(t *testing.T) {
	var helpBuf, errBuf bytes.Buffer
	if code := runCLI([]string{"--help"}, strings.NewReader(""), &helpBuf, &errBuf); code != 0 {
		t.Fatalf("root --help failed: code=%d stderr=%q", code, errBuf.String())
	}
	helpText := helpBuf.String()

	requiredLiveCommands := []string{
		"generate",
		"enrich",
		"vex",
		"bundle",
		"doctor",
		"cache",
		"explain",
		"policy",
		"completion",
		"version",
	}
	for _, cmd := range requiredLiveCommands {
		if !strings.Contains(helpText, cmd) {
			t.Fatalf("root --help missing live subcommand %q", cmd)
		}
	}

	repoRoot := filepath.Join("..", "..")
	docFiles := []string{"README.md", "llms.txt", "AGENTS.md"}
	bannedPhantomRe := regexp.MustCompile(`(?i)\bbomhound\s+(resolve|parse)\b`)

	for _, name := range docFiles {
		raw, err := os.ReadFile(filepath.Join(repoRoot, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(raw)

		for _, cmd := range requiredLiveCommands {
			if !strings.Contains(text, cmd) {
				t.Errorf("%s missing live subcommand %q", name, cmd)
			}
		}
		if match := bannedPhantomRe.FindString(text); match != "" {
			t.Errorf("%s still references nonexistent command %q", name, match)
		}
	}
}
