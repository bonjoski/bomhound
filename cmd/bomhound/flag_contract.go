package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/bonjoski/bomhound/pkg/ux"
)

// parseFlagSetSafe parses a Go flag.FlagSet with strict UNIX pipe safety:
//   - Discards stdlib flag output so invalid flags NEVER write raw errors or a
//     40-line usage dump to STDOUT (preserving `cat sbom.json | bomhound > out.json`).
//   - Intercepts flag.ErrHelp (-h, -help, --help) to print usage strictly to STDOUT (exit 0).
//   - On parse errors, pre-scans --json/-json (and BOMHOUND_OUTPUT=json) and emits a
//     concise UB-CLI-v2 FixForwardError to STDERR with exit code 2 (STDOUT stays empty).
func parseFlagSetSafe(
	fs *flag.FlagSet,
	args []string,
	cmdName string,
	helpFn func(io.Writer),
	stdout, stderr io.Writer,
) (handled bool, exitCode int) {
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}

	err := fs.Parse(args)
	if err == nil {
		return false, 0
	}
	if errors.Is(err, flag.ErrHelp) {
		if helpFn != nil {
			helpFn(stdout)
		}
		return true, 0
	}

	asJSON := wantsBomhoundJSON(args, os.Getenv)
	showWhy := wantsBomhoundWhy(args)
	summary := fmt.Sprintf("Invalid flags for `%s`: %v", cmdName, err)
	if suggestion := suggestClosestFlag(fs, err.Error()); suggestion != "" {
		summary = fmt.Sprintf("%s (did you mean `--%s`?)", summary, suggestion)
	}

	ffe := &ux.FixForwardError{
		Tool:           "bomhound",
		Code:           "BOMHOUND_INVALID_FLAGS",
		Summary:        summary,
		RemediationCmd: fmt.Sprintf("%s --help", cmdName),
		WhyOneLiner:    "Flag parse errors write only to stderr (leaving stdout empty) so UNIX SBOM pipes are never corrupted.",
		DeepWhy:        fmt.Sprintf("Run `%s --help` to see all valid flags. Pass `--json` (or set BOMHOUND_OUTPUT=json) for machine-readable stderr error envelopes.", cmdName),
		ExitCode:       2,
	}
	_ = ffe.Render(stderr, asJSON, showWhy)
	return true, 2
}

func isBomhoundHelpArg(arg string) bool {
	return arg == "help" || arg == "-h" || arg == "-help" || arg == "--help"
}

// wantsBomhoundJSON inspects args prior to flag.Parse() using BOMHOUND_OUTPUT=json as
// default and last-wins strconv.ParseBool on --json / -json / -j flags (stopping at --).
func wantsBomhoundJSON(args []string, getenv func(string) string) bool {
	res := false
	if getenv != nil {
		res = strings.EqualFold(strings.TrimSpace(getenv("BOMHOUND_OUTPUT")), "json")
	}
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--json" || a == "-json" || a == "-j" {
			res = true
			continue
		}
		if val, ok := strings.CutPrefix(a, "--json="); ok {
			if parsed, err := strconv.ParseBool(val); err == nil {
				res = parsed
			}
			continue
		}
		if val, ok := strings.CutPrefix(a, "-json="); ok {
			if parsed, err := strconv.ParseBool(val); err == nil {
				res = parsed
			}
		}
	}
	return res
}

func wantsBomhoundWhy(args []string) bool {
	res := false
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--why" || a == "-why" {
			res = true
			continue
		}
		if val, ok := strings.CutPrefix(a, "--why="); ok {
			if parsed, err := strconv.ParseBool(val); err == nil {
				res = parsed
			}
			continue
		}
		if val, ok := strings.CutPrefix(a, "-why="); ok {
			if parsed, err := strconv.ParseBool(val); err == nil {
				res = parsed
			}
		}
	}
	return res
}

func suggestClosestFlag(fs *flag.FlagSet, errMsg string) string {
	const prefix = "flag provided but not defined: -"
	idx := strings.Index(errMsg, prefix)
	if idx < 0 {
		return ""
	}
	bad := strings.TrimLeft(strings.TrimSpace(errMsg[idx+len(prefix):]), "-")
	if bad == "" {
		return ""
	}

	bestName := ""
	bestDist := 3 // suggest only within edit distance <= 2
	fs.VisitAll(func(f *flag.Flag) {
		d := levenshteinDistance(bad, f.Name)
		if d < bestDist {
			bestDist = d
			bestName = f.Name
		}
	})
	return bestName
}

func levenshteinDistance(a, b string) int {
	ra := []rune(strings.ToLower(a))
	rb := []rune(strings.ToLower(b))
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 0
			if ra[i-1] != rb[j-1] {
				cost = 1
			}
			del := prev[j] + 1
			ins := curr[j-1] + 1
			sub := prev[j-1] + cost
			m := del
			if ins < m {
				m = ins
			}
			if sub < m {
				m = sub
			}
			curr[j] = m
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}

func emitFixForward(stderr io.Writer, asJSON, showWhy bool, code, summary, remediation, whyOneLiner, deepWhy string, exitCode int) int {
	ffe := &ux.FixForwardError{
		Tool:           "bomhound",
		Code:           code,
		Summary:        summary,
		RemediationCmd: remediation,
		WhyOneLiner:    whyOneLiner,
		DeepWhy:        deepWhy,
		ExitCode:       exitCode,
	}
	_ = ffe.Render(stderr, asJSON, showWhy)
	return exitCode
}

func writeJSONStdout(stdout io.Writer, v any) {
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func flagWasExplicit(fs *flag.FlagSet, names ...string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		for _, n := range names {
			if f.Name == n {
				found = true
				return
			}
		}
	})
	return found
}
