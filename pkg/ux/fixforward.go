package ux

import (
	"fmt"
	"io"
	"strings"

	kitux "github.com/bonjoski/kit/ux"
)

// FixForwardError enforces the UB-CLI-v2 "Teach, Don't Scold" error invariant via github.com/bonjoski/kit/ux.
// Every user-facing non-zero failure MUST supply Summary, RemediationCmd, and WhyOneLiner.
type FixForwardError struct {
	Tool           string   `json:"tool"`
	Code           string   `json:"code"`            // Stable machine code, e.g. "BOMHOUND_COMPLIANCE_GATE_FAILED"
	EnvVar         string   `json:"env_var,omitempty"`
	Field          string   `json:"field,omitempty"`
	Summary        string   `json:"summary"`         // Calm 1-line explanation of what paused
	RemediationCmd string   `json:"remediation_cmd"` // Immediate copy-pasteable fix
	WhyOneLiner    string   `json:"why"`             // Single non-blocking educational sentence
	DeepWhy        string   `json:"deep_why,omitempty"`
	References     []string `json:"references,omitempty"` // CWE / legal / docs links
	ExitCode       int      `json:"exit_code"`
}

func (e *FixForwardError) Error() string {
	if e == nil {
		return ""
	}
	return SanitizeSingleLine(e.Summary)
}

// Render writes either machine-readable single-line JSON (--json), calm <=3-line default output,
// or full progressive-disclosure output (--why). All strings are ANSI/control-char sanitized.
func (e *FixForwardError) Render(w io.Writer, asJSON bool, showWhy bool) error {
	if e == nil {
		return nil
	}
	tool := e.Tool
	if !asJSON && SanitizeSingleLine(tool) == "" {
		tool = "bomhound"
	}
	ke := kitux.FixForwardError{
		Tool:            tool,
		Code:            e.Code,
		EnvVar:          e.EnvVar,
		Field:           e.Field,
		Summary:         e.Summary,
		RemediationCmd:  e.RemediationCmd,
		WhyOneLiner:     e.WhyOneLiner,
		DeepWhy:         e.DeepWhy,
		References:      e.References,
		ExitCode:        e.ExitCode,
		SupportsExplain: true,
	}
	return ke.Render(w, asJSON, showWhy)
}

// EnrichmentSummary captures aggregate license and copyright enrichment counts
// for rendering a calm <=3-line UB-CLI-v2 summary.
type EnrichmentSummary struct {
	FilesProcessed int
	Found          int
	Missing        int
	OutputTarget   string
}

// FormatEnrichmentSummary renders a calm <=3-line UB-CLI-v2 summary of CycloneDX
// license and copyright enrichment results. When showWhy is true, it appends a
// concise Apache-2.0 §4c / 17 U.S.C. §1202 progressive disclosure block.
func FormatEnrichmentSummary(s EnrichmentSummary, showWhy bool) string {
	total := s.Found + s.Missing
	rate := 100.0
	if total > 0 {
		rate = float64(s.Found) / float64(total) * 100.0
	}
	files := s.FilesProcessed
	if files <= 0 {
		files = 1
	}

	icon := "✓"
	if s.Missing > 0 {
		icon = "⚠"
	}

	cleanTarget := SanitizeSingleLine(s.OutputTarget)
	var b strings.Builder

	fmt.Fprintf(&b, "%s bomhound: enriched %d/%d components (%.1f%% copyright coverage) across %d SBOM(s)\n",
		icon, s.Found, total, rate, files)

	if s.Missing > 0 {
		fmt.Fprintf(&b, "  Next: bomhound explain attribution --why (review %d component(s) missing copyright notices)\n", s.Missing)
	} else if cleanTarget != "" {
		fmt.Fprintf(&b, "  Out:  %s\n", cleanTarget)
	} else {
		fmt.Fprintf(&b, "  Next: bomhound explain cyclonedx --why\n")
	}

	if showWhy {
		fmt.Fprintf(&b, "  Why:  Preserves upstream copyright notices in CycloneDX Evidence.Copyright for Apache-2.0 §4c and 17 U.S.C. §1202 compliance.\n")
		fmt.Fprintf(&b, "\n  Deep Dive (--why):\n")
		fmt.Fprintf(&b, "  Apache-2.0 Section 4(c) requires retaining upstream copyright, patent, trademark, and attribution notices in derivative distributions.\n")
		fmt.Fprintf(&b, "  17 U.S.C. §1202 prohibits stripping Copyright Management Information (CMI) when redistributing third-party code.\n")
		fmt.Fprintf(&b, "  Ref:  https://www.apache.org/licenses/LICENSE-2.0#redistribution\n")
		fmt.Fprintf(&b, "  Ref:  https://www.law.cornell.edu/uscode/text/17/1202\n")
	} else {
		fmt.Fprintf(&b, "  Why:  Preserves upstream attribution required by Apache-2.0 §4c & 17 U.S.C. §1202 (run `bomhound explain attribution --why`).\n")
	}

	return b.String()
}

// ValidateRemediationToken enforces strict allowlist quoting for tokens interpolated
// into FixForwardError.RemediationCmd so untrusted input can never smuggle shell metacharacters,
// flags, path traversal, or Unicode homoglyphs into copy-pasteable commands.
func ValidateRemediationToken(token string) bool {
	return kitux.ValidateRemediationToken(token)
}

// SanitizeTerminalText strips ESC, CSI, OSC, DCS/PM/APC, C0/C1 control characters, DEL,
// and Unicode bidi override characters to prevent terminal injection and clipboard hijacking.
func SanitizeTerminalText(s string) string {
	return kitux.SanitizeTerminalText(s)
}

// SanitizeSingleLine strips terminal escape sequences and flattens newlines/tabs into spaces.
func SanitizeSingleLine(s string) string {
	return kitux.SanitizeSingleLine(s)
}
