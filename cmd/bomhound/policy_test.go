package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/bonjoski/bomhound/internal/resolver"
	"github.com/bonjoski/bomhound/internal/safehttp"
	"github.com/bonjoski/bomhound/pkg/epvp"
	"github.com/bonjoski/bomhound/pkg/ux"
)

func TestCLI_PolicyManifestAndValidate(t *testing.T) {
	t.Run("manifest emits valid PPMS v1 JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"policy", "manifest", "--json"}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("invalid manifest JSON: %v", err)
		}
		if doc["tool"] != "bomhound" || doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" || doc["category"] != "supply_chain" {
			t.Fatalf("unexpected manifest header: %+v", doc)
		}
	})

	t.Run("validate accepts valid stdin payload", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"bomhound","policy":{"require_copyright_notice":true,"strict_license_attribution":true,"disallowed_licenses":["AGPL-3.0-only"],"max_redirect_hops":3}}`)
		code := runCLI([]string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || !resp.Valid {
			t.Fatalf("expected valid EPVP response, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate fails closed on invalid policy", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"bomhound","policy":{"require_copyright_notice":true,"strict_license_attribution":true,"max_redirect_hops":99}}`)
		code := runCLI([]string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != 1 {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || resp.Valid || len(resp.Errors) == 0 {
			t.Fatalf("expected invalid EPVP response with errors, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate rejects missing --stdin or positional argv smuggling", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"policy", "validate", `{"policy":{}}`}, strings.NewReader(""), &stdout, &stderr)
		if code != 2 {
			t.Fatalf("expected exit 2 (usage), got %d", code)
		}
	})
}

func TestCLI_StartupPolicyFailClosedRedactedAndEnforcement(t *testing.T) {
	const rawSentinel = "SECRET_UNTRUSTED_BOMHOUND_VALUE_9911!"

	t.Run("malformed BONJOSKI_POLICY_BOMHOUND fails closed with redacted UB-CLI-v2 JSON", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_BOMHOUND", `{"require_copyright_notice":true,"strict_license_attribution":true,"evil":"`+rawSentinel+`"}`)
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"enrich", "--offline", "--json", "--input", "missing.json"}, nil, &stdout, &stderr)
		if code != 10 {
			t.Fatalf("expected exit 10, got %d (stderr=%q)", code, stderr.String())
		}
		if strings.Contains(stderr.String(), rawSentinel) || strings.Contains(stdout.String(), rawSentinel) {
			t.Fatalf("RAW_LEAK: raw policy value echoed to output: %q", stderr.String())
		}
		var ff ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil || ff.Code != "BOMHOUND_POLICY_INVALID" || ff.EnvVar != "BONJOSKI_POLICY_BOMHOUND" || ff.Field == "" || ff.RemediationCmd == "" {
			t.Fatalf("expected redacted UB-CLI-v2 FixForwardError JSON, got err=%v body=%q ff=%+v", err, stderr.String(), ff)
		}
	})

	t.Run("oversized, trailing, and duplicate BONJOSKI_POLICY_BOMHOUND fail closed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			val  string
		}{
			{"oversized", `{"require_copyright_notice":true,"strict_license_attribution":true,"disallowed_licenses":["` + strings.Repeat("Z", epvp.MaxEnvPolicyBytes+16) + `"]}`},
			{"trailing", `{"require_copyright_notice":true,"strict_license_attribution":true}{"extra":1}`},
			{"duplicate", `{"require_copyright_notice":false,"require_copyright_notice":true,"strict_license_attribution":true}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("BONJOSKI_POLICY_BOMHOUND", tc.val)
				var stdout, stderr bytes.Buffer
				code := runCLI([]string{"enrich", "--offline", "--json", "--input", "missing.json"}, nil, &stdout, &stderr)
				if code != 10 {
					t.Fatalf("expected exit 10 for %s, got %d (stderr=%q)", tc.name, code, stderr.String())
				}
				if strings.Contains(stderr.String(), strings.Repeat("Z", 32)) {
					t.Fatalf("RAW_LEAK: oversized policy payload leaked to stderr")
				}
			})
		}
	})

	t.Run("exemptions stay operational even when BONJOSKI_POLICY_BOMHOUND is invalid", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_BOMHOUND", `{"require_copyright_notice":"not_a_bool"}`)
		for _, args := range [][]string{
			{"--help"},
			{"--version", "--json"},
			{"policy", "manifest", "--json"},
			{"policy", "validate", "--stdin"},
		} {
			var stdout, stderr bytes.Buffer
			var stdin *strings.Reader
			if len(args) >= 2 && args[1] == "validate" {
				stdin = strings.NewReader(`{"protocol_version":"1.0","tool":"bomhound","policy":{"require_copyright_notice":true,"strict_license_attribution":true}}`)
			} else {
				stdin = strings.NewReader("")
			}
			code := runCLI(args, stdin, &stdout, &stderr)
			if code != 0 {
				t.Fatalf("exempt command %v failed under invalid BONJOSKI_POLICY_BOMHOUND: code=%d stderr=%q", args, code, stderr.String())
			}
		}
		if !isPolicyExemptCommand([]string{"doctor", "--json"}) {
			t.Fatalf("expected doctor to be policy-exempt")
		}
	})

	t.Run("offline behavioral enforcement of disallowed_licenses, strict_license_attribution, and require_copyright_notice", func(t *testing.T) {
		tmp := t.TempDir()
		writeSBOM := func(name, licID, copyright string) string {
			p := filepath.Join(tmp, name)
			licJSON := ""
			if licID != "" {
				licJSON = `,"licenses":[{"license":{"id":"` + licID + `"}}]`
			}
			copyJSON := ""
			if copyright != "" {
				copyJSON = `,"copyright":"` + copyright + `"`
			}
			body := `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"demo-pkg","version":"1.0.0"` + licJSON + copyJSON + `}]}`
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			return p
		}

		t.Setenv("BONJOSKI_POLICY_BOMHOUND", `{"require_copyright_notice":true,"strict_license_attribution":true,"disallowed_licenses":["AGPL-3.0-only","GPL-3.0-only"]}`)

		// 1. Compliant SBOM succeeds offline.
		okSBOM := writeSBOM("ok.cdx.json", "Apache-2.0", "Copyright 2026 Example Corp")
		outOK := filepath.Join(tmp, "ok.out.json")
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"enrich", "--offline", "--json", "--input", okSBOM, "--output", outOK}, nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("expected exit 0 for compliant SBOM, got %d (stderr=%q)", code, stderr.String())
		}

		// 2. Disallowed license fails closed with exit 10 (BOMHOUND_POLICY_BLOCK).
		badLicSBOM := writeSBOM("agpl.cdx.json", "AGPL-3.0-only", "Copyright 2026 Example Corp")
		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{"enrich", "--offline", "--json", "--input", badLicSBOM, "--output", filepath.Join(tmp, "agpl.out.json")}, nil, &stdout, &stderr)
		if code != 10 {
			t.Fatalf("expected exit 10 for disallowed license, got %d (stderr=%q)", code, stderr.String())
		}
		var ff ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil || ff.Code != "BOMHOUND_POLICY_BLOCK" || ff.Field != "disallowed_licenses" {
			t.Fatalf("expected BOMHOUND_POLICY_BLOCK on disallowed_licenses, got err=%v raw=%q", err, stderr.String())
		}

		// 3. Unattributed license fails closed under strict_license_attribution=true.
		noLicSBOM := writeSBOM("nolic.cdx.json", "NOASSERTION", "Copyright 2026 Example Corp")
		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{"enrich", "--offline", "--json", "--input", noLicSBOM, "--output", filepath.Join(tmp, "nolic.out.json")}, nil, &stdout, &stderr)
		if code != 10 {
			t.Fatalf("expected exit 10 for NOASSERTION license, got %d (stderr=%q)", code, stderr.String())
		}

		// 4. Missing copyright fails closed under require_copyright_notice=true.
		noCopySBOM := writeSBOM("nocopy.cdx.json", "MIT", "")
		stdout.Reset()
		stderr.Reset()
		code = runCLI([]string{"enrich", "--offline", "--json", "--input", noCopySBOM, "--output", filepath.Join(tmp, "nocopy.out.json")}, nil, &stdout, &stderr)
		if code != 10 {
			t.Fatalf("expected exit 10 for missing copyright, got %d (stderr=%q)", code, stderr.String())
		}
		if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil || ff.RemediationCmd != "bomhound policy manifest" {
			t.Fatalf("expected actionable remediation_cmd bomhound policy manifest, got err=%v ff=%+v", err, ff)
		}
	})
}

func TestCLI_RootPathEnforcesEPVPPolicy(t *testing.T) {
	tmp := t.TempDir()
	badSBOM := filepath.Join(tmp, "agpl.cdx.json")
	if err := os.WriteFile(badSBOM, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"demo","version":"1.0.0","licenses":[{"license":{"id":"AGPL-3.0-only"}}],"copyright":"Copyright 2026"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BONJOSKI_POLICY_BOMHOUND", `{"require_copyright_notice":true,"strict_license_attribution":true,"disallowed_licenses":["AGPL-3.0-only"]}`)

	var stdout, stderr bytes.Buffer
	outPath := filepath.Join(tmp, "out", "agpl.cdx.json")
	code := runCLI([]string{"--dry-run", "--token-stdin", "--json", "-o", filepath.Dir(outPath), badSBOM}, strings.NewReader("ghp_test_token\n"), &stdout, &stderr)
	if code != 10 {
		t.Fatalf("expected root path to fail closed with exit 10, got %d (stderr=%q)", code, stderr.String())
	}
}

func TestCLI_StartupPolicyExemptionsRejectBypass(t *testing.T) {
	t.Setenv("BONJOSKI_POLICY_BOMHOUND", `{"invalid":true}`)
	if isPolicyExemptCommand([]string{}) {
		t.Fatalf("empty args must not be exempt (runs stdin/dir enrichment)")
	}
	if isPolicyExemptCommand([]string{"-o", "--help", "sbom.cdx.json"}) {
		t.Fatalf("-o --help must not be exempt as help")
	}
	if isPolicyExemptCommand([]string{"-output-dir", "--help"}) {
		t.Fatalf("-output-dir --help must not be exempt as help")
	}
	if !isPolicyExemptCommand([]string{"enrich", "--help"}) {
		t.Fatalf("enrich --help must remain exempt as help")
	}
	var stdout, stderr bytes.Buffer
	if code := runCLI([]string{"-o", "--help", "--json", "missing.cdx.json"}, nil, &stdout, &stderr); code != 10 {
		t.Fatalf("expected exit 10 on flag-value --help smuggling, got %d (stderr=%q)", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runCLI([]string{"-output-dir", "--help", "--json", "missing.cdx.json"}, nil, &stdout, &stderr); code != 10 {
		t.Fatalf("expected exit 10 on -output-dir --help smuggling, got %d (stderr=%q)", code, stderr.String())
	}
	if !wantsStartupJSON([]string{"--json=false", "--json=true"}, &stderr) {
		t.Fatalf("expected last-flag-wins wantsStartupJSON(--json=false --json=true)=true")
	}
}

func TestCLI_UnknownPolicyKeyRedacted(t *testing.T) {
	const keySentinel = "SECRET_UNKNOWN_KEY_9911"
	t.Setenv("BONJOSKI_POLICY_BOMHOUND", `{"require_copyright_notice":true,"strict_license_attribution":true,"`+keySentinel+`":true}`)
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"enrich", "--offline", "--json", "--input", "missing.json"}, nil, &stdout, &stderr)
	if code != 10 {
		t.Fatalf("expected exit 10, got %d", code)
	}
	if strings.Contains(stderr.String(), keySentinel) || strings.Contains(stdout.String(), keySentinel) {
		t.Fatalf("RAW_LEAK: unknown key sentinel leaked to output: %q", stderr.String())
	}
}

func TestCLI_PolicyChecksNestedComponentsAndMetadata(t *testing.T) {
	tmp := t.TempDir()
	nestedSBOM := filepath.Join(tmp, "nested.cdx.json")
	body := `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"metadata":{"component":{"type":"application","name":"root-app","licenses":[{"license":{"id":"MIT"}}],"copyright":"Copyright 2026"}},"components":[{"type":"library","name":"outer","licenses":[{"license":{"id":"MIT"}}],"copyright":"Copyright 2026","components":[{"type":"library","name":"inner-agpl","licenses":[{"license":{"id":"AGPL-3.0-only"}}],"copyright":"Copyright 2026"}]}]}`
	if err := os.WriteFile(nestedSBOM, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BONJOSKI_POLICY_BOMHOUND", `{"require_copyright_notice":true,"strict_license_attribution":true,"disallowed_licenses":["AGPL-3.0-only"]}`)
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"enrich", "--offline", "--json", "--input", nestedSBOM, "--output", filepath.Join(tmp, "out.json")}, nil, &stdout, &stderr)
	if code != 10 {
		t.Fatalf("expected exit 10 for nested AGPL component, got %d (stderr=%q)", code, stderr.String())
	}

	// Depth > 32 fails closed with LIMIT_EXCEEDED rather than truncating silently.
	deep := &cdx.BOM{Components: &[]cdx.Component{{Name: "root", Licenses: &cdx.Licenses{{License: &cdx.License{ID: "MIT"}}}, Copyright: "c"}}}
	cur := &(*deep.Components)[0]
	for d := 0; d < 35; d++ {
		child := cdx.Component{Name: "leaf", Licenses: &cdx.Licenses{{License: &cdx.License{ID: "AGPL-3.0-only"}}}}
		cur.Components = &[]cdx.Component{child}
		cur = &(*cur.Components)[0]
	}
	var eOut bytes.Buffer
	if c := enforceEPVPOnBOM(deep, epvp.DefaultPolicy(), true, &eOut, true, false); c != 10 {
		t.Fatalf("expected depth > 32 SBOM to fail closed exit 10, got %d", c)
	}

	// Blank Evidence.Copyright, "N/A", and non-SPDX punctuation ("MIT|AGPL-3.0-only") all fail closed.
	for _, tc := range []struct {
		name string
		comp cdx.Component
	}{
		{
			name: "blank evidence copyright",
			comp: cdx.Component{
				Name:     "blank-copy",
				Licenses: &cdx.Licenses{{License: &cdx.License{ID: "MIT"}}},
				Evidence: &cdx.Evidence{Copyright: &[]cdx.Copyright{{Text: "   "}}},
			},
		},
		{
			name: "placeholder N/A license",
			comp: cdx.Component{
				Name:      "na-lic",
				Licenses:  &cdx.Licenses{{License: &cdx.License{ID: "N/A"}}},
				Copyright: "Copyright 2026",
			},
		},
		{
			name: "non-SPDX pipe punctuation",
			comp: cdx.Component{
				Name:      "pipe-lic",
				Licenses:  &cdx.Licenses{{Expression: "MIT|AGPL-3.0-only"}},
				Copyright: "Copyright 2026",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bom := &cdx.BOM{Components: &[]cdx.Component{tc.comp}}
			var errBuf bytes.Buffer
			if c := enforceEPVPOnBOM(bom, epvp.DefaultPolicy(), true, &errBuf, true, false); c != 10 {
				t.Fatalf("%s: expected fail-closed exit 10, got %d", tc.name, c)
			}
		})
	}
}

func TestEnrichParsedBOM_ConcurrentMaxRedirectHopsNoRace(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		hops := i % 3
		wg.Add(1)
		go func() {
			defer wg.Done()
			client := safehttp.NewSafeHTTPClientWithMaxRedirects(2*time.Second, hops)
			fn := resolver.NewResolveFunc(client)
			_, _ = fn("pkg:golang/example.com/mod@v1.0.0")
		}()
	}
	wg.Wait()
}
