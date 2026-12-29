package epvp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bonjoski/bomhound/pkg/bomhound"
)

func TestManifest_ParityVersionAndHermeticity(t *testing.T) {
	rootBytes, err := os.ReadFile(filepath.Join("..", "..", "policy.manifest.json"))
	if err != nil {
		t.Fatalf("read repo-root policy.manifest.json: %v", err)
	}
	embedded := ManifestBytes()
	if !bytes.Equal(bytes.TrimSpace(rootBytes), bytes.TrimSpace(embedded)) {
		t.Fatalf("embedded manifest drifted from repo-root policy.manifest.json")
	}

	var doc map[string]any
	if err := json.Unmarshal(embedded, &doc); err != nil {
		t.Fatalf("invalid manifest JSON: %v", err)
	}
	if doc["tool"] != ToolName || doc["version"] != strings.TrimPrefix(bomhound.Version, "v") {
		t.Fatalf("manifest header mismatch: tool=%v version=%v want=%s", doc["tool"], doc["version"], bomhound.Version)
	}

	defaults := doc["defaults"].(map[string]any)
	b, _ := json.Marshal(defaults["baseline"])
	if errs := ValidatePolicyBlock(b); len(errs) > 0 {
		t.Fatalf("baseline default failed validation: %+v", errs)
	}
	if strings.Contains(string(embedded), "file://") || strings.Contains(string(embedded), "/Users/") {
		t.Fatalf("public manifest must not embed local workstation paths")
	}
}

func TestValidate_AdversarialVectorsAndConcurrency(t *testing.T) {
	okReq := `{"protocol_version":"1.0","tool":"bomhound","policy":{"require_copyright_notice":true,"strict_license_attribution":true,"max_redirect_hops":3}}`
	if resp := ValidateReader(strings.NewReader(okReq)); !resp.Valid {
		t.Fatalf("expected valid baseline request, got %+v", resp)
	}

	for _, bad := range []struct{ name, payload, code string }{
		{"empty", "", "EMPTY_INPUT"},
		{"trailing", okReq + `{"a":1}`, "TRAILING_DATA"},
		{"wrong proto", `{"protocol_version":"2.0","tool":"bomhound","policy":{"require_copyright_notice":true,"strict_license_attribution":true}}`, "UNSUPPORTED_PROTOCOL"},
		{"spoofed tool", `{"protocol_version":"1.0","tool":"airlock","policy":{"require_copyright_notice":true,"strict_license_attribution":true}}`, "TOOL_MISMATCH"},
		{"missing required", `{"protocol_version":"1.0","tool":"bomhound","policy":{"require_copyright_notice":true}}`, "REQUIRED_FIELD"},
		{"unknown field", `{"protocol_version":"1.0","tool":"bomhound","policy":{"require_copyright_notice":true,"strict_license_attribution":true,"allow_gpl":true}}`, "UNKNOWN_FIELD"},
		{"hops out of range", `{"protocol_version":"1.0","tool":"bomhound","policy":{"require_copyright_notice":true,"strict_license_attribution":true,"max_redirect_hops":99}}`, "OUT_OF_RANGE"},
	} {
		t.Run(bad.name, func(t *testing.T) {
			resp := ValidateReader(strings.NewReader(bad.payload))
			if resp.Valid || len(resp.Errors) == 0 || resp.Errors[0].Code != bad.code {
				t.Fatalf("want %s, got %+v", bad.code, resp)
			}
		})
	}

	if resp := ValidateReader(strings.NewReader(strings.Repeat("a", MaxRequestBytes+64))); resp.Valid || resp.Errors[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE, got %+v", resp)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if resp := ValidateReader(strings.NewReader(okReq)); !resp.Valid {
					t.Errorf("concurrent validation failed: %+v", resp)
				}
			}
		}()
	}
	wg.Wait()
}

func TestLoadFromEnvValue_FailClosedAndRedacted(t *testing.T) {
	pol, active, err := LoadFromEnvValue("", false)
	if err != nil || active || !pol.RequireCopyrightNotice || !pol.StrictLicenseAttribution || pol.MaxRedirectHops != 3 {
		t.Fatalf("unexpected unset result: pol=%+v active=%v err=%v", pol, active, err)
	}

	pol, active, err = LoadFromEnvValue(`{"require_copyright_notice":true,"strict_license_attribution":true,"disallowed_licenses":["AGPL-3.0-only"],"max_redirect_hops":1}`, true)
	if err != nil || !active || pol.MaxRedirectHops != 1 || len(pol.DisallowedLicenses) != 1 {
		t.Fatalf("unexpected valid partial policy: pol=%+v active=%v err=%v", pol, active, err)
	}

	const sentinel = "RAW_BOMHOUND_SECRET_VALUE_9911"
	badCases := []struct {
		name string
		raw  string
	}{
		{"empty", "   "},
		{"oversized", `{"require_copyright_notice":true,"strict_license_attribution":true,"disallowed_licenses":["` + strings.Repeat("Z", MaxEnvPolicyBytes+16) + `"]}`},
		{"unknown field", `{"require_copyright_notice":true,"strict_license_attribution":true,"evil":"` + sentinel + `"}`},
		{"duplicate key", `{"require_copyright_notice":false,"require_copyright_notice":true,"strict_license_attribution":true}`},
		{"trailing token", `{"require_copyright_notice":true,"strict_license_attribution":true}{"extra":1}`},
		{"missing required", `{"require_copyright_notice":true}`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, isSet, err := LoadFromEnvValue(tc.raw, true)
			if !isSet || err == nil {
				t.Fatalf("expected fail-closed error for %s", tc.name)
			}
			if !errors.Is(err, ErrPolicyInvalid) {
				t.Fatalf("expected ErrPolicyInvalid unwrap, got %v", err)
			}
			if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), strings.Repeat("Z", 16)) {
				t.Fatalf("RAW_LEAK: error echoed raw policy payload: %q", err.Error())
			}
		})
	}
}

func TestPolicy_CheckComponents(t *testing.T) {
	pol := DefaultPolicy()
	if err := pol.CheckComponents([]ComponentCompliance{{Name: "pkg-a", Licenses: []string{"Apache-2.0"}, HasCopyright: true}}); err != nil {
		t.Fatalf("expected compliant component to pass, got %v", err)
	}
	for _, bad := range []struct {
		name string
		comp ComponentCompliance
	}{
		{"disallowed license", ComponentCompliance{Name: "pkg-b", Licenses: []string{"MIT OR AGPL-3.0-only"}, HasCopyright: true}},
		{"missing license", ComponentCompliance{Name: "pkg-c", Licenses: nil, HasCopyright: true}},
		{"noassertion license", ComponentCompliance{Name: "pkg-d", Licenses: []string{"NOASSERTION"}, HasCopyright: true}},
		{"missing copyright", ComponentCompliance{Name: "pkg-e", Licenses: []string{"MIT"}, HasCopyright: false}},
	} {
		t.Run(bad.name, func(t *testing.T) {
			if err := pol.CheckComponents([]ComponentCompliance{bad.comp}); err == nil {
				t.Fatalf("expected policy block for %s", bad.name)
			}
		})
	}
}

func TestPolicy_CheckComponents_SPDXDelimitersAndPlaceholders(t *testing.T) {
	pol := DefaultPolicy()
	for _, bad := range []struct {
		name string
		lic  string
	}{
		{"slash delimiter disallowed", "MIT/AGPL-3.0-only"},
		{"semicolon delimiter disallowed", "MIT;AGPL-3.0-only"},
		{"newline delimiter disallowed", "MIT\nAGPL-3.0-only"},
		{"placeholder compound", "NOASSERTION OR NONE"},
		{"mixed placeholder", "MIT OR NOASSERTION"},
		{"todo placeholder", "TODO"},
	} {
		t.Run(bad.name, func(t *testing.T) {
			if err := pol.CheckComponents([]ComponentCompliance{{Name: "pkg", Licenses: []string{bad.lic}, HasCopyright: true}}); err == nil {
				t.Fatalf("expected policy rejection for %q", bad.lic)
			}
		})
	}
}

func FuzzLoadFromEnvValue(f *testing.F) {
	f.Add(`{"require_copyright_notice":true,"strict_license_attribution":true}`, true)
	f.Add(`{"require_copyright_notice":true,"strict_license_attribution":true,"evil":"SECRET"}`, true)
	f.Add(`{"require_copyright_notice":false,"require_copyright_notice":true,"strict_license_attribution":true}`, true)
	f.Add(`{"require_copyright_notice":true,"strict_license_attribution":true}{"extra":1}`, true)
	f.Fuzz(func(t *testing.T, raw string, isSet bool) {
		_, active, err := LoadFromEnvValue(raw, isSet)
		if !isSet && (active || err != nil) {
			t.Fatalf("unset policy must return active=false err=nil")
		}
	})
}
