// Package epvp implements PPMS v1 policy manifest emission, schema-driven
// fail-closed EPVP v1 policy validation, and BONJOSKI_POLICY_BOMHOUND
// startup enforcement for Bomhound via github.com/bonjoski/kit/epvp.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	kitepvp "github.com/bonjoski/kit/epvp"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = kitepvp.ProtocolVersion
	// ToolName is the canonical Bomhound tool identifier.
	ToolName = "bomhound"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_BOMHOUND"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_BOMHOUND at 64 KiB.
	MaxEnvPolicyBytes = kitepvp.MaxEnvPolicyBytes
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB.
	MaxRequestBytes = kitepvp.MaxRequestBytes
	// MaxArrayItems caps per-field list lengths to prevent resource exhaustion.
	MaxArrayItems = kitepvp.MaxArrayItems
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = kitepvp.MaxStringLen
)

// ErrPolicyInvalid is returned when BONJOSKI_POLICY_BOMHOUND fails fail-closed validation.
var ErrPolicyInvalid = errors.New("epvp: invalid BONJOSKI_POLICY_BOMHOUND policy")

// PolicyError wraps a redacted fail-closed validation or enforcement failure.
type PolicyError struct {
	Field   string
	Code    string
	Message string
}

func (e *PolicyError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%s: field %s (%s): %s", ErrPolicyInvalid.Error(), e.Field, e.Code, e.Message)
}

func (e *PolicyError) Unwrap() error {
	return ErrPolicyInvalid
}

//go:embed policy.manifest.json
var embeddedManifest []byte

// Request is the EPVP v1 validation request envelope.
type Request = kitepvp.Request

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError = kitepvp.ValidationError

// Response is the EPVP v1 validation response envelope.
type Response = kitepvp.Response

// Policy represents the effective runtime policy for Bomhound.
type Policy struct {
	RequireCopyrightNotice   bool     `json:"require_copyright_notice"`
	StrictLicenseAttribution bool     `json:"strict_license_attribution"`
	DisallowedLicenses       []string `json:"disallowed_licenses"`
	ResolveVanityDomains     bool     `json:"resolve_vanity_domains"`
	OfflineLicenseCache      bool     `json:"offline_license_cache"`
	MaxRedirectHops          int      `json:"max_redirect_hops"`
}

// DefaultPolicy returns Bomhound's fail-closed PPMS v1 baseline policy.
func DefaultPolicy() Policy {
	return Policy{
		RequireCopyrightNotice:   true,
		StrictLicenseAttribution: true,
		DisallowedLicenses:       []string{"AGPL-3.0-only", "GPL-3.0-only", "SSPL-1.0"},
		ResolveVanityDomains:     true,
		OfflineLicenseCache:      true,
		MaxRedirectHops:          3,
	}
}

// ComponentCompliance summarizes a single SBOM component for EPVP checks.
type ComponentCompliance struct {
	Name         string
	Licenses     []string
	HasCopyright bool
}

// CheckComponents enforces DisallowedLicenses, StrictLicenseAttribution, and RequireCopyrightNotice fail-closed.
func (p Policy) CheckComponents(components []ComponentCompliance) error {
	disallowed := make(map[string]struct{}, len(p.DisallowedLicenses))
	for _, lic := range p.DisallowedLicenses {
		norm := strings.ToLower(strings.TrimSpace(lic))
		if norm != "" {
			disallowed[norm] = struct{}{}
		}
	}

	for _, comp := range components {
		if len(disallowed) > 0 {
			for _, rawLic := range comp.Licenses {
				if matchesDisallowedLicense(rawLic, disallowed) {
					return &PolicyError{
						Field:   "disallowed_licenses",
						Code:    "POLICY_BLOCK",
						Message: "SBOM component carries a license prohibited by disallowed_licenses",
					}
				}
			}
		}

		if p.StrictLicenseAttribution {
			if !hasStrictValidLicense(comp.Licenses) {
				return &PolicyError{
					Field:   "strict_license_attribution",
					Code:    "POLICY_BLOCK",
					Message: "SBOM component lacks verified SPDX license attribution under strict_license_attribution=true",
				}
			}
		}

		if p.RequireCopyrightNotice && !comp.HasCopyright {
			return &PolicyError{
				Field:   "require_copyright_notice",
				Code:    "POLICY_BLOCK",
				Message: "SBOM component is missing required copyright notice under require_copyright_notice=true",
			}
		}
	}
	return nil
}

func splitSPDXTokens(raw string) []string {
	return strings.FieldsFunc(raw, func(r rune) bool {
		isAlphaNum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		return !(isAlphaNum || r == '.' || r == '+' || r == '-')
	})
}

func isPlaceholderLicenseValue(raw string) bool {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "NOASSERTION", "NONE", "UNKNOWN", "UNSPECIFIED", "TBD", "TODO", "N/A", "NA":
		return true
	}
	return false
}

func hasDisallowedSPDXPunctuation(raw string) bool {
	for _, r := range raw {
		isAlphaNum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if isAlphaNum || r == '.' || r == '+' || r == '-' || r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '(' || r == ')' || r == ',' || r == ';' || r == '/' {
			continue
		}
		return true
	}
	return false
}

func matchesDisallowedLicense(raw string, disallowed map[string]struct{}) bool {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" {
		return false
	}
	if _, ok := disallowed[norm]; ok {
		return true
	}
	for _, tok := range splitSPDXTokens(norm) {
		if tok == "and" || tok == "or" || tok == "with" {
			continue
		}
		if _, ok := disallowed[tok]; ok {
			return true
		}
	}
	return false
}

func hasStrictValidLicense(licenses []string) bool {
	if len(licenses) == 0 {
		return false
	}
	validCount := 0
	for _, rawLic := range licenses {
		if isPlaceholderLicenseValue(rawLic) || hasDisallowedSPDXPunctuation(rawLic) {
			return false
		}
		tokens := splitSPDXTokens(strings.ToUpper(strings.TrimSpace(rawLic)))
		if len(tokens) == 0 {
			return false
		}
		licTokens := 0
		for _, tok := range tokens {
			switch tok {
			case "AND", "OR", "WITH":
				continue
			case "", "NOASSERTION", "NONE", "UNKNOWN", "UNSPECIFIED", "TBD", "TODO", "N/A", "NA":
				return false
			default:
				licTokens++
			}
		}
		if licTokens == 0 {
			return false
		}
		validCount += licTokens
	}
	return validCount > 0
}

var (
	validatorOnce sync.Once
	validatorInst *kitepvp.Validator
)

func validator() *kitepvp.Validator {
	validatorOnce.Do(func() {
		v, err := kitepvp.NewValidator(ToolName, embeddedManifest)
		if err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		validatorInst = v
	})
	return validatorInst
}

// ManifestBytes returns a copy of the embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	return validator().ManifestBytes()
}

// LoadFromEnv reads and strictly validates BONJOSKI_POLICY_BOMHOUND if set.
// When unset, it returns (DefaultPolicy(), false, nil) to preserve zero-config UX.
// When set, malformed, oversized (>64 KiB), or schema-invalid payloads fail closed.
func LoadFromEnv() (Policy, bool, error) {
	raw, ok := os.LookupEnv(PolicyEnvVar)
	return LoadFromEnvValue(raw, ok)
}

// LoadFromEnvValue validates a candidate policy environment value.
func LoadFromEnvValue(raw string, isSet bool) (Policy, bool, error) {
	if !isSet {
		return DefaultPolicy(), false, nil
	}
	pol := DefaultPolicy()
	if _, err := validator().LoadEnvValueInto(raw, true, &pol); err != nil {
		var pe *kitepvp.PolicyError
		if errors.As(err, &pe) {
			field := pe.Field
			if pe.Code == "UNKNOWN_FIELD" {
				field = "$"
			}
			return Policy{}, true, &PolicyError{Field: field, Code: pe.Code, Message: pe.Message}
		}
		return Policy{}, true, &PolicyError{Field: "$", Code: "MALFORMED_JSON", Message: "failed to decode policy object"}
	}
	if errs := validateTrimmedSlices(pol); len(errs) > 0 {
		return Policy{}, true, &PolicyError{Field: errs[0].Field, Code: errs[0].Code, Message: errs[0].Message}
	}
	return pol, true, nil
}

// DecodePolicyBlock validates and decodes a raw Bomhound policy JSON block.
func DecodePolicyBlock(raw []byte) (Policy, error) {
	pol, _, err := LoadFromEnvValue(string(raw), true)
	return pol, err
}

// ValidateReader reads an EPVP v1 JSON request from r and validates the policy block.
func ValidateReader(r io.Reader) Response {
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: ToolName}
	if r == nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}}
		return resp
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}}
		return resp
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}
		return resp
	}
	if len(raw) > MaxRequestBytes {
		resp.Errors = []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}}
		return resp
	}
	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP v1 request payload.
func ValidateBytes(raw []byte) Response {
	resp := validator().ValidateBytes(raw)
	resp.Errors = normalizeValidationErrors(resp.Errors)
	if !resp.Valid {
		return resp
	}
	var req Request
	if err := json.Unmarshal(bytes.TrimSpace(raw), &req); err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "MALFORMED_JSON", Message: "invalid EPVP request JSON"}}
		resp.Valid = false
		return resp
	}
	if extra := postValidatePolicy(req.Policy); len(extra) > 0 {
		resp.Errors = append(resp.Errors, extra...)
		resp.Valid = false
	}
	return resp
}

// ValidatePolicyBlock validates a raw policy JSON object against the embedded PPMS v1 schema.
// All error messages are redacted and never echo raw policy values.
func ValidatePolicyBlock(rawPolicy []byte) []ValidationError {
	errs, _ := validator().ValidatePolicyBlock(rawPolicy)
	errs = normalizeValidationErrors(errs)
	if len(errs) > 0 {
		return errs
	}
	return postValidatePolicy(rawPolicy)
}

func normalizeValidationErrors(errs []ValidationError) []ValidationError {
	for i := range errs {
		if errs[i].Code == "UNKNOWN_FIELD" {
			errs[i].Field = "$"
		}
	}
	return errs
}

func postValidatePolicy(rawPolicy []byte) []ValidationError {
	var pol Policy
	if err := json.Unmarshal(rawPolicy, &pol); err != nil {
		return []ValidationError{{Field: "policy", Code: "MALFORMED_JSON", Message: "failed to decode policy object"}}
	}
	return validateTrimmedSlices(pol)
}

func validateTrimmedSlices(pol Policy) []ValidationError {
	var errs []ValidationError
	for i, s := range pol.DisallowedLicenses {
		if strings.TrimSpace(s) == "" || s != strings.TrimSpace(s) {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("disallowed_licenses[%d]", i),
				Code:    "INVALID_VALUE",
				Message: fmt.Sprintf("disallowed_licenses[%d] invalid string", i),
			})
		}
	}
	return errs
}
