package cra

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/bonjoski/bomhound/pkg/pqc"
	"github.com/bonjoski/bomhound/pkg/vex"
)

const (
	// SchemaVersion is the CNSA 2.0 CRA offline lifecycle evidence manifest schema version (SHA-512 + dual subject).
	SchemaVersion = "cra-evidence-v2"

	// LegacySchemaVersionV1 is the legacy SHA-256 CRA manifest schema accepted for read-only verification unless strict mode is enabled.
	LegacySchemaVersionV1 = "cra-evidence-v1"

	// DefaultStandardVersion is the human-readable standards descriptor for BS EN 40000-1-1 / 1-2.
	DefaultStandardVersion = "BS EN 40000-1-1:2026 / BS EN 40000-1-2:2026"

	// SLSAPredicateTypeV1 is the SLSA v1.0 Provenance predicateType URI.
	SLSAPredicateTypeV1 = "https://slsa.dev/provenance/v1"

	// ExitCodeDigestMismatch is the fail-closed CLI exit code for subject-digest mix-and-match tampering.
	ExitCodeDigestMismatch = 10

	// MaxEntryBytes caps any individual bundle entry or attestation JSON to 32 MiB.
	MaxEntryBytes = 32 << 20

	// MaxArchiveBytes caps total decompressed archive payload to 128 MiB.
	MaxArchiveBytes = 128 << 20

	// maxDSSESignatures caps signature entries inside a single DSSE envelope to prevent CPU amplification.
	maxDSSESignatures = 16

	// Archive entry filenames (always normalized, zero host path leakage).
	EntryManifest   = "manifest.json"
	EntrySBOM       = "sbom.cdx.json"
	EntryVEX        = "vex.dsse.json"
	EntryProvenance = "provenance.intoto.jsonl"
	EntryRiskConfig = "cra-risk.yaml"
	EntryAIBOM      = "ai-bom.yaml"
)

var (
	// DefaultStandards lists the BSI horizontal EU CRA standards satisfied by this bundle.
	DefaultStandards = []string{"BS EN 40000-1-1:2026", "BS EN 40000-1-2:2026"}

	// DefaultDeferredClauses explicitly records pending standards deferred until publication.
	DefaultDeferredClauses = []string{"BS EN 40000-1-3 (pending BSI 2027)"}

	// ErrDigestMismatch indicates a mix-and-match subject digest mismatch across binary/VEX/SLSA/manifest.
	ErrDigestMismatch = errors.New("CRA evidence subject digest mismatch")

	// ErrSignatureInvalid indicates missing or invalid DSSE cryptographic signature.
	ErrSignatureInvalid = errors.New("CRA evidence DSSE signature verification failed")

	// ErrSymlinkViolation indicates a symlink or path-traversal violation on input or output paths.
	ErrSymlinkViolation = errors.New("symlink or path traversal violation")

	// ErrArchiveViolation indicates a malformed, oversized, or tar-slip archive.
	ErrArchiveViolation = errors.New("CRA evidence archive integrity or safety violation")

	// ErrLegacyRejectedStrict indicates a legacy v1 manifest, Ed25519 signature, or SHA-256-only digest was blocked in CNSA 2.0 strict mode.
	ErrLegacyRejectedStrict = pqc.ErrLegacyRejectedStrict
)

// CRABundleSpec defines all inputs and policy options for assembling an offline CRA evidence bundle.
type CRABundleSpec struct {
	StandardVersion    string           // Defaults to DefaultStandardVersion
	WorkspaceRoot      string           // Optional workspace root for os.OpenRoot confinement
	BinaryPath         string           // Release binary whose dual SHA-512 + SHA-256 digests are cross-verified
	SBOMPath           string           // CycloneDX SBOM JSON
	VEXDSSEPath        string           // DSSE-signed OpenVEX file
	SLSAIntotoPath     string           // Soulcaster SLSA .intoto.jsonl file
	RiskConfigPath     string           // Optional cra-risk.yaml lifecycle risk metadata
	AIBOMPath          string           // Optional .ai-bom.yaml metadata
	OutputTarGz        string           // Destination .tar.gz path (written atomically)
	VEXPublicKey       pqc.VerifyingKey // Trusted ML-DSA-87 (primary) or legacy Ed25519 public key for VEX DSSE verification
	SLSAPublicKey      pqc.VerifyingKey // Optional separate public key for SLSA DSSE verification (defaults to VEXPublicKey)
	AllowUnsignedLocal bool             // Explicit dry-run override for unsigned local attestations (default false)
	CNSA2Strict        bool             // Reject legacy Ed25519 signatures and SHA-256-only subjects
	SourceDateEpoch    *int64           // Optional deterministic UNIX timestamp override
}

// CRAManifest is the tamper-evident manifest written as manifest.json inside the CRA bundle.
type CRAManifest struct {
	SchemaVersion   string            `json:"schema_version"`
	Standards       []string          `json:"standards"`
	SubjectName     string            `json:"subject_name"`
	SubjectSHA512   string            `json:"subject_sha512,omitempty"`
	SubjectSHA256   string            `json:"subject_sha256,omitempty"`
	Artifacts       map[string]string `json:"artifacts"`
	DeferredClauses []string          `json:"deferred_clauses"`
	GeneratedAt     string            `json:"generated_at"`
}

// VerifyOptions customizes offline CRA bundle verification.
type VerifyOptions struct {
	VEXPublicKey             pqc.VerifyingKey
	SLSAPublicKey            pqc.VerifyingKey
	ExpectedBinaryPath       string
	AllowUnsignedLocal       bool
	CNSA2Strict              bool
	EnforceExplicitV1OptIn   bool
	AllowLegacyCRAManifestV1 bool
	RequireMLDSA87           bool
}

// VerifyResult reports verified CRA bundle metadata on successful verification.
type VerifyResult struct {
	Manifest      *CRAManifest
	ArtifactCount int
	VerifiedVEX   bool
	VerifiedSLSA  bool
}

type genericInTotoStatement struct {
	Type          string `json:"_type"`
	PredicateType string `json:"predicateType"`
	Subject       []struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
}

// BuildCRABundle cross-verifies binary, DSSE OpenVEX, Soulcaster SLSA provenance, SBOM, and optional
// lifecycle risk metadata, then writes a deterministic, atomic .tar.gz CRA evidence bundle (cra-evidence-v2).
func BuildCRABundle(spec CRABundleSpec) (*CRAManifest, error) {
	if strings.TrimSpace(spec.BinaryPath) == "" {
		return nil, errors.New("BinaryPath is required")
	}
	if strings.TrimSpace(spec.SBOMPath) == "" {
		return nil, errors.New("SBOMPath is required")
	}
	if strings.TrimSpace(spec.VEXDSSEPath) == "" {
		return nil, errors.New("VEXDSSEPath is required")
	}
	if strings.TrimSpace(spec.SLSAIntotoPath) == "" {
		return nil, errors.New("SLSAIntotoPath is required")
	}
	if strings.TrimSpace(spec.OutputTarGz) == "" {
		return nil, errors.New("OutputTarGz is required")
	}

	if err := validateOutputPath(spec.WorkspaceRoot, spec.OutputTarGz); err != nil {
		return nil, err
	}

	strict := spec.CNSA2Strict || pqc.IsCNSA2Strict()

	// 1. Compute dual SHA-512 + SHA-256 digests of release binary in a single confined pass.
	binaryDigests, err := hashInputFileDual(spec.WorkspaceRoot, spec.BinaryPath)
	if err != nil {
		return nil, fmt.Errorf("hash release binary: %w", err)
	}

	// 2. Bounded, non-symlink reads of all evidence artifacts.
	sbomBytes, err := readInputFileBounded(spec.WorkspaceRoot, spec.SBOMPath, MaxEntryBytes)
	if err != nil {
		return nil, fmt.Errorf("read SBOM: %w", err)
	}
	vexBytes, err := readInputFileBounded(spec.WorkspaceRoot, spec.VEXDSSEPath, MaxEntryBytes)
	if err != nil {
		return nil, fmt.Errorf("read VEX: %w", err)
	}
	slsaBytes, err := readInputFileBounded(spec.WorkspaceRoot, spec.SLSAIntotoPath, MaxEntryBytes)
	if err != nil {
		return nil, fmt.Errorf("read SLSA provenance: %w", err)
	}

	var riskBytes []byte
	if strings.TrimSpace(spec.RiskConfigPath) != "" {
		riskBytes, err = readInputFileBounded(spec.WorkspaceRoot, spec.RiskConfigPath, MaxEntryBytes)
		if err != nil {
			return nil, fmt.Errorf("read risk config: %w", err)
		}
	}

	var aibomBytes []byte
	if strings.TrimSpace(spec.AIBOMPath) != "" {
		aibomBytes, err = readInputFileBounded(spec.WorkspaceRoot, spec.AIBOMPath, MaxEntryBytes)
		if err != nil {
			return nil, fmt.Errorf("read AI-BOM config: %w", err)
		}
	}

	// 3. Validate CycloneDX SBOM JSON structure.
	if err := validateCycloneDXJSON(sbomBytes); err != nil {
		return nil, err
	}

	// 4. Verify VEX DSSE signature & fail-closed multi-digest AND match.
	vexPayloadForScan, err := verifyVEXArtifact(vexBytes, spec.VEXPublicKey, binaryDigests, spec.AllowUnsignedLocal, strict)
	if err != nil {
		return nil, err
	}

	// 5. Verify Soulcaster SLSA .intoto.jsonl DSSE signature & fail-closed multi-digest AND match.
	slsaPub := spec.SLSAPublicKey
	if slsaPub.IsZero() {
		slsaPub = spec.VEXPublicKey
	}
	slsaPayloadForScan, err := verifySLSAArtifact(slsaBytes, slsaPub, binaryDigests, spec.AllowUnsignedLocal, strict)
	if err != nil {
		return nil, err
	}

	// 6. Built-in fail-closed secret scrubbing across all bundle inputs (both decoded and raw).
	if err := ScanForSecrets(EntrySBOM, sbomBytes); err != nil {
		return nil, err
	}
	if err := ScanForSecrets(EntryVEX, vexBytes); err != nil {
		return nil, err
	}
	if err := ScanForSecrets(EntryVEX, vexPayloadForScan); err != nil {
		return nil, err
	}
	if err := ScanForSecrets(EntryProvenance, slsaBytes); err != nil {
		return nil, err
	}
	if err := ScanForSecrets(EntryProvenance, slsaPayloadForScan); err != nil {
		return nil, err
	}
	if len(riskBytes) > 0 {
		if err := ScanForSecrets(EntryRiskConfig, riskBytes); err != nil {
			return nil, err
		}
	}
	if len(aibomBytes) > 0 {
		if err := ScanForSecrets(EntryAIBOM, aibomBytes); err != nil {
			return nil, err
		}
	}

	// 7. Assemble normalized archive entries (stripped of absolute host paths) with SHA-512 artifact digests.
	entries := map[string][]byte{
		EntrySBOM:       sbomBytes,
		EntryVEX:        vexBytes,
		EntryProvenance: slsaBytes,
	}
	if len(riskBytes) > 0 {
		entries[EntryRiskConfig] = riskBytes
	}
	if len(aibomBytes) > 0 {
		entries[EntryAIBOM] = aibomBytes
	}

	artifacts := make(map[string]string, len(entries))
	for name, content := range entries {
		artifacts[name] = pqc.SHA512Hex(content)
	}

	modTime := resolveDeterministicTime(spec.SourceDateEpoch)

	standards := make([]string, len(DefaultStandards))
	copy(standards, DefaultStandards)
	deferred := make([]string, len(DefaultDeferredClauses))
	copy(deferred, DefaultDeferredClauses)

	manifest := &CRAManifest{
		SchemaVersion:   SchemaVersion,
		Standards:       standards,
		SubjectName:     filepath.Base(filepath.Clean(spec.BinaryPath)),
		SubjectSHA512:   binaryDigests.SHA512,
		SubjectSHA256:   binaryDigests.SHA256,
		Artifacts:       artifacts,
		DeferredClauses: deferred,
		GeneratedAt:     modTime.Format(time.RFC3339),
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal CRA manifest: %w", err)
	}
	manifestBytes = append(manifestBytes, '\n')
	entries[EntryManifest] = manifestBytes

	// 8. Write deterministic tar.gz atomically (temp file + Sync + os.Rename).
	if err := writeDeterministicTarGzAtomic(spec.OutputTarGz, entries, modTime); err != nil {
		return nil, err
	}

	return manifest, nil
}

// VerifyCRABundle verifies an offline CRA evidence bundle against a trusted verifying public key.
// It enforces bounded reads (32 MiB/entry, 128 MiB total), anti-tar-slip path safety, manifest
// digest integrity, DSSE signatures, and fail-closed multi-digest subject consistency.
func VerifyCRABundle(bundlePath string, pubKey pqc.VerifyingKey) (*VerifyResult, error) {
	return VerifyCRABundleWithOptions(bundlePath, VerifyOptions{
		VEXPublicKey:  pubKey,
		SLSAPublicKey: pubKey,
		CNSA2Strict:   pqc.IsCNSA2Strict(),
	})
}

// VerifyCRABundleWithOptions verifies an offline CRA evidence bundle with explicit verification options.
func VerifyCRABundleWithOptions(bundlePath string, opts VerifyOptions) (*VerifyResult, error) {
	if strings.TrimSpace(bundlePath) == "" {
		return nil, errors.New("bundlePath cannot be empty")
	}

	strict := opts.CNSA2Strict || pqc.IsCNSA2Strict()
	requireMLDSA87 := strict || opts.RequireMLDSA87
	if requireMLDSA87 && ((!opts.VEXPublicKey.IsZero() && opts.VEXPublicKey.Algorithm() == pqc.AlgEd25519) || (!opts.SLSAPublicKey.IsZero() && opts.SLSAPublicKey.Algorithm() == pqc.AlgEd25519)) {
		return nil, fmt.Errorf("%w: %w", ErrSignatureInvalid, ErrLegacyRejectedStrict)
	}

	cleaned := filepath.Clean(bundlePath)
	fi, err := os.Lstat(cleaned)
	if err != nil {
		return nil, fmt.Errorf("stat CRA bundle %q: %w", cleaned, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: refusing to verify symlink bundle %q", ErrSymlinkViolation, cleaned)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: bundle %q is not a regular file", ErrArchiveViolation, cleaned)
	}
	if fi.Size() > MaxArchiveBytes {
		return nil, fmt.Errorf("%w: compressed bundle exceeds %d bytes", ErrArchiveViolation, MaxArchiveBytes)
	}

	bundleRoot, err := os.OpenRoot(filepath.Dir(cleaned))
	if err != nil {
		return nil, fmt.Errorf("open CRA bundle parent %q: %w", filepath.Dir(cleaned), err)
	}
	defer bundleRoot.Close()

	bundleBase := filepath.Base(cleaned)
	rfi, err := bundleRoot.Lstat(bundleBase)
	if err != nil {
		return nil, fmt.Errorf("lstat CRA bundle %q: %w", cleaned, err)
	}
	if rfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: refusing to verify symlink bundle %q", ErrSymlinkViolation, cleaned)
	}
	if !rfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: bundle %q is not a regular file", ErrArchiveViolation, cleaned)
	}

	f, err := bundleRoot.Open(bundleBase)
	if err != nil {
		return nil, fmt.Errorf("open CRA bundle %q: %w", cleaned, err)
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("fstat CRA bundle %q: %w", cleaned, err)
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(rfi, ffi) {
		return nil, fmt.Errorf("%w: CRA bundle %q changed during open", ErrSymlinkViolation, cleaned)
	}
	if ffi.Size() > MaxArchiveBytes {
		return nil, fmt.Errorf("%w: compressed bundle exceeds %d bytes", ErrArchiveViolation, MaxArchiveBytes)
	}

	gzr, err := gzip.NewReader(io.LimitReader(f, MaxArchiveBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid gzip archive: %v", ErrArchiveViolation, err)
	}
	defer gzr.Close()

	// Bound total decompressed stream to MaxArchiveBytes + 1 to detect gzip/tar bombs.
	limitedStream := &countingLimitReader{r: gzr, limit: MaxArchiveBytes}
	tr := tar.NewReader(limitedStream)

	files := make(map[string][]byte)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if errors.Is(err, ErrArchiveViolation) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: reading tar header: %v", ErrArchiveViolation, err)
		}

		if err := validateTarHeader(hdr); err != nil {
			return nil, err
		}
		if _, dup := files[hdr.Name]; dup {
			return nil, fmt.Errorf("%w: duplicate tar entry %q", ErrArchiveViolation, hdr.Name)
		}

		data, err := io.ReadAll(io.LimitReader(tr, MaxEntryBytes+1))
		if err != nil {
			if errors.Is(err, ErrArchiveViolation) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: reading tar entry %q: %v", ErrArchiveViolation, hdr.Name, err)
		}
		if int64(len(data)) > MaxEntryBytes {
			return nil, fmt.Errorf("%w: entry %q exceeds maximum entry size (%d bytes)", ErrArchiveViolation, hdr.Name, MaxEntryBytes)
		}
		files[hdr.Name] = data
	}

	// Verify required core files exist.
	for _, req := range []string{EntryManifest, EntrySBOM, EntryVEX, EntryProvenance} {
		if _, ok := files[req]; !ok {
			return nil, fmt.Errorf("%w: missing required entry %q", ErrArchiveViolation, req)
		}
	}

	// Parse and validate manifest.json.
	var manifest CRAManifest
	if err := json.Unmarshal(files[EntryManifest], &manifest); err != nil {
		return nil, fmt.Errorf("%w: invalid manifest.json: %v", ErrArchiveViolation, err)
	}

	isLegacyV1 := false
	switch manifest.SchemaVersion {
	case SchemaVersion:
		isLegacyV1 = false
	case LegacySchemaVersionV1:
		if strict || (opts.EnforceExplicitV1OptIn && !opts.AllowLegacyCRAManifestV1) {
			return nil, fmt.Errorf("%w: legacy %s manifest rejected in CNSA 2.0 strict mode (rebuild with %s)", ErrLegacyRejectedStrict, LegacySchemaVersionV1, SchemaVersion)
		}
		isLegacyV1 = true
	default:
		return nil, fmt.Errorf("%w: unsupported manifest schema_version %q (want %q or legacy %q)", ErrArchiveViolation, manifest.SchemaVersion, SchemaVersion, LegacySchemaVersionV1)
	}

	if manifest.SubjectName == "" || strings.ContainsAny(manifest.SubjectName, "/\\") || manifest.SubjectName == "." || manifest.SubjectName == ".." {
		return nil, fmt.Errorf("%w: invalid manifest subject_name %q", ErrArchiveViolation, manifest.SubjectName)
	}

	subjectDigests := pqc.DualDigests{
		SHA512: strings.ToLower(strings.TrimSpace(manifest.SubjectSHA512)),
		SHA256: strings.ToLower(strings.TrimSpace(manifest.SubjectSHA256)),
	}
	if !isLegacyV1 {
		if !pqc.IsValidSHA512Hex(subjectDigests.SHA512) {
			return nil, fmt.Errorf("%w: invalid manifest subject_sha512", ErrDigestMismatch)
		}
		if subjectDigests.SHA256 != "" && !pqc.IsValidSHA256Hex(subjectDigests.SHA256) {
			return nil, fmt.Errorf("%w: invalid manifest subject_sha256", ErrDigestMismatch)
		}
	} else {
		if !pqc.IsValidSHA256Hex(subjectDigests.SHA256) {
			return nil, fmt.Errorf("%w: invalid legacy v1 manifest subject_sha256", ErrDigestMismatch)
		}
		if subjectDigests.SHA512 != "" && !pqc.IsValidSHA512Hex(subjectDigests.SHA512) {
			return nil, fmt.Errorf("%w: invalid manifest subject_sha512", ErrDigestMismatch)
		}
	}

	// Check every non-manifest entry is listed in manifest.Artifacts and matches its digest.
	for name, content := range files {
		if name == EntryManifest {
			continue
		}
		expectedHash, ok := manifest.Artifacts[name]
		if !ok {
			return nil, fmt.Errorf("%w: unattested file %q present in archive", ErrArchiveViolation, name)
		}
		expectedNorm := strings.ToLower(strings.TrimSpace(expectedHash))
		if !isLegacyV1 {
			if !pqc.IsValidSHA512Hex(expectedNorm) {
				return nil, fmt.Errorf("%w: malformed manifest SHA-512 digest for %q", ErrDigestMismatch, name)
			}
			actualHash := pqc.SHA512Hex(content)
			if subtle.ConstantTimeCompare([]byte(actualHash), []byte(expectedNorm)) != 1 {
				return nil, fmt.Errorf("%w: manifest SHA-512 mismatch for %q", ErrDigestMismatch, name)
			}
		} else {
			if !pqc.IsValidSHA256Hex(expectedNorm) {
				return nil, fmt.Errorf("%w: malformed legacy manifest SHA-256 digest for %q", ErrDigestMismatch, name)
			}
			actualHash := pqc.DualBytesDigests(content).SHA256
			if subtle.ConstantTimeCompare([]byte(actualHash), []byte(expectedNorm)) != 1 {
				return nil, fmt.Errorf("%w: legacy manifest SHA-256 mismatch for %q", ErrDigestMismatch, name)
			}
		}
	}
	// Check every manifest artifact actually exists in archive.
	for name := range manifest.Artifacts {
		if _, ok := files[name]; !ok {
			return nil, fmt.Errorf("%w: manifest artifact %q missing from archive", ErrArchiveViolation, name)
		}
	}

	// If ExpectedBinaryPath was supplied, verify ALL present manifest subject digests against the exact binary bytes.
	if strings.TrimSpace(opts.ExpectedBinaryPath) != "" {
		binDigests, err := pqc.HashFileDual(opts.ExpectedBinaryPath)
		if err != nil {
			return nil, fmt.Errorf("hash expected binary: %w", err)
		}
		if subjectDigests.SHA512 != "" && subtle.ConstantTimeCompare([]byte(binDigests.SHA512), []byte(subjectDigests.SHA512)) != 1 {
			return nil, fmt.Errorf("%w: binary SHA-512 %s != manifest subject SHA-512 %s", ErrDigestMismatch, binDigests.SHA512, subjectDigests.SHA512)
		}
		if subjectDigests.SHA256 != "" && subtle.ConstantTimeCompare([]byte(binDigests.SHA256), []byte(subjectDigests.SHA256)) != 1 {
			return nil, fmt.Errorf("%w: binary SHA-256 %s != manifest subject SHA-256 %s", ErrDigestMismatch, binDigests.SHA256, subjectDigests.SHA256)
		}
		// Fill in any missing digest from the real binary so VEX/SLSA dual-digest verification checks both.
		if subjectDigests.SHA512 == "" {
			subjectDigests.SHA512 = binDigests.SHA512
		}
		if subjectDigests.SHA256 == "" {
			subjectDigests.SHA256 = binDigests.SHA256
		}
	}

	// Validate SBOM JSON.
	if err := validateCycloneDXJSON(files[EntrySBOM]); err != nil {
		return nil, err
	}

	// For non-legacy v2 bundles, enforce strict dual-digest/signature verification even if --allow-cra-v1 was passed.
	artifactStrict := strict
	if opts.EnforceExplicitV1OptIn && !isLegacyV1 && requireMLDSA87 {
		artifactStrict = true
	}

	// Verify VEX DSSE + multi-digest AND consistency.
	vexPayload, err := verifyVEXArtifact(files[EntryVEX], opts.VEXPublicKey, subjectDigests, opts.AllowUnsignedLocal, artifactStrict)
	if err != nil {
		return nil, err
	}

	// Verify SLSA provenance DSSE + multi-digest AND consistency.
	slsaPub := opts.SLSAPublicKey
	if slsaPub.IsZero() {
		slsaPub = opts.VEXPublicKey
	}
	slsaPayload, err := verifySLSAArtifact(files[EntryProvenance], slsaPub, subjectDigests, opts.AllowUnsignedLocal, artifactStrict)
	if err != nil {
		return nil, err
	}

	// Scrub all artifacts for accidentally leaked secrets (both decoded and raw).
	if err := ScanForSecrets(EntrySBOM, files[EntrySBOM]); err != nil {
		return nil, err
	}
	if err := ScanForSecrets(EntryVEX, files[EntryVEX]); err != nil {
		return nil, err
	}
	if err := ScanForSecrets(EntryVEX, vexPayload); err != nil {
		return nil, err
	}
	if err := ScanForSecrets(EntryProvenance, files[EntryProvenance]); err != nil {
		return nil, err
	}
	if err := ScanForSecrets(EntryProvenance, slsaPayload); err != nil {
		return nil, err
	}
	if riskData, ok := files[EntryRiskConfig]; ok {
		if err := ScanForSecrets(EntryRiskConfig, riskData); err != nil {
			return nil, err
		}
	}
	if aibomData, ok := files[EntryAIBOM]; ok {
		if err := ScanForSecrets(EntryAIBOM, aibomData); err != nil {
			return nil, err
		}
	}

	return &VerifyResult{
		Manifest:      &manifest,
		ArtifactCount: len(manifest.Artifacts),
		VerifiedVEX:   !opts.AllowUnsignedLocal || !opts.VEXPublicKey.IsZero(),
		VerifiedSLSA:  !opts.AllowUnsignedLocal || !slsaPub.IsZero(),
	}, nil
}

func verifyVEXArtifact(vexBytes []byte, pubKey pqc.VerifyingKey, expectedDigests pqc.DualDigests, allowUnsigned, strict bool) ([]byte, error) {
	if !allowUnsigned || !pubKey.IsZero() {
		stmt, err := vex.VerifySignedOpenVEXWithOptions(vexBytes, vex.VerifyVEXOptions{
			PublicKey:       pubKey,
			ExpectedDigests: expectedDigests,
			CNSA2Strict:     strict,
		})
		if err != nil {
			if errors.Is(err, pqc.ErrLegacyRejectedStrict) {
				return nil, err
			}
			if errors.Is(err, vex.ErrSubjectDigestMismatch) {
				return nil, fmt.Errorf("%w: %v", ErrDigestMismatch, err)
			}
			if errors.Is(err, vex.ErrDSSEInvalidSignature) {
				return nil, fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
			}
			return nil, err
		}
		payload, err := json.Marshal(stmt)
		if err != nil {
			return nil, err
		}
		return payload, nil
	}

	stmt, payload, err := vex.ParseUnverifiedDSSEVEX(vexBytes)
	if err != nil {
		return nil, fmt.Errorf("parse unsigned VEX: %w", err)
	}
	if err := vex.VerifyVEXSubjectDigest(stmt, expectedDigests, strict); err != nil {
		if errors.Is(err, pqc.ErrLegacyRejectedStrict) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrDigestMismatch, err)
	}
	return payload, nil
}

func verifySLSAArtifact(slsaBytes []byte, pubKey pqc.VerifyingKey, expectedDigests pqc.DualDigests, allowUnsigned, strict bool) ([]byte, error) {
	line, err := singleNonEmptyLine(slsaBytes)
	if err != nil {
		return nil, err
	}

	var env vex.DSSEEnvelope
	isDSSE := json.Unmarshal(line, &env) == nil && env.PayloadType != ""

	var payloadBytes []byte
	if isDSSE {
		if env.PayloadType != vex.DSSEPayloadTypeInToto {
			return nil, fmt.Errorf("%w: unexpected SLSA DSSE payloadType %q", ErrSignatureInvalid, env.PayloadType)
		}
		if env.Payload == "" {
			return nil, fmt.Errorf("%w: empty SLSA DSSE payload", ErrSignatureInvalid)
		}
		decoded, err := pqc.DecodeBase64Flexible(env.Payload)
		if err != nil {
			return nil, fmt.Errorf("%w: decode SLSA DSSE payload: %v", ErrSignatureInvalid, err)
		}
		if len(decoded) > MaxEntryBytes {
			return nil, fmt.Errorf("%w: decoded SLSA payload exceeds %d bytes", ErrArchiveViolation, MaxEntryBytes)
		}

		if !allowUnsigned || !pubKey.IsZero() {
			if err := pubKey.Validate(); err != nil {
				return nil, fmt.Errorf("%w: valid verifying public key required to verify SLSA provenance: %v", ErrSignatureInvalid, err)
			}
			if strict && pubKey.Algorithm() == pqc.AlgEd25519 {
				return nil, fmt.Errorf("%w: %w", ErrSignatureInvalid, ErrLegacyRejectedStrict)
			}
			if len(env.Signatures) == 0 {
				return nil, fmt.Errorf("%w: SLSA DSSE envelope contains zero signatures", ErrSignatureInvalid)
			}
			if len(env.Signatures) > maxDSSESignatures {
				return nil, fmt.Errorf("%w: SLSA DSSE envelope exceeds maximum signature count (%d)", ErrSignatureInvalid, maxDSSESignatures)
			}
			pae := vex.ComputePAE(env.PayloadType, decoded)
			verified := false
			var lastStrictErr error
			for _, s := range env.Signatures {
				sig, err := pqc.DecodeBase64Flexible(s.Sig)
				if err != nil {
					continue
				}
				if err := pubKey.Verify(pae, sig, strict); err == nil {
					verified = true
					break
				} else if errors.Is(err, pqc.ErrLegacyRejectedStrict) || errors.Is(err, pqc.ErrFIPSModuleIncompatible) {
					lastStrictErr = err
				}
			}
			if !verified {
				if lastStrictErr != nil {
					return nil, fmt.Errorf("%w: %w", ErrSignatureInvalid, lastStrictErr)
				}
				return nil, fmt.Errorf("%w: SLSA DSSE signature invalid", ErrSignatureInvalid)
			}
		}
		payloadBytes = decoded
	} else {
		if !allowUnsigned || !pubKey.IsZero() {
			return nil, fmt.Errorf("%w: unsigned SLSA provenance rejected (use --allow-unsigned-local without --pubkey for local dry-run)", ErrSignatureInvalid)
		}
		payloadBytes = line
	}

	var stmt genericInTotoStatement
	if err := json.Unmarshal(payloadBytes, &stmt); err != nil {
		return nil, fmt.Errorf("parse SLSA in-toto statement: %w", err)
	}
	if stmt.Type != vex.InTotoStatementTypeV1 {
		return nil, fmt.Errorf("invalid SLSA statement _type %q (want %q)", stmt.Type, vex.InTotoStatementTypeV1)
	}
	if stmt.PredicateType != SLSAPredicateTypeV1 {
		return nil, fmt.Errorf("invalid SLSA predicateType %q (want %q)", stmt.PredicateType, SLSAPredicateTypeV1)
	}
	if len(stmt.Subject) == 0 {
		return nil, fmt.Errorf("%w: SLSA statement has empty subject list", ErrDigestMismatch)
	}

	matched := false
	legacyStrictRejected := false
	for i, s := range stmt.Subject {
		err := pqc.VerifyDigestSet(s.Digest, expectedDigests, strict)
		if err == nil {
			matched = true
			continue
		}
		if errors.Is(err, pqc.ErrLegacyRejectedStrict) {
			legacyStrictRejected = true
			continue
		}
		// Fail closed immediately on split-digest poisoning (one digest matches our binary while another disagrees).
		if pqc.MatchesAnyDigest(s.Digest, expectedDigests) {
			return nil, fmt.Errorf("%w: SLSA provenance subject[%d] %q failed multi-digest verification: %v", ErrDigestMismatch, i, s.Name, err)
		}
	}
	if !matched {
		if legacyStrictRejected {
			return nil, fmt.Errorf("%w: SLSA provenance subject requires sha512 digest in CNSA 2.0 strict mode", ErrLegacyRejectedStrict)
		}
		return nil, fmt.Errorf("%w: SLSA provenance subject digest does not match expected binary digests", ErrDigestMismatch)
	}

	return payloadBytes, nil
}

func validateCycloneDXJSON(data []byte) error {
	if len(data) == 0 {
		return errors.New("SBOM JSON is empty")
	}
	bom := cdx.NewBOM()
	decoder := cdx.NewBOMDecoder(bytes.NewReader(data), cdx.BOMFileFormatJSON)
	if err := decoder.Decode(bom); err != nil {
		return fmt.Errorf("invalid CycloneDX SBOM JSON: %w", err)
	}
	if bom.BOMFormat != "" && bom.BOMFormat != "CycloneDX" {
		return fmt.Errorf("unexpected bomFormat %q (want CycloneDX)", bom.BOMFormat)
	}
	return nil
}

func validateTarHeader(hdr *tar.Header) error {
	if hdr.Typeflag != tar.TypeReg {
		return fmt.Errorf("%w: non-regular tar entry %q (type %d) rejected", ErrArchiveViolation, hdr.Name, hdr.Typeflag)
	}
	if hdr.Size < 0 || hdr.Size > MaxEntryBytes {
		return fmt.Errorf("%w: tar entry %q size %d out of bounds", ErrArchiveViolation, hdr.Name, hdr.Size)
	}
	name := hdr.Name
	if name == "" || strings.ContainsRune(name, '\x00') {
		return fmt.Errorf("%w: empty or null-containing tar entry name", ErrArchiveViolation)
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") || filepath.IsAbs(name) {
		return fmt.Errorf("%w: absolute tar entry path %q rejected", ErrArchiveViolation, name)
	}
	if strings.Contains(name, "\\") {
		return fmt.Errorf("%w: backslash in tar entry path %q rejected", ErrArchiveViolation, name)
	}
	if strings.Contains(name, "/") {
		return fmt.Errorf("%w: nested path %q not permitted in flat CRA bundle", ErrArchiveViolation, name)
	}
	cleaned := path.Clean(name)
	if cleaned != name || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("%w: tar-slip traversal path %q rejected", ErrArchiveViolation, name)
	}
	return nil
}

func writeDeterministicTarGzAtomic(outputPath string, entries map[string][]byte, modTime time.Time) error {
	cleaned := filepath.Clean(outputPath)
	dir := filepath.Dir(cleaned)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("create output directory %q: %w", dir, err)
		}
	}

	// Re-check symlink traversal after MkdirAll to defend against TOCTOU swaps.
	if err := verifyNoSymlinkTraversal(cleaned); err != nil {
		return err
	}

	tmpFile, err := os.CreateTemp(dir, ".bomhound-cra-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary bundle file: %w", err)
	}
	tmpName := tmpFile.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpName)
		}
	}()

	gzw, err := gzip.NewWriterLevel(tmpFile, gzip.DefaultCompression)
	if err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("create gzip writer: %w", err)
	}
	gzw.Header.ModTime = modTime
	gzw.Header.OS = 255
	gzw.Header.Name = ""

	tw := tar.NewWriter(gzw)

	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		data := entries[name]
		hdr := &tar.Header{
			Name:     name,
			Mode:     0644,
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
			Size:     int64(len(data)),
			ModTime:  modTime,
			Typeflag: tar.TypeReg,
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gzw.Close()
			_ = tmpFile.Close()
			return fmt.Errorf("write tar header %q: %w", name, err)
		}
		if _, err := tw.Write(data); err != nil {
			_ = tw.Close()
			_ = gzw.Close()
			_ = tmpFile.Close()
			return fmt.Errorf("write tar payload %q: %w", name, err)
		}
	}

	if err := tw.Close(); err != nil {
		_ = gzw.Close()
		_ = tmpFile.Close()
		return fmt.Errorf("close tar writer: %w", err)
	}
	if err := gzw.Close(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("close gzip writer: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync temporary bundle: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temporary bundle: %w", err)
	}

	if fi, err := os.Lstat(cleaned); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: refusing to overwrite symlink %q", ErrSymlinkViolation, cleaned)
	}

	if err := os.Rename(tmpName, cleaned); err != nil {
		return fmt.Errorf("atomic rename bundle to %q: %w", cleaned, err)
	}
	renamed = true
	return nil
}

func resolveDeterministicTime(override *int64) time.Time {
	if override != nil {
		return time.Unix(*override, 0).UTC()
	}
	if raw := strings.TrimSpace(os.Getenv("SOURCE_DATE_EPOCH")); raw != "" {
		if sec, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return time.Unix(sec, 0).UTC()
		}
	}
	return time.Unix(0, 0).UTC()
}

func openInputFileConfined(workspaceRoot, filePath string) (*os.File, func(), error) {
	if strings.TrimSpace(filePath) == "" {
		return nil, nil, errors.New("input file path cannot be empty")
	}

	if strings.TrimSpace(workspaceRoot) != "" {
		rootAbs, err := filepath.Abs(workspaceRoot)
		if err != nil {
			return nil, nil, fmt.Errorf("resolve workspace root: %w", err)
		}
		var rel string
		if filepath.IsAbs(filePath) {
			rel, err = filepath.Rel(rootAbs, filepath.Clean(filePath))
			if err != nil {
				return nil, nil, fmt.Errorf("%w: %v", ErrSymlinkViolation, err)
			}
		} else {
			rel = filepath.Clean(filePath)
		}
		if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return nil, nil, fmt.Errorf("%w: path %q escapes workspace root %q", ErrSymlinkViolation, filePath, workspaceRoot)
		}

		root, err := os.OpenRoot(rootAbs)
		if err != nil {
			return nil, nil, fmt.Errorf("open confined workspace root: %w", err)
		}

		// Verify no segment inside workspaceRoot is a symlink.
		parts := strings.Split(filepath.ToSlash(rel), "/")
		cur := ""
		for _, p := range parts {
			if p == "" || p == "." {
				continue
			}
			if cur == "" {
				cur = p
			} else {
				cur = cur + "/" + p
			}
			fi, err := root.Lstat(cur)
			if err != nil {
				_ = root.Close()
				return nil, nil, fmt.Errorf("lstat %q: %w", cur, err)
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				_ = root.Close()
				return nil, nil, fmt.Errorf("%w: symlink %q rejected inside workspace root", ErrSymlinkViolation, cur)
			}
		}

		fi, err := root.Lstat(rel)
		if err != nil {
			_ = root.Close()
			return nil, nil, err
		}
		if !fi.Mode().IsRegular() {
			_ = root.Close()
			return nil, nil, fmt.Errorf("input %q is not a regular file", rel)
		}
		f, err := root.Open(rel)
		if err != nil {
			_ = root.Close()
			return nil, nil, err
		}
		ffi, err := f.Stat()
		if err != nil || !ffi.Mode().IsRegular() || !os.SameFile(fi, ffi) {
			_ = f.Close()
			_ = root.Close()
			return nil, nil, fmt.Errorf("%w: input %q changed during open", ErrSymlinkViolation, rel)
		}
		return f, func() {
			_ = f.Close()
			_ = root.Close()
		}, nil
	}

	cleaned := filepath.Clean(filePath)
	if err := verifyNoSymlinkTraversal(cleaned); err != nil {
		return nil, nil, err
	}
	fi, err := os.Lstat(cleaned)
	if err != nil {
		return nil, nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("%w: refusing to read symlink %q", ErrSymlinkViolation, cleaned)
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("input %q is not a regular file", cleaned)
	}

	// Open via os.OpenRoot on parent directory for O_NOFOLLOW confinement on the leaf.
	dir := filepath.Dir(cleaned)
	base := filepath.Base(cleaned)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("open root %q: %w", dir, err)
	}
	lfi, err := root.Lstat(base)
	if err != nil {
		_ = root.Close()
		return nil, nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		_ = root.Close()
		return nil, nil, fmt.Errorf("%w: refusing to read symlink %q", ErrSymlinkViolation, cleaned)
	}
	f, err := root.Open(base)
	if err != nil {
		_ = root.Close()
		return nil, nil, err
	}
	ffi, err := f.Stat()
	if err != nil || !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		_ = f.Close()
		_ = root.Close()
		return nil, nil, fmt.Errorf("%w: input %q changed during open", ErrSymlinkViolation, cleaned)
	}
	return f, func() {
		_ = f.Close()
		_ = root.Close()
	}, nil
}

func hashInputFileDual(workspaceRoot, filePath string) (pqc.DualDigests, error) {
	f, cleanup, err := openInputFileConfined(workspaceRoot, filePath)
	if err != nil {
		return pqc.DualDigests{}, err
	}
	defer cleanup()

	return pqc.HashReaderDual(f)
}

func readInputFileBounded(workspaceRoot, filePath string, maxBytes int64) ([]byte, error) {
	f, cleanup, err := openInputFileConfined(workspaceRoot, filePath)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	if fi, err := f.Stat(); err == nil && fi.Size() > maxBytes {
		return nil, fmt.Errorf("%w: file %q exceeds %d bytes", ErrArchiveViolation, filepath.Base(filePath), maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: file %q exceeds %d bytes", ErrArchiveViolation, filepath.Base(filePath), maxBytes)
	}
	return data, nil
}

func validateOutputPath(workspaceRoot, outputPath string) error {
	if strings.ContainsRune(outputPath, '\x00') {
		return fmt.Errorf("%w: null byte in output path", ErrSymlinkViolation)
	}
	// Reject raw '..' traversal components.
	for _, seg := range strings.Split(strings.ReplaceAll(outputPath, "\\", "/"), "/") {
		if seg == ".." {
			return fmt.Errorf("%w: parent traversal '..' rejected in output path %q", ErrSymlinkViolation, outputPath)
		}
	}

	cleaned := filepath.Clean(outputPath)
	if strings.TrimSpace(workspaceRoot) != "" {
		rootAbs, err := filepath.Abs(workspaceRoot)
		if err != nil {
			return fmt.Errorf("resolve workspace root: %w", err)
		}
		outAbs := cleaned
		if !filepath.IsAbs(outAbs) {
			outAbs = filepath.Join(rootAbs, cleaned)
		}
		rel, err := filepath.Rel(rootAbs, outAbs)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%w: output path %q escapes workspace root %q", ErrSymlinkViolation, outputPath, workspaceRoot)
		}
	}

	return verifyNoSymlinkTraversal(cleaned)
}

func verifyNoSymlinkTraversal(targetPath string) error {
	cleaned := filepath.Clean(targetPath)

	if fi, err := os.Lstat(cleaned); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: symlink at %q", ErrSymlinkViolation, targetPath)
	}

	if !filepath.IsAbs(cleaned) {
		parts := strings.Split(cleaned, string(filepath.Separator))
		cur := ""
		for _, p := range parts {
			if p == "" || p == "." {
				continue
			}
			if cur == "" {
				cur = p
			} else {
				cur = cur + string(filepath.Separator) + p
			}
			if fi, err := os.Lstat(cur); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: symlink component %q", ErrSymlinkViolation, cur)
			}
		}
		return nil
	}

	// For absolute paths, inspect every component past Darwin root symlinks (/var, /tmp, /etc).
	relToRoot := strings.TrimPrefix(cleaned, string(filepath.Separator))
	segs := strings.Split(relToRoot, string(filepath.Separator))
	cur := string(filepath.Separator)
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		cur = filepath.Join(cur, seg)
		if i == 0 && (seg == "var" || seg == "tmp" || seg == "etc") {
			continue
		}
		if fi, err := os.Lstat(cur); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink component %q", ErrSymlinkViolation, cur)
		}
	}
	return nil
}

type countingLimitReader struct {
	r     io.Reader
	limit int64
	read  int64
}

func (c *countingLimitReader) Read(p []byte) (int, error) {
	if c.read >= c.limit {
		var probe [1]byte
		n, err := c.r.Read(probe[:])
		if n > 0 {
			return 0, fmt.Errorf("%w: decompressed archive exceeds maximum size (%d bytes)", ErrArchiveViolation, c.limit)
		}
		return 0, err
	}
	rem := c.limit - c.read
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := c.r.Read(p)
	c.read += int64(n)
	return n, err
}

func singleNonEmptyLine(data []byte) ([]byte, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), int(MaxEntryBytes)+1024)
	var first []byte
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if len(first) > 0 {
			return nil, fmt.Errorf("%w: SLSA provenance file contains multiple non-empty JSONL lines (single statement required)", ErrArchiveViolation)
		}
		first = make([]byte, len(line))
		copy(first, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%w: reading SLSA provenance: %v", ErrArchiveViolation, err)
	}
	if len(first) == 0 {
		return nil, errors.New("SLSA provenance file is empty")
	}
	return first, nil
}
