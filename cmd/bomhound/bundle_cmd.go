package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/bomhound/pkg/cra"
	"github.com/bonjoski/bomhound/pkg/pqc"
	"github.com/bonjoski/bomhound/pkg/vex"
)

func runBundle(args []string) int {
	return runBundleIO(args, os.Stdout, os.Stderr)
}

func runBundleIO(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (len(args) == 1 && isBomhoundHelpArg(args[0])) {
		printBundleUsage(stdout)
		return 0
	}

	fs := flag.NewFlagSet("bomhound bundle", flag.ContinueOnError)
	doCRA := fs.Bool("cra", false, "Assemble an offline EU CRA BS EN 40000-1-1 / 1-2 evidence bundle")
	doVerify := fs.Bool("verify", false, "Verify an offline EU CRA evidence bundle (.tar.gz)")
	binaryPath := fs.String("binary", "", "Path to release binary")
	skipBinaryCheck := fs.Bool("skip-binary-check", false, "Skip comparing bundle subject digests against --binary (emits stderr WARN)")
	sbomPath := fs.String("sbom", "", "Path to CycloneDX SBOM JSON")
	vexPath := fs.String("vex", "", "Path to DSSE-signed OpenVEX file")
	provenancePath := fs.String("provenance", "", "Path to Soulcaster SLSA .intoto.jsonl file")
	riskPath := fs.String("risk", "", "Optional path to cra-risk.yaml lifecycle risk metadata")
	aiBomPath := fs.String("ai-bom", "", "Optional path to .ai-bom.yaml metadata")
	outPath := fs.String("out", "", "Output .tar.gz bundle path")
	fs.StringVar(outPath, "o", "", "Alias for --out")
	bundlePath := fs.String("bundle", "", "Bundle .tar.gz path (for --verify; also accepted as positional arg)")
	pubkeyPath := fs.String("pubkey", "", "Path to ML-DSA-87 (or legacy Ed25519) public key for DSSE verification")
	slsaPubkeyPath := fs.String("slsa-pubkey", "", "Optional separate public key for SLSA provenance (defaults to --pubkey)")
	workspaceRoot := fs.String("root", "", "Optional workspace root directory for os.OpenRoot confinement")
	allowUnsigned := fs.Bool("allow-unsigned-local", false, "Allow unsigned local attestations (dry-run only; default fail-closed)")
	cnsa2Strict := fs.Bool("cnsa2-strict", false, "Force strict CNSA 2.0 (rejects --allow-legacy-ed25519 / --allow-cra-v1; also BOMHOUND_CNSA2_STRICT=1)")
	allowLegacyEd := fs.Bool("allow-legacy-ed25519", false, "Allow legacy Ed25519 DSSE signatures during migration")
	allowCRAv1 := fs.Bool("allow-cra-v1", false, "Allow legacy cra-evidence-v1 bundle manifests during migration")
	jsonFlag := fs.Bool("json", false, "Emit structured JSON reports and FixForwardError JSON on stderr failures")
	fs.BoolVar(jsonFlag, "j", false, "Alias for --json")
	quiet := fs.Bool("quiet", false, "Suppress informational stderr output")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	showWhy := fs.Bool("why", false, "Include progressive-disclosure context on stderr failures")

	boolFlags := map[string]bool{
		"cra":                  true,
		"verify":               true,
		"skip-binary-check":    true,
		"allow-unsigned-local": true,
		"cnsa2-strict":         true,
		"allow-legacy-ed25519": true,
		"allow-cra-v1":         true,
		"json":                 true,
		"j":                    true,
		"quiet":                true,
		"q":                    true,
		"why":                  true,
		"h":                    true,
		"help":                 true,
	}
	reordered := reorderFlagsBeforePositional(args, boolFlags)
	if handled, code := parseFlagSetSafe(fs, reordered, "bomhound bundle", printBundleUsage, stdout, stderr); handled {
		return code
	}

	asJSON := *jsonFlag
	if !flagWasExplicit(fs, "json", "j") {
		asJSON = wantsBomhoundJSON(nil, os.Getenv)
	}

	if *doCRA && *doVerify {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_BUNDLE_MODE_CONFLICT",
			"--cra and --verify are mutually exclusive", "bomhound bundle --help", "", "", 2)
	}
	if !*doCRA && !*doVerify {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_BUNDLE_MODE_REQUIRED",
			"Specify --cra to assemble a bundle or --verify to verify one", "bomhound bundle --help", "", "", 2)
	}

	var vexPub pqc.VerifyingKey
	if strings.TrimSpace(*pubkeyPath) != "" {
		var err error
		vexPub, err = vex.ParseVerifyingKeyFile(*pubkeyPath)
		if err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_BUNDLE_KEY_ERROR",
				fmt.Sprintf("Error loading --pubkey: %v", err), "bomhound bundle --help", "", "", 1)
		}
	}

	var slsaPub pqc.VerifyingKey
	if strings.TrimSpace(*slsaPubkeyPath) != "" {
		var err error
		slsaPub, err = vex.ParseVerifyingKeyFile(*slsaPubkeyPath)
		if err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_BUNDLE_KEY_ERROR",
				fmt.Sprintf("Error loading --slsa-pubkey: %v", err), "bomhound bundle --help", "", "", 1)
		}
	}

	if *doVerify {
		envStrict := pqc.IsCNSA2Strict()
		if (*cnsa2Strict || envStrict) && (*allowLegacyEd || *allowCRAv1 || *skipBinaryCheck) {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_STRICT_CONFLICT",
				"--allow-legacy-ed25519 / --allow-cra-v1 / --skip-binary-check cannot be combined with --cnsa2-strict or BOMHOUND_CNSA2_STRICT=1",
				"bomhound bundle --verify --binary <bin> --pubkey <mldsa87.pub> <bundle.tar.gz>",
				"CNSA 2.0 strict policy prohibits legacy Ed25519, v1 manifest, or skipped binary checks.", "", 2)
		}

		target := *bundlePath
		if target == "" && fs.NArg() > 0 {
			target = fs.Arg(0)
		}
		if target == "" {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_BUNDLE_MISSING_PATH",
				"--verify requires a bundle path",
				"bomhound bundle --verify --binary <bin> --pubkey <pub.pem> dist/app-cra.tar.gz", "", "", 2)
		}
		if strings.TrimSpace(*binaryPath) == "" && !*skipBinaryCheck {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_BUNDLE_BINARY_REQUIRED",
				"--verify requires --binary <path> for subject digest cross-check (or --skip-binary-check)",
				"bomhound bundle --verify --binary <bin> --pubkey <pub.pem> dist/app-cra.tar.gz",
				"Cross-checking the release binary defeats mix-and-match bundle substitution.", "", 2)
		}
		if strings.TrimSpace(*binaryPath) == "" && *skipBinaryCheck && !*quiet {
			_, _ = fmt.Fprintln(stderr, "WARN: --skip-binary-check enabled; bundle manifest digests are not cross-checked against a release binary")
		}

		requireMLDSA87 := !*allowLegacyEd || *cnsa2Strict || envStrict
		// Granular enforcement of legacy Ed25519 key opt-out even if only --allow-cra-v1 was passed.
		if requireMLDSA87 && ((!vexPub.IsZero() && vexPub.Algorithm() == pqc.AlgEd25519) || (!slsaPub.IsZero() && slsaPub.Algorithm() == pqc.AlgEd25519)) {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_LEGACY_ED25519_REJECTED",
				fmt.Sprintf("CRA bundle verification failed: %v", pqc.ErrLegacyRejectedStrict),
				"bomhound bundle --verify --binary <bin> --pubkey <mldsa87.pub> dist/app-cra.tar.gz",
				"ML-DSA-87 is required by default (pass --allow-legacy-ed25519 if explicitly migrating).", "", cra.ExitCodeDigestMismatch)
		}

		if *allowLegacyEd && !*quiet {
			_, _ = fmt.Fprintln(stderr, "WARN: --allow-legacy-ed25519 enabled; legacy Ed25519 DSSE verification permitted")
		}
		if *allowCRAv1 && !*quiet {
			_, _ = fmt.Fprintln(stderr, "WARN: --allow-cra-v1 enabled; legacy cra-evidence-v1 manifests permitted")
		}
		if *allowUnsigned && !*quiet {
			_, _ = fmt.Fprintln(stderr, "WARN: UNSIGNED-LOCAL verification bypass active (--allow-unsigned-local)")
		}

		effectiveStrict := !(*allowLegacyEd || *allowCRAv1) || *cnsa2Strict || envStrict
		res, err := cra.VerifyCRABundleWithOptions(target, cra.VerifyOptions{
			VEXPublicKey:             vexPub,
			SLSAPublicKey:            slsaPub,
			ExpectedBinaryPath:       *binaryPath,
			AllowUnsignedLocal:       *allowUnsigned,
			CNSA2Strict:              effectiveStrict,
			EnforceExplicitV1OptIn:   true,
			AllowLegacyCRAManifestV1: *allowCRAv1 && !*cnsa2Strict && !envStrict,
			RequireMLDSA87:           requireMLDSA87,
		})
		if err != nil {
			exitCode := 1
			if errors.Is(err, cra.ErrDigestMismatch) || errors.Is(err, cra.ErrSignatureInvalid) || errors.Is(err, cra.ErrLegacyRejectedStrict) {
				exitCode = cra.ExitCodeDigestMismatch
			}
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_BUNDLE_VERIFY_FAILED",
				fmt.Sprintf("CRA bundle verification failed: %v", err),
				"bomhound bundle --verify --binary <bin> --pubkey <pub.pem> dist/app-cra.tar.gz",
				"CRA bundles require valid signatures, manifest digests, and binary subject binding.", "", exitCode)
		}
		if res.Manifest.SchemaVersion == cra.LegacySchemaVersionV1 && (!*allowCRAv1 || *cnsa2Strict || envStrict) {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_LEGACY_CRA_V1_REJECTED",
				fmt.Sprintf("CRA bundle verification failed: %v (legacy %s requires --allow-cra-v1)", pqc.ErrLegacyRejectedStrict, cra.LegacySchemaVersionV1),
				"bomhound bundle --cra --cnsa2-strict ...",
				"Rebuild with cra-evidence-v2 or pass --allow-cra-v1 when verifying archival bundles.", "", cra.ExitCodeDigestMismatch)
		}

		if asJSON {
			writeJSONStdout(stdout, map[string]any{
				"status":         "verified",
				"verified":       true,
				"schema_version": res.Manifest.SchemaVersion,
				"subject_name":   res.Manifest.SubjectName,
				"subject_sha512": res.Manifest.SubjectSHA512,
				"subject_sha256": res.Manifest.SubjectSHA256,
				"artifacts":      res.ArtifactCount,
				"verified_vex":   res.VerifiedVEX,
				"verified_slsa":  res.VerifiedSLSA,
				"unsigned_local": *allowUnsigned,
				"cnsa2_strict":   effectiveStrict,
			})
			return 0
		}
		if !*quiet {
			_, _ = fmt.Fprintf(stderr, "Verified EU CRA bundle (%s): subject=%s sha512=%s sha256=%s artifacts=%d\n",
				res.Manifest.SchemaVersion, res.Manifest.SubjectName, res.Manifest.SubjectSHA512, res.Manifest.SubjectSHA256, res.ArtifactCount)
		}
		return 0
	}

	// --cra assemble mode
	envStrict := pqc.IsCNSA2Strict()
	if (*cnsa2Strict || envStrict) && *allowLegacyEd {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_STRICT_CONFLICT",
			"--allow-legacy-ed25519 cannot be combined with --cnsa2-strict or BOMHOUND_CNSA2_STRICT=1",
			"bomhound bundle --cra --cnsa2-strict ...", "", "", 2)
	}
	if (!*allowLegacyEd || *cnsa2Strict || envStrict) && ((!vexPub.IsZero() && vexPub.Algorithm() == pqc.AlgEd25519) || (!slsaPub.IsZero() && slsaPub.Algorithm() == pqc.AlgEd25519)) {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_LEGACY_ED25519_REJECTED",
			fmt.Sprintf("CRA bundle assembly failed: %v", pqc.ErrLegacyRejectedStrict),
			"bomhound bundle --cra --pubkey <mldsa87.pub> ...",
			"ML-DSA-87 is required by default (pass --allow-legacy-ed25519 if explicitly migrating).", "", cra.ExitCodeDigestMismatch)
	}
	if *allowUnsigned && !*quiet {
		_, _ = fmt.Fprintln(stderr, "WARN: UNSIGNED-LOCAL bundle assembly active (--allow-unsigned-local)")
	}
	manifest, err := cra.BuildCRABundle(cra.CRABundleSpec{
		StandardVersion:    cra.DefaultStandardVersion,
		WorkspaceRoot:      *workspaceRoot,
		BinaryPath:         *binaryPath,
		SBOMPath:           *sbomPath,
		VEXDSSEPath:        *vexPath,
		SLSAIntotoPath:     *provenancePath,
		RiskConfigPath:     *riskPath,
		AIBOMPath:          *aiBomPath,
		OutputTarGz:        *outPath,
		VEXPublicKey:       vexPub,
		SLSAPublicKey:      slsaPub,
		AllowUnsignedLocal: *allowUnsigned,
		CNSA2Strict:        !*allowLegacyEd || *cnsa2Strict || envStrict,
	})
	if err != nil {
		exitCode := 1
		if errors.Is(err, cra.ErrDigestMismatch) || errors.Is(err, cra.ErrSignatureInvalid) || errors.Is(err, cra.ErrLegacyRejectedStrict) {
			exitCode = cra.ExitCodeDigestMismatch
		}
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_BUNDLE_BUILD_FAILED",
			fmt.Sprintf("CRA bundle creation failed: %v", err),
			"bomhound bundle --help", "", "", exitCode)
	}

	cleanedOut := filepath.Clean(*outPath)
	if asJSON {
		writeJSONStdout(stdout, map[string]any{
			"status":         "assembled",
			"output":         cleanedOut,
			"schema_version": manifest.SchemaVersion,
			"subject_name":   manifest.SubjectName,
			"subject_sha512": manifest.SubjectSHA512,
			"subject_sha256": manifest.SubjectSHA256,
			"artifacts":      len(manifest.Artifacts),
			"unsigned_local": *allowUnsigned,
		})
		return 0
	}
	if !*quiet {
		_, _ = fmt.Fprintf(stderr, "Assembled EU CRA evidence bundle %s (%s: subject=%s sha512=%s sha256=%s artifacts=%d)\n",
			cleanedOut, manifest.SchemaVersion, manifest.SubjectName, manifest.SubjectSHA512, manifest.SubjectSHA256, len(manifest.Artifacts))
	}
	return 0
}

func printBundleUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `bomhound bundle — Offline EU CRA (BS EN 40000-1-1 / 1-2) Lifecycle Evidence Bundler (CNSA 2.0)

Usage:
  bomhound bundle --cra --binary <bin> --sbom <sbom.cdx.json> --vex <vex.dsse.json> \
    --provenance <bin.intoto.jsonl> --pubkey <pub.pem> --out <cra-evidence.tar.gz>
  bomhound bundle --verify --binary <bin> --pubkey <pub.pem> [--allow-legacy-ed25519] [--allow-cra-v1] <cra-evidence.tar.gz>

Flags:
  --cra                  Assemble a deterministic offline CRA evidence bundle (cra-evidence-v2, SHA-512)
  --verify               Verify an existing CRA evidence bundle (.tar.gz) (CNSA 2.0 + --binary default)
  --cnsa2-strict         Force strict CNSA 2.0 (rejects legacy opt-outs; also BOMHOUND_CNSA2_STRICT=1)
  --allow-legacy-ed25519 Opt-out to allow legacy Ed25519 DSSE signatures (emits stderr WARN)
  --allow-cra-v1         Opt-out to allow legacy cra-evidence-v1 manifests (emits stderr WARN)
  --skip-binary-check    Skip comparing bundle digests against --binary during --verify (emits stderr WARN)
  --binary               Path to release binary (required for --cra and default for --verify)
  --sbom                 Path to CycloneDX SBOM JSON
  --vex                  Path to DSSE-signed OpenVEX file
  --provenance           Path to Soulcaster SLSA v1.0 .intoto.jsonl file
  --risk                 Optional path to cra-risk.yaml lifecycle risk assessment metadata
  --ai-bom               Optional path to .ai-bom.yaml metadata
  --pubkey               Path to ML-DSA-87 (or legacy Ed25519) public key for DSSE verification
  --slsa-pubkey          Optional separate public key for SLSA provenance (defaults to --pubkey)
  --root                 Optional workspace root for os.OpenRoot path confinement
  --out, -o              Output deterministic .tar.gz path
  --allow-unsigned-local Allow unsigned local attestations (dry-run only; default fail-closed)
  --json, -j             Emit structured JSON report to stdout and FixForwardError JSON on stderr
  --quiet, -q            Suppress informational stderr banners
  --why                  Include progressive-disclosure context on errors

Exit Codes:
  0   Bundle assembled or verified cleanly
  1   General validation, secret-scrub, or archive I/O error
  2   Usage or flag error (e.g. missing --binary without --skip-binary-check)
  10  Fail-closed signature, CNSA 2.0 legacy downgrade, or subject-digest mismatch denial`)
}
