package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/bomhound/pkg/cra"
	"github.com/bonjoski/bomhound/pkg/pqc"
	"github.com/bonjoski/bomhound/pkg/vex"
)

func runBundle(args []string) int {
	return runBundleIO(args, os.Stdout, os.Stderr)
}

func runBundleIO(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (len(args) == 1 && args[0] == "help") {
		printBundleUsage(stdout)
		return 0
	}

	fs := flag.NewFlagSet("bomhound bundle", flag.ContinueOnError)
	doCRA := fs.Bool("cra", false, "Assemble an offline EU CRA BS EN 40000-1-1 / 1-2 evidence bundle")
	doVerify := fs.Bool("verify", false, "Verify an offline EU CRA evidence bundle (.tar.gz)")
	binaryPath := fs.String("binary", "", "Path to release binary")
	sbomPath := fs.String("sbom", "", "Path to CycloneDX SBOM JSON")
	vexPath := fs.String("vex", "", "Path to DSSE-signed OpenVEX file")
	provenancePath := fs.String("provenance", "", "Path to Soulcaster SLSA .intoto.jsonl file")
	riskPath := fs.String("risk", "", "Optional path to cra-risk.yaml lifecycle risk metadata")
	aiBomPath := fs.String("ai-bom", "", "Optional path to .ai-bom.yaml metadata")
	outPath := fs.String("out", "", "Output .tar.gz bundle path")
	bundlePath := fs.String("bundle", "", "Bundle .tar.gz path (for --verify; also accepted as positional arg)")
	pubkeyPath := fs.String("pubkey", "", "Path to ML-DSA-87 (or legacy Ed25519) public key for DSSE verification")
	slsaPubkeyPath := fs.String("slsa-pubkey", "", "Optional separate public key for SLSA provenance (defaults to --pubkey)")
	workspaceRoot := fs.String("root", "", "Optional workspace root directory for os.OpenRoot confinement")
	allowUnsigned := fs.Bool("allow-unsigned-local", false, "Allow unsigned local attestations (dry-run only; default fail-closed)")
	cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy v1 manifests, Ed25519 signatures, and SHA-256-only digests (also BOMHOUND_CNSA2_STRICT=1)")
	_ = fs.Bool("json", false, "Emit structured UB-CLI-v2 FixForwardError JSON on stderr failures")
	_ = fs.Bool("why", false, "Include progressive-disclosure context on stderr failures")

	boolFlags := map[string]bool{
		"cra":                  true,
		"verify":               true,
		"allow-unsigned-local": true,
		"cnsa2-strict":         true,
		"json":                 true,
		"why":                  true,
		"h":                    true,
		"help":                 true,
	}
	reordered := reorderFlagsBeforePositional(args, boolFlags)
	if handled, code := parseFlagSetSafe(fs, reordered, "bomhound bundle", printBundleUsage, stdout, stderr); handled {
		return code
	}

	if *doCRA && *doVerify {
		fmt.Fprintln(stderr, "Error: --cra and --verify are mutually exclusive")
		return 1
	}
	if !*doCRA && !*doVerify {
		fmt.Fprintln(stderr, "Error: specify --cra to assemble a bundle or --verify to verify one (run `bomhound bundle --help`)")
		return 2
	}

	var vexPub pqc.VerifyingKey
	if strings.TrimSpace(*pubkeyPath) != "" {
		var err error
		vexPub, err = vex.ParseVerifyingKeyFile(*pubkeyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading --pubkey: %v\n", err)
			return 1
		}
	}

	var slsaPub pqc.VerifyingKey
	if strings.TrimSpace(*slsaPubkeyPath) != "" {
		var err error
		slsaPub, err = vex.ParseVerifyingKeyFile(*slsaPubkeyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading --slsa-pubkey: %v\n", err)
			return 1
		}
	}

	if *doVerify {
		target := *bundlePath
		if target == "" && fs.NArg() > 0 {
			target = fs.Arg(0)
		}
		if target == "" {
			fmt.Fprintln(os.Stderr, "Error: --verify requires a bundle path (e.g., `bomhound bundle --verify dist/app-cra.tar.gz --pubkey pub.pem`)")
			return 1
		}

		res, err := cra.VerifyCRABundleWithOptions(target, cra.VerifyOptions{
			VEXPublicKey:       vexPub,
			SLSAPublicKey:      slsaPub,
			ExpectedBinaryPath: *binaryPath,
			AllowUnsignedLocal: *allowUnsigned,
			CNSA2Strict:        *cnsa2Strict,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "CRA bundle verification failed: %v\n", err)
			if errors.Is(err, cra.ErrDigestMismatch) {
				return cra.ExitCodeDigestMismatch
			}
			return 1
		}
		fmt.Fprintf(os.Stderr, "Verified EU CRA bundle (%s): subject=%s sha512=%s sha256=%s artifacts=%d\n",
			res.Manifest.SchemaVersion, res.Manifest.SubjectName, res.Manifest.SubjectSHA512, res.Manifest.SubjectSHA256, res.ArtifactCount)
		return 0
	}

	// --cra assemble mode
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
		CNSA2Strict:        *cnsa2Strict,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "CRA bundle creation failed: %v\n", err)
		if errors.Is(err, cra.ErrDigestMismatch) {
			return cra.ExitCodeDigestMismatch
		}
		return 1
	}

	fmt.Fprintf(os.Stderr, "Assembled EU CRA evidence bundle %s (%s: subject=%s sha512=%s sha256=%s artifacts=%d)\n",
		*outPath, manifest.SchemaVersion, manifest.SubjectName, manifest.SubjectSHA512, manifest.SubjectSHA256, len(manifest.Artifacts))
	return 0
}

func printBundleUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `bomhound bundle — Offline EU CRA (BS EN 40000-1-1 / 1-2) Lifecycle Evidence Bundler (CNSA 2.0)

Usage:
  bomhound bundle --cra --binary <bin> --sbom <sbom.cdx.json> --vex <vex.dsse.json> \
    --provenance <bin.intoto.jsonl> --pubkey <pub.pem> --out <cra-evidence.tar.gz>
  bomhound bundle --verify <cra-evidence.tar.gz> --pubkey <pub.pem> [--cnsa2-strict]

Flags:
  --cra                  Assemble a deterministic offline CRA evidence bundle (cra-evidence-v2, SHA-512)
  --verify               Verify an existing CRA evidence bundle (.tar.gz)
  --cnsa2-strict         Reject legacy cra-evidence-v1 manifests, Ed25519 signatures, and SHA-256-only digests
  --binary               Path to release binary (required for --cra; optional cross-check for --verify)
  --sbom                 Path to CycloneDX SBOM JSON
  --vex                  Path to DSSE-signed OpenVEX file
  --provenance           Path to Soulcaster SLSA v1.0 .intoto.jsonl file
  --risk                 Optional path to cra-risk.yaml lifecycle risk assessment metadata
  --ai-bom               Optional path to .ai-bom.yaml metadata
  --pubkey               Path to ML-DSA-87 (or legacy Ed25519) public key for DSSE verification
  --slsa-pubkey          Optional separate public key for SLSA provenance (defaults to --pubkey)
  --root                 Optional workspace root for os.OpenRoot path confinement
  --out                  Output deterministic .tar.gz path
  --allow-unsigned-local Allow unsigned local attestations (dry-run only; default fail-closed)

Exit Codes:
  0   Bundle assembled or verified cleanly
  1   General validation, signature, strict-mode, secret-scrub, or archive error
  10  Fail-closed subject-digest mismatch (mix-and-match or split-digest tampering blocked)`)
}
