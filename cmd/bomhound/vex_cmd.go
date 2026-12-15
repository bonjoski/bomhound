package main

import (
	"encoding/json"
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

func runVEX(args []string) int {
	return runVEXIO(args, os.Stdout, os.Stderr)
}

func runVEXIO(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (len(args) == 1 && isBomhoundHelpArg(args[0])) {
		printVEXUsage(stdout)
		return 0
	}

	subcmd := args[0]
	switch subcmd {
	case "kernel":
		return runVEXKernelIO(args[1:], stdout, stderr)
	default:
		if strings.HasPrefix(subcmd, "-") {
			return runVEXDirectIO(args, stdout, stderr)
		}
		return emitFixForward(stderr, wantsBomhoundJSON(args, os.Getenv), wantsBomhoundWhy(args),
			"BOMHOUND_VEX_UNKNOWN_SUBCOMMAND",
			fmt.Sprintf("Unknown vex subcommand %q", subcmd),
			"bomhound vex --help",
			"Run `bomhound vex --sign ...`, `bomhound vex --verify ...`, or `bomhound vex kernel ...`.", "", 2)
	}
}

func printVEXUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `bomhound vex — OpenVEX Statement Generator & CNSA 2.0 ML-DSA-87 DSSE Attestation Signer/Verifier

Usage:
  bomhound vex --binary <path> --sign (--key <priv.pem> | --locksmith-socket <sock> | --ephemeral-key) [flags]
  bomhound vex --verify --binary <path> --pubkey <pub.pem> [--allow-legacy-ed25519] [--json] <vex.dsse.json>
  bomhound vex kernel [flags]

Sign / Verify Flags:
  --sign                 Wrap OpenVEX v0.2.0 in an in-toto v1.0 ML-DSA-87 DSSE envelope bound to --binary
  --verify               Verify a DSSE-signed OpenVEX file (CNSA 2.0 ML-DSA-87 + dual SHA-512+SHA-256 strict by default)
  --cnsa2-strict         Force strict CNSA 2.0 (rejects --allow-legacy-ed25519; also BOMHOUND_CNSA2_STRICT=1)
  --allow-legacy-ed25519 Opt-out to allow legacy Ed25519 / SHA-256 verification (emits stderr WARN)
  --ephemeral-key        Explicitly allow ephemeral ML-DSA-87 signing key when neither --key nor Locksmith is set
  --binary               Path to release binary whose dual SHA-512+SHA-256 digests bind in-toto subject[0]
  --input, -i            Input OpenVEX JSON (for --sign) or DSSE OpenVEX JSON (for --verify)
  --output, -o           Path to write OpenVEX or DSSE JSON (default: stdout)
  --key                  Path to ML-DSA-87 private key (for --sign) or verifying public key fallback (for --verify)
  --pubkey               Path to ML-DSA-87 (or legacy Ed25519 with --allow-legacy-ed25519) public key (for --verify)
  --pubkey-out           Path to write signing ML-DSA-87 public key PEM
  --locksmith-socket     Optional LOCKSMITH_SOCKET path for ML-DSA-87 DSSE signing
  --locksmith-session    Optional LOCKSMITH_SESSION_ID for Locksmith UDS DSSE signing
  --product              Product PURL or name (default: pkg:generic/<binary-basename>)
  --author               OpenVEX author string
  --json, -j             Emit structured JSON output to stdout and FixForwardError JSON on stderr
  --quiet, -q            Suppress informational stderr banners
  --why                  Include progressive-disclosure context on errors

Kernel Reachability Subcommand (bomhound vex kernel):
  --kconfig              Path to Linux kernel .config file
  --elf                  Path to uncompressed vmlinux ELF binary (optional)
  --kallsyms             Path to /proc/kallsyms or symbol dump (optional)
  --product              Product package URL or name
  --output, -o           Path to output OpenVEX JSON file (default: stdout)
  --sign                 Optionally wrap & sign the kernel OpenVEX in ML-DSA-87 DSSE (requires --binary)
  --binary               Release artifact path for DSSE subject binding
  --key                  Optional ML-DSA-87 private key path
  --ephemeral-key        Explicitly allow ephemeral ML-DSA-87 key when --sign has no --key/Locksmith
  --pubkey-out           Optional ML-DSA-87 public key PEM output path
  --locksmith-socket     Optional LOCKSMITH_SOCKET path for ML-DSA-87 DSSE signing
  --locksmith-session    Optional LOCKSMITH_SESSION_ID for Locksmith UDS DSSE signing
  --json, -j             Emit structured JSON summary (with --output) or FixForwardError JSON on stderr
  --quiet, -q            Suppress informational stderr banners

Exit Codes:
  0  ok | 1  I/O or runtime error | 2  usage/flag error | 10  signature, digest, or CNSA 2.0 policy denial`)
}

func runVEXDirectIO(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bomhound vex", flag.ContinueOnError)
	doSign := fs.Bool("sign", false, "Sign OpenVEX v0.2.0 in an ML-DSA-87 DSSE v1 / in-toto v1.0 envelope bound to --binary")
	doVerify := fs.Bool("verify", false, "Verify a DSSE-signed OpenVEX envelope against --pubkey and --binary (CNSA 2.0 default)")
	cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy Ed25519 signatures and SHA-256-only subjects (also BOMHOUND_CNSA2_STRICT=1)")
	allowLegacyEd := fs.Bool("allow-legacy-ed25519", false, "Allow legacy Ed25519 / SHA-256 verification (migration opt-out)")
	ephemeralKey := fs.Bool("ephemeral-key", false, "Explicitly generate an ephemeral ML-DSA-87 signing key when no key/socket is configured")
	binaryPath := fs.String("binary", "", "Path to release binary whose dual SHA-512+SHA-256 digests bind in-toto subject")
	inputPath := fs.String("input", "", "Input OpenVEX JSON (for --sign) or DSSE VEX file (for --verify)")
	fs.StringVar(inputPath, "i", "", "Alias for --input")
	outputPath := fs.String("output", "", "Path to output JSON file (default: stdout)")
	fs.StringVar(outputPath, "o", "", "Alias for --output")
	keyPath := fs.String("key", "", "Path to ML-DSA-87 private key (for --sign) or public key (for --verify)")
	pubkeyPath := fs.String("pubkey", "", "Path to ML-DSA-87 (or legacy Ed25519) public key (for --verify)")
	pubkeyOutPath := fs.String("pubkey-out", "", "Path to write ML-DSA-87 public key PEM after signing")
	locksmithSocket := fs.String("locksmith-socket", "", "Optional LOCKSMITH_SOCKET path for ML-DSA-87 DSSE signing")
	locksmithSession := fs.String("locksmith-session", "", "Optional LOCKSMITH_SESSION_ID for Locksmith UDS DSSE signing")
	product := fs.String("product", "", "Product package URL or name")
	author := fs.String("author", "bomhound-vex / sovereign-agent-security", "OpenVEX document author")
	jsonFlag := fs.Bool("json", false, "Emit structured JSON reports and FixForwardError JSON on stderr failures")
	fs.BoolVar(jsonFlag, "j", false, "Alias for --json")
	quiet := fs.Bool("quiet", false, "Suppress informational stderr output")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	showWhy := fs.Bool("why", false, "Include progressive-disclosure context on stderr failures")

	reordered := reorderFlagsBeforePositional(args, map[string]bool{
		"sign": true, "verify": true, "cnsa2-strict": true, "allow-legacy-ed25519": true,
		"ephemeral-key": true, "json": true, "j": true, "quiet": true, "q": true, "why": true, "h": true, "help": true,
	})
	if handled, code := parseFlagSetSafe(fs, reordered, "bomhound vex", printVEXUsage, stdout, stderr); handled {
		return code
	}

	asJSON := *jsonFlag
	if !flagWasExplicit(fs, "json", "j") {
		asJSON = wantsBomhoundJSON(nil, os.Getenv)
	}

	if *doSign && *doVerify {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_MODE_CONFLICT",
			"--sign and --verify are mutually exclusive", "bomhound vex --help", "", "", 2)
	}
	if !*doSign && !*doVerify {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_MODE_REQUIRED",
			"Specify --sign, --verify, or subcommand `kernel`", "bomhound vex --help", "", "", 2)
	}

	if *doVerify {
		envStrict := pqc.IsCNSA2Strict()
		if (*cnsa2Strict || envStrict) && *allowLegacyEd {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_STRICT_CONFLICT",
				"--allow-legacy-ed25519 cannot be combined with --cnsa2-strict or BOMHOUND_CNSA2_STRICT=1",
				"bomhound vex --verify --binary <bin> --pubkey <mldsa87.pub> <vex.dsse.json>",
				"CNSA 2.0 strict policy prohibits legacy Ed25519 downgrades.", "", 2)
		}

		target := *inputPath
		if target == "" && fs.NArg() > 0 {
			target = fs.Arg(0)
		}
		if target == "" {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_MISSING_INPUT",
				"--verify requires --input <vex.dsse.json> or a positional file path",
				"bomhound vex --verify --binary <bin> --pubkey <pub.pem> <vex.dsse.json>", "", "", 2)
		}
		if *binaryPath == "" {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_MISSING_BINARY",
				"--verify requires --binary <path> for subject digest binding verification",
				"bomhound vex --verify --binary <bin> --pubkey <pub.pem> <vex.dsse.json>", "", "", 2)
		}
		pkInput := *pubkeyPath
		if pkInput == "" {
			pkInput = *keyPath
		}
		if pkInput == "" {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_MISSING_PUBKEY",
				"--verify requires --pubkey <path> (or --key <pub.pem>)",
				"bomhound vex --verify --binary <bin> --pubkey <pub.pem> <vex.dsse.json>", "", "", 2)
		}

		pubKey, err := vex.ParseVerifyingKeyFile(pkInput)
		if err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_KEY_ERROR",
				fmt.Sprintf("Error loading verifying public key: %v", err), "bomhound vex --help", "", "", 1)
		}
		expectedDigests, err := vex.HashFileDual(*binaryPath)
		if err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_BINARY_ERROR",
				fmt.Sprintf("Error hashing binary: %v", err), "bomhound vex --help", "", "", 1)
		}
		dsseBytes, err := readRegularFileBounded(target, 32<<20)
		if err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_READ_ERROR",
				fmt.Sprintf("Error reading DSSE VEX file: %v", err), "bomhound vex --help", "", "", 1)
		}

		effectiveStrict := !*allowLegacyEd || *cnsa2Strict || envStrict
		if *allowLegacyEd && !*quiet {
			_, _ = fmt.Fprintln(stderr, "WARN: --allow-legacy-ed25519 enabled; legacy Ed25519 / SHA-256 verification permitted")
		}

		stmt, err := vex.VerifySignedOpenVEXWithOptions(dsseBytes, vex.VerifyVEXOptions{
			PublicKey:       pubKey,
			ExpectedDigests: expectedDigests,
			CNSA2Strict:     effectiveStrict,
		})
		if err != nil {
			exitCode := 1
			if errors.Is(err, vex.ErrSubjectDigestMismatch) || errors.Is(err, vex.ErrDSSEInvalidSignature) || errors.Is(err, pqc.ErrLegacyRejectedStrict) {
				exitCode = cra.ExitCodeDigestMismatch
			}
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_VERIFY_FAILED",
				fmt.Sprintf("OpenVEX verification failed: %v", err),
				"bomhound vex --verify --binary <bin> --pubkey <pub.pem> <vex.dsse.json>",
				"Ensure the VEX DSSE envelope matches the exact release binary and trusted ML-DSA-87 public key.", "", exitCode)
		}

		if asJSON {
			writeJSONStdout(stdout, map[string]any{
				"status":       "verified",
				"verified":     true,
				"algorithm":    pubKey.Algorithm(),
				"cnsa2_strict": effectiveStrict,
				"subject":      stmt.Subject[0].Name,
				"sha512":       stmt.Subject[0].Digest["sha512"],
				"sha256":       stmt.Subject[0].Digest["sha256"],
				"statements":   len(stmt.Predicate.Statements),
			})
			return 0
		}
		if !*quiet {
			_, _ = fmt.Fprintf(stderr, "Verified DSSE OpenVEX (%s): subject=%s sha512=%s sha256=%s statements=%d\n",
				pubKey.Algorithm(), stmt.Subject[0].Name, stmt.Subject[0].Digest["sha512"], stmt.Subject[0].Digest["sha256"], len(stmt.Predicate.Statements))
		}
		return 0
	}

	// --sign mode
	if *binaryPath == "" {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_MISSING_BINARY",
			"--sign requires --binary <path> to bind in-toto subject digests",
			"bomhound vex --sign --binary <bin> --key <priv.pem> --output release.vex.dsse.json", "", "", 2)
	}

	sock := *locksmithSocket
	if sock == "" && *keyPath == "" {
		sock = strings.TrimSpace(os.Getenv("LOCKSMITH_SOCKET"))
	}
	if strings.TrimSpace(*keyPath) == "" && sock == "" && !*ephemeralKey {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_KEY_REQUIRED",
			"--sign requires --key <priv.pem>, LOCKSMITH_SOCKET/--locksmith-socket, or explicit --ephemeral-key",
			"bomhound vex --sign --binary <bin> --ephemeral-key --pubkey-out release.pub --output release.vex.dsse.json",
			"Implicit ephemeral signing keys risk shipping unverifiable CI attestations; pass --ephemeral-key explicitly for throwaway local tests.", "", 2)
	}
	if strings.TrimSpace(*keyPath) == "" && sock == "" && *ephemeralKey && !*quiet {
		_, _ = fmt.Fprintln(stderr, "WARN: --ephemeral-key active; generating single-use ML-DSA-87 signing key")
	}

	var doc *vex.OpenVEXDocument
	if *inputPath != "" {
		raw, err := readRegularFileBounded(*inputPath, 32<<20)
		if err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_READ_ERROR",
				fmt.Sprintf("Error reading input OpenVEX file: %v", err), "bomhound vex --help", "", "", 1)
		}
		var parsed vex.OpenVEXDocument
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_PARSE_ERROR",
				fmt.Sprintf("Error parsing input OpenVEX JSON: %v", err), "bomhound vex --help", "", "", 1)
		}
		if parsed.Context == "" {
			parsed.Context = vex.OpenVEXContext
		}
		doc = &parsed
	} else {
		doc = vex.NewOpenVEXDocument(*author)
		prod := *product
		if prod == "" {
			prod = "pkg:generic/" + filepath.Base(filepath.Clean(*binaryPath))
		}
		doc.Statements = append(doc.Statements, vex.Statement{
			Vulnerability: vex.VulnerabilityIdent{
				Name:        "NONE",
				Description: "Baseline release OpenVEX attestation bound to artifact digest",
			},
			Products:      []string{prod},
			Status:        vex.StatusNotAffected,
			Justification: vex.JustificationVulnerableCodeNotPresent,
			StatusNotes:   "No known exploitable vulnerabilities declared for this release artifact.",
		})
	}

	dsseBytes, pubKey, err := vex.SignOpenVEXWithKey(doc, vex.SignedVEXOptions{
		ArtifactPath:       *binaryPath,
		OfflineKeyPath:     *keyPath,
		LocksmithSocket:    sock,
		LocksmithSessionID: *locksmithSession,
	})
	if err != nil {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_SIGN_FAILED",
			fmt.Sprintf("Error signing OpenVEX document: %v", err), "bomhound vex --help", "", "", 1)
	}

	if *pubkeyOutPath != "" && !pubKey.IsZero() {
		pemBytes, err := vex.EncodePublicKeyPEM(pubKey)
		if err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_KEY_ENCODE_ERROR",
				fmt.Sprintf("Error encoding ML-DSA-87 public key: %v", err), "bomhound vex --help", "", "", 1)
		}
		if err := writeFileAtomicNoSymlink(*pubkeyOutPath, pemBytes, 0644); err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_WRITE_ERROR",
				fmt.Sprintf("Error writing public key file: %v", err), "bomhound vex --help", "", "", 1)
		}
	}

	if *outputPath != "" {
		if err := writeFileAtomicNoSymlink(*outputPath, dsseBytes, 0600); err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_WRITE_ERROR",
				fmt.Sprintf("Error writing output file: %v", err), "bomhound vex --help", "", "", 1)
		}
		if asJSON {
			writeJSONStdout(stdout, map[string]any{
				"status":     "signed",
				"algorithm":  pubKey.Algorithm(),
				"key_id":     pubKey.KeyID(),
				"output":     filepath.Clean(*outputPath),
				"statements": len(doc.Statements),
				"ephemeral":  *keyPath == "" && sock == "",
			})
			return 0
		}
		if !*quiet {
			_, _ = fmt.Fprintf(stderr, "ML-DSA-87 DSSE-signed OpenVEX document written to %s (%d statements)\n", filepath.Clean(*outputPath), len(doc.Statements))
		}
	} else {
		_, _ = fmt.Fprint(stdout, string(dsseBytes))
	}

	return 0
}

func runVEXKernelIO(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && isBomhoundHelpArg(args[0]) {
		printVEXUsage(stdout)
		return 0
	}
	fs := flag.NewFlagSet("bomhound vex kernel", flag.ContinueOnError)
	kconfigPath := fs.String("kconfig", "", "Path to Linux kernel .config file")
	elfPath := fs.String("elf", "", "Path to uncompressed vmlinux ELF binary")
	kallsymsPath := fs.String("kallsyms", "", "Path to /proc/kallsyms or symbol dump")
	product := fs.String("product", "pkg:generic/linux-microvm-kernel@unknown", "Product package URL")
	outputPath := fs.String("output", "", "Path to write OpenVEX JSON (default: stdout)")
	fs.StringVar(outputPath, "o", "", "Alias for --output")
	doSign := fs.Bool("sign", false, "Sign generated OpenVEX inside an ML-DSA-87 DSSE v1 envelope bound to --binary")
	ephemeralKey := fs.Bool("ephemeral-key", false, "Explicitly allow ephemeral ML-DSA-87 signing key when --sign has no --key/Locksmith")
	binaryPath := fs.String("binary", "", "Binary path for DSSE subject binding (required with --sign)")
	keyPath := fs.String("key", "", "Path to ML-DSA-87 private key for DSSE signing")
	pubkeyOutPath := fs.String("pubkey-out", "", "Path to write ML-DSA-87 public key PEM")
	locksmithSocket := fs.String("locksmith-socket", "", "Optional LOCKSMITH_SOCKET path for DSSE signing")
	locksmithSession := fs.String("locksmith-session", "", "Optional LOCKSMITH_SESSION_ID for Locksmith UDS DSSE signing")
	jsonFlag := fs.Bool("json", false, "Emit structured JSON summary/errors")
	fs.BoolVar(jsonFlag, "j", false, "Alias for --json")
	quiet := fs.Bool("quiet", false, "Suppress informational stderr output")
	fs.BoolVar(quiet, "q", false, "Alias for --quiet")
	showWhy := fs.Bool("why", false, "Include progressive-disclosure context on stderr failures")

	reordered := reorderFlagsBeforePositional(args, map[string]bool{
		"sign": true, "ephemeral-key": true, "json": true, "j": true, "quiet": true, "q": true, "why": true, "h": true, "help": true,
	})
	if handled, code := parseFlagSetSafe(fs, reordered, "bomhound vex kernel", printVEXUsage, stdout, stderr); handled {
		return code
	}

	asJSON := *jsonFlag
	if !flagWasExplicit(fs, "json", "j") {
		asJSON = wantsBomhoundJSON(nil, os.Getenv)
	}

	if *kconfigPath == "" && *elfPath == "" && *kallsymsPath == "" {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_KERNEL_MISSING_INPUT",
			"At least one of --kconfig, --elf, or --kallsyms must be specified", "bomhound vex --help", "", "", 2)
	}

	var kconfig vex.KconfigMap
	if *kconfigPath != "" {
		var err error
		kconfig, err = vex.ParseKconfigFile(*kconfigPath)
		if err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_KERNEL_KCONFIG_ERROR",
				fmt.Sprintf("Error parsing Kconfig: %v", err), "bomhound vex --help", "", "", 1)
		}
	}

	symbols := make(map[string]bool)
	if *elfPath != "" {
		elfSyms, err := vex.ExtractELFSymbols(*elfPath)
		if err != nil {
			if !*quiet {
				_, _ = fmt.Fprintf(stderr, "Warning: failed reading ELF symbols from %s: %v\n", *elfPath, err)
			}
		} else {
			for k, v := range elfSyms {
				symbols[k] = v
			}
		}
	}

	if *kallsymsPath != "" {
		ksyms, err := vex.ParseKallsymsFile(*kallsymsPath)
		if err != nil {
			if !*quiet {
				_, _ = fmt.Fprintf(stderr, "Warning: failed reading kallsyms from %s: %v\n", *kallsymsPath, err)
			}
		} else {
			for k, v := range ksyms {
				symbols[k] = v
			}
		}
	}

	doc, err := vex.AnalyzeKernelReachability(kconfig, symbols, nil, *product, "bomhound-vex / sovereign-agent-security")
	if err != nil {
		return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_KERNEL_ANALYZE_ERROR",
			fmt.Sprintf("Error analyzing kernel reachability: %v", err), "bomhound vex --help", "", "", 1)
	}

	var data []byte
	if *doSign {
		if *binaryPath == "" {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_MISSING_BINARY",
				"--sign requires --binary <path>", "bomhound vex --help", "", "", 2)
		}
		sock := *locksmithSocket
		if sock == "" && *keyPath == "" {
			sock = strings.TrimSpace(os.Getenv("LOCKSMITH_SOCKET"))
		}
		if strings.TrimSpace(*keyPath) == "" && sock == "" && !*ephemeralKey {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_KEY_REQUIRED",
				"--sign requires --key <priv.pem>, LOCKSMITH_SOCKET/--locksmith-socket, or explicit --ephemeral-key",
				"bomhound vex kernel --sign --binary <vmlinux> --ephemeral-key --kconfig .config --output kernel.vex.dsse.json", "", "", 2)
		}
		var pubKey pqc.VerifyingKey
		data, pubKey, err = vex.SignOpenVEXWithKey(doc, vex.SignedVEXOptions{
			ArtifactPath:       *binaryPath,
			OfflineKeyPath:     *keyPath,
			LocksmithSocket:    sock,
			LocksmithSessionID: *locksmithSession,
		})
		if err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_SIGN_FAILED",
				fmt.Sprintf("Error signing OpenVEX document: %v", err), "bomhound vex --help", "", "", 1)
		}
		if *pubkeyOutPath != "" && !pubKey.IsZero() {
			pemBytes, err := vex.EncodePublicKeyPEM(pubKey)
			if err != nil {
				return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_KEY_ENCODE_ERROR",
					fmt.Sprintf("Error encoding public key PEM: %v", err), "bomhound vex --help", "", "", 1)
			}
			if err := writeFileAtomicNoSymlink(*pubkeyOutPath, pemBytes, 0644); err != nil {
				return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_WRITE_ERROR",
					fmt.Sprintf("Error writing public key PEM: %v", err), "bomhound vex --help", "", "", 1)
			}
		}
	} else {
		data, err = doc.ToJSON()
		if err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_SERIALIZE_ERROR",
				fmt.Sprintf("Error serializing OpenVEX document: %v", err), "bomhound vex --help", "", "", 1)
		}
	}

	if *outputPath != "" {
		cleanOut := filepath.Clean(*outputPath)
		if err := writeFileAtomicNoSymlink(cleanOut, data, 0600); err != nil {
			return emitFixForward(stderr, asJSON, *showWhy, "BOMHOUND_VEX_WRITE_ERROR",
				fmt.Sprintf("Error writing output file: %v", err), "bomhound vex --help", "", "", 1)
		}
		if asJSON {
			writeJSONStdout(stdout, map[string]any{
				"status":     "ok",
				"output":     cleanOut,
				"signed":     *doSign,
				"statements": len(doc.Statements),
			})
			return 0
		}
		if !*quiet {
			_, _ = fmt.Fprintf(stderr, "OpenVEX document successfully written to %s (%d statements)\n", cleanOut, len(doc.Statements))
		}
	} else {
		_, _ = fmt.Fprintln(stdout, string(data))
	}

	return 0
}
