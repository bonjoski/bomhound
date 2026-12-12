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
	if len(args) == 0 || (len(args) == 1 && args[0] == "help") {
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
		fmt.Fprintf(stderr, "Error: unknown vex subcommand %q (run `bomhound vex --help`)\n", subcmd)
		return 2
	}
}

func printVEXUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `bomhound vex — OpenVEX Statement Generator & CNSA 2.0 ML-DSA-87 DSSE Attestation Signer/Verifier

Usage:
  bomhound vex --binary <path> --sign [flags]
  bomhound vex --verify --binary <path> --pubkey <pub.pem> [--cnsa2-strict] <vex.dsse.json>
  bomhound vex kernel [flags]

Sign / Verify Flags:
  --sign               Wrap OpenVEX v0.2.0 in an in-toto v1.0 ML-DSA-87 DSSE envelope bound to --binary
  --verify             Verify a DSSE-signed OpenVEX file against --pubkey and --binary (dual SHA-512+SHA-256)
  --cnsa2-strict       Reject legacy Ed25519 signatures and SHA-256-only subjects (also BOMHOUND_CNSA2_STRICT=1)
  --binary             Path to release binary whose dual SHA-512+SHA-256 digests bind in-toto subject[0]
  --input              Input OpenVEX JSON (for --sign) or DSSE OpenVEX JSON (for --verify)
  --output             Path to write OpenVEX or DSSE JSON (default: stdout)
  --key                Path to ML-DSA-87 private key (for --sign) or verifying public key fallback (for --verify)
  --pubkey             Path to ML-DSA-87 (or legacy Ed25519) public key (for --verify)
  --pubkey-out         Path to write signing ML-DSA-87 public key PEM
  --locksmith-socket   Optional LOCKSMITH_SOCKET path for ML-DSA-87 DSSE signing
  --locksmith-session  Optional LOCKSMITH_SESSION_ID for Locksmith UDS DSSE signing
  --product            Product PURL or name (default: pkg:generic/<binary-basename>)
  --author             OpenVEX author string

Kernel Reachability Subcommand (bomhound vex kernel):
  --kconfig            Path to Linux kernel .config file
  --elf                Path to uncompressed vmlinux ELF binary (optional)
  --kallsyms           Path to /proc/kallsyms or symbol dump (optional)
  --product            Product package URL or name
  --output             Path to output OpenVEX JSON file (default: stdout)
  --sign               Optionally wrap & sign the kernel OpenVEX in ML-DSA-87 DSSE (requires --binary)
  --binary             Release artifact path for DSSE subject binding
  --key                Optional ML-DSA-87 private key path
  --pubkey-out         Optional ML-DSA-87 public key PEM output path
  --locksmith-socket   Optional LOCKSMITH_SOCKET path for ML-DSA-87 DSSE signing
  --locksmith-session  Optional LOCKSMITH_SESSION_ID for Locksmith UDS DSSE signing`)
}

func runVEXDirectIO(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bomhound vex", flag.ContinueOnError)
	doSign := fs.Bool("sign", false, "Sign OpenVEX v0.2.0 in an ML-DSA-87 DSSE v1 / in-toto v1.0 envelope bound to --binary")
	doVerify := fs.Bool("verify", false, "Verify a DSSE-signed OpenVEX envelope against --pubkey and --binary")
	cnsa2Strict := fs.Bool("cnsa2-strict", false, "Reject legacy Ed25519 signatures and SHA-256-only subjects (also BOMHOUND_CNSA2_STRICT=1)")
	binaryPath := fs.String("binary", "", "Path to release binary whose dual SHA-512+SHA-256 digests bind in-toto subject")
	inputPath := fs.String("input", "", "Input OpenVEX JSON (for --sign) or DSSE VEX file (for --verify)")
	outputPath := fs.String("output", "", "Path to output JSON file (default: stdout)")
	keyPath := fs.String("key", "", "Path to ML-DSA-87 private key (for --sign) or public key (for --verify)")
	pubkeyPath := fs.String("pubkey", "", "Path to ML-DSA-87 (or legacy Ed25519) public key (for --verify)")
	pubkeyOutPath := fs.String("pubkey-out", "", "Path to write ML-DSA-87 public key PEM after signing")
	locksmithSocket := fs.String("locksmith-socket", "", "Optional LOCKSMITH_SOCKET path for ML-DSA-87 DSSE signing")
	locksmithSession := fs.String("locksmith-session", "", "Optional LOCKSMITH_SESSION_ID for Locksmith UDS DSSE signing")
	product := fs.String("product", "", "Product package URL or name")
	author := fs.String("author", "bomhound-vex / sovereign-agent-security", "OpenVEX document author")
	_ = fs.Bool("json", false, "Emit structured UB-CLI-v2 FixForwardError JSON on stderr failures")
	_ = fs.Bool("why", false, "Include progressive-disclosure context on stderr failures")

	reordered := reorderFlagsBeforePositional(args, map[string]bool{
		"sign": true, "verify": true, "cnsa2-strict": true, "json": true, "why": true, "h": true, "help": true,
	})
	if handled, code := parseFlagSetSafe(fs, reordered, "bomhound vex", printVEXUsage, stdout, stderr); handled {
		return code
	}

	if *doSign && *doVerify {
		fmt.Fprintln(os.Stderr, "Error: --sign and --verify are mutually exclusive")
		return 1
	}
	if !*doSign && !*doVerify {
		fmt.Fprintln(os.Stderr, "Error: specify --sign, --verify, or subcommand `kernel`")
		return 1
	}

	if *doVerify {
		target := *inputPath
		if target == "" && fs.NArg() > 0 {
			target = fs.Arg(0)
		}
		if target == "" {
			fmt.Fprintln(os.Stderr, "Error: --verify requires --input <vex.dsse.json> or a positional file path")
			return 1
		}
		if *binaryPath == "" {
			fmt.Fprintln(os.Stderr, "Error: --verify requires --binary <path> for subject digest binding verification")
			return 1
		}
		pkInput := *pubkeyPath
		if pkInput == "" {
			pkInput = *keyPath
		}
		if pkInput == "" {
			fmt.Fprintln(os.Stderr, "Error: --verify requires --pubkey <path> (or --key <pub.pem>)")
			return 1
		}

		pubKey, err := vex.ParseVerifyingKeyFile(pkInput)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading verifying public key: %v\n", err)
			return 1
		}
		expectedDigests, err := vex.HashFileDual(*binaryPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error hashing binary: %v\n", err)
			return 1
		}
		dsseBytes, err := readRegularFileBounded(target, 32<<20)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading DSSE VEX file: %v\n", err)
			return 1
		}

		stmt, err := vex.VerifySignedOpenVEXWithOptions(dsseBytes, vex.VerifyVEXOptions{
			PublicKey:       pubKey,
			ExpectedDigests: expectedDigests,
			CNSA2Strict:     *cnsa2Strict,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "OpenVEX verification failed: %v\n", err)
			if errors.Is(err, vex.ErrSubjectDigestMismatch) && !errors.Is(err, pqc.ErrLegacyRejectedStrict) {
				return cra.ExitCodeDigestMismatch
			}
			return 1
		}
		fmt.Fprintf(os.Stderr, "Verified DSSE OpenVEX (%s): subject=%s sha512=%s sha256=%s statements=%d\n",
			pubKey.Algorithm(), stmt.Subject[0].Name, stmt.Subject[0].Digest["sha512"], stmt.Subject[0].Digest["sha256"], len(stmt.Predicate.Statements))
		return 0
	}

	// --sign mode
	if *binaryPath == "" {
		fmt.Fprintln(os.Stderr, "Error: --sign requires --binary <path> to bind in-toto subject digests")
		return 1
	}

	var doc *vex.OpenVEXDocument
	if *inputPath != "" {
		raw, err := readRegularFileBounded(*inputPath, 32<<20)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading input OpenVEX file: %v\n", err)
			return 1
		}
		var parsed vex.OpenVEXDocument
		if err := json.Unmarshal(raw, &parsed); err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing input OpenVEX JSON: %v\n", err)
			return 1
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

	sock := *locksmithSocket
	if sock == "" && *keyPath == "" {
		sock = os.Getenv("LOCKSMITH_SOCKET")
	}

	dsseBytes, pubKey, err := vex.SignOpenVEXWithKey(doc, vex.SignedVEXOptions{
		ArtifactPath:       *binaryPath,
		OfflineKeyPath:     *keyPath,
		LocksmithSocket:    sock,
		LocksmithSessionID: *locksmithSession,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error signing OpenVEX document: %v\n", err)
		return 1
	}

	if *pubkeyOutPath != "" && !pubKey.IsZero() {
		pemBytes, err := vex.EncodePublicKeyPEM(pubKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error encoding ML-DSA-87 public key: %v\n", err)
			return 1
		}
		if err := writeFileAtomicNoSymlink(*pubkeyOutPath, pemBytes, 0644); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing public key file: %v\n", err)
			return 1
		}
	}

	if *outputPath != "" {
		if err := writeFileAtomicNoSymlink(*outputPath, dsseBytes, 0600); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing output file: %v\n", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "ML-DSA-87 DSSE-signed OpenVEX document written to %s (%d statements)\n", filepath.Clean(*outputPath), len(doc.Statements))
	} else {
		fmt.Print(string(dsseBytes))
	}

	return 0
}

func runVEXKernelIO(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("bomhound vex kernel", flag.ContinueOnError)
	kconfigPath := fs.String("kconfig", "", "Path to Linux kernel .config file")
	elfPath := fs.String("elf", "", "Path to uncompressed vmlinux ELF binary")
	kallsymsPath := fs.String("kallsyms", "", "Path to /proc/kallsyms or symbol dump")
	product := fs.String("product", "pkg:generic/linux-microvm-kernel@unknown", "Product package URL")
	outputPath := fs.String("output", "", "Path to write OpenVEX JSON (default: stdout)")
	doSign := fs.Bool("sign", false, "Sign generated OpenVEX inside an ML-DSA-87 DSSE v1 envelope bound to --binary")
	binaryPath := fs.String("binary", "", "Binary path for DSSE subject binding (required with --sign)")
	keyPath := fs.String("key", "", "Path to ML-DSA-87 private key for DSSE signing")
	pubkeyOutPath := fs.String("pubkey-out", "", "Path to write ML-DSA-87 public key PEM")
	locksmithSocket := fs.String("locksmith-socket", "", "Optional LOCKSMITH_SOCKET path for DSSE signing")
	locksmithSession := fs.String("locksmith-session", "", "Optional LOCKSMITH_SESSION_ID for Locksmith UDS DSSE signing")
	_ = fs.Bool("json", false, "Emit structured UB-CLI-v2 FixForwardError JSON on stderr failures")
	_ = fs.Bool("why", false, "Include progressive-disclosure context on stderr failures")

	reordered := reorderFlagsBeforePositional(args, map[string]bool{
		"sign": true, "json": true, "why": true, "h": true, "help": true,
	})
	if handled, code := parseFlagSetSafe(fs, reordered, "bomhound vex kernel", printVEXUsage, stdout, stderr); handled {
		return code
	}

	if *kconfigPath == "" && *elfPath == "" && *kallsymsPath == "" {
		fmt.Fprintln(os.Stderr, "Error: at least one of --kconfig, --elf, or --kallsyms must be specified")
		return 1
	}

	var kconfig vex.KconfigMap
	if *kconfigPath != "" {
		var err error
		kconfig, err = vex.ParseKconfigFile(*kconfigPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error parsing Kconfig: %v\n", err)
			return 1
		}
	}

	symbols := make(map[string]bool)
	if *elfPath != "" {
		elfSyms, err := vex.ExtractELFSymbols(*elfPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed reading ELF symbols from %s: %v\n", *elfPath, err)
		} else {
			for k, v := range elfSyms {
				symbols[k] = v
			}
		}
	}

	if *kallsymsPath != "" {
		ksyms, err := vex.ParseKallsymsFile(*kallsymsPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed reading kallsyms from %s: %v\n", *kallsymsPath, err)
		} else {
			for k, v := range ksyms {
				symbols[k] = v
			}
		}
	}

	doc, err := vex.AnalyzeKernelReachability(kconfig, symbols, nil, *product, "bomhound-vex / sovereign-agent-security")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error analyzing kernel reachability: %v\n", err)
		return 1
	}

	var data []byte
	if *doSign {
		if *binaryPath == "" {
			fmt.Fprintln(os.Stderr, "Error: --sign requires --binary <path>")
			return 1
		}
		sock := *locksmithSocket
		if sock == "" && *keyPath == "" {
			sock = os.Getenv("LOCKSMITH_SOCKET")
		}
		var pubKey pqc.VerifyingKey
		data, pubKey, err = vex.SignOpenVEXWithKey(doc, vex.SignedVEXOptions{
			ArtifactPath:       *binaryPath,
			OfflineKeyPath:     *keyPath,
			LocksmithSocket:    sock,
			LocksmithSessionID: *locksmithSession,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error signing OpenVEX document: %v\n", err)
			return 1
		}
		if *pubkeyOutPath != "" && !pubKey.IsZero() {
			pemBytes, err := vex.EncodePublicKeyPEM(pubKey)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error encoding public key PEM: %v\n", err)
				return 1
			}
			if err := writeFileAtomicNoSymlink(*pubkeyOutPath, pemBytes, 0644); err != nil {
				fmt.Fprintf(os.Stderr, "Error writing public key PEM: %v\n", err)
				return 1
			}
		}
	} else {
		data, err = doc.ToJSON()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error serializing OpenVEX document: %v\n", err)
			return 1
		}
	}

	if *outputPath != "" {
		cleanOut := filepath.Clean(*outputPath)
		if err := writeFileAtomicNoSymlink(cleanOut, data, 0600); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing output file: %v\n", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "OpenVEX document successfully written to %s (%d statements)\n", cleanOut, len(doc.Statements))
	} else {
		fmt.Println(string(data))
	}

	return 0
}
