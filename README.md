# bomhound

A high-performance CLI tool and Go library for enriching Software Bill of Materials (SBOMs) with copyright, upstream source provenance, and legal attribution notices.

[![CI](https://github.com/bonjoski/bomhound/actions/workflows/ci.yml/badge.svg)](https://github.com/bonjoski/bomhound/actions/workflows/ci.yml)
[![SLSA 2](https://slsa.dev/images/gh-badge-level2.svg)](https://slsa.dev)
[![Go Report Card](https://goreportcard.com/badge/github.com/bonjoski/bomhound)](https://goreportcard.com/report/github.com/bonjoski/bomhound)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

---

## Features

- **Multi-Author Copyright Extraction**: Extracts full, unabridged multi-line copyright blocks and multiple distinct author statements complying with Apache-2.0 §4c and 17 U.S.C. § 1202.
- **CycloneDX Spec Compliant**: Emits standard CycloneDX `Evidence.Copyright` schema using official `cyclonedx-go` streaming decoders/encoders, preserving all existing properties, dependencies, and metadata.
- **Go Vanity URL & Registry Resolution**: Resolves custom Go vanity domains (`golang.org/x/*`, `k8s.io/*`, `gopkg.in/*`, etc.) and NPM packages to upstream source repositories.
- **SSRF & Network Hardening**: Built-in socket-level firewall blocks private IP ranges (RFC 1918), loopback, link-local, and cloud metadata endpoints (`169.254.169.254`). Enforces 3 redirect hops and prevents HTTPS-to-HTTP downgrade attacks.
- **UNIX Pipeline Ergonomics**: Seamlessly ingest SBOMs via `stdin` (`bomhound -`) and write enriched CycloneDX JSON to `os.Stdout`, keeping diagnostics cleanly separated on `os.Stderr`.
- **Policy Engine (`.bomhound.yaml`)**: Configurable exclusion rules with glob/prefix matching for internal, enterprise, or proprietary packages.
- **CI/CD Quality Gate**: Enforce coverage thresholds with `--min-coverage <percent>` and `--fail-on-missing` returning non-zero exit codes (Exit Code 5) on compliance failure.
- **High-Performance Caching**: Atomic read-merge-write caching with content-addressed directory stores and negative lookup caching with 7-day TTL.
- **CycloneDX 1.6 AI-BOM Metadata (`--ai-bom`)**: Inject local AI models (`machine-learning-model`), MCP servers, and agent runtimes from a root-confined `.ai-bom.yaml` (`os.OpenRoot`) without mutating existing hashes or copyrights.
- **DSSE-Signed OpenVEX (`bomhound vex --sign`)**: Wrap OpenVEX v0.2.0 statements in standard in-toto v1.0 / DSSE v1 **ML-DSA-87** (CNSA 2.0) envelopes cryptographically bound to paired release binary **SHA-512 + SHA-256** digests (via local ML-DSA-87 key, ephemeral offline keypair, or optional `LOCKSMITH_SOCKET`), with read-only legacy Ed25519 transition verification and `--cnsa2-strict` enforcement.
- **Offline EU CRA Lifecycle Evidence Bundler (`bomhound bundle --cra`)**: Assemble and verify deterministic, air-gapped `BS EN 40000-1-1` / `1-2` `.tar.gz` bundles (`cra-evidence-v2`, SHA-512 artifact manifests) cross-verifying paired binary **SHA-512 + SHA-256** digests across OpenVEX and Soulcaster SLSA provenance (fail-closed AND-verification with Exit Code 10 on mix-and-match or split-digest tampering, `--cnsa2-strict` opt-in, built-in secret scrubber, anti-tar-slip & bounded memory verification).

---

## Installation

### Prerequisites

#### Homebrew Users (macOS & Linux — Zero Go Toolchain Required)
- GitHub Personal Access Token (PAT) managed securely:
  - Configured via [Locksmith](https://github.com/bonjoski/locksmith) biometric vault (configured in `~/.config/bomhound/config.yaml` or `--locksmith-key`)
  - Piped via standard input (`--token-stdin`)
  - Retrieved automatically from `gh auth token` fallback
  *(Note: Environment variables such as `GITHUB_TOKEN` are intentionally **not** read to eliminate credential exposure in `/proc` tables, subshells, and CI environment dumps).*

#### Building from Source / `go install`
- Go 1.27.4 or later

### Homebrew (macOS & Linux)
```bash
brew tap bonjoski/tap
brew install bomhound
```

### Go Install
```bash
go install github.com/bonjoski/bomhound/cmd/bomhound@latest
```

### Build from Source
```bash
git clone https://github.com/bonjoski/bomhound.git
cd bomhound
make build
```

---

## Quick Start & Usage

### 0. Pre-Flight Readiness Check
Verify Locksmith/CLI auth readiness, CNSA 2.0 posture, and initialize the XDG cache (`~/.cache/bomhound/`):
```bash
bomhound doctor --fix
```

### 1. Generate & Enrich in One Command (Optional `syft`) or Enrich an Existing SBOM
If `syft` is installed on `PATH`, generate a base CycloneDX JSON SBOM and enrich it directly in one step (isolates CWD `.syft.yaml` via an empty temp config; `--offline` enforces local-only targets, strips proxy env vars, and skips copyright lookups). When you already have an SBOM, `bomhound enrich` runs standalone with zero external binaries:
```bash
bomhound generate --offline --ai-bom .ai-bom.yaml --output enriched.cdx.json .
bomhound enrich --offline --input testdata/sample-sbom.cdx.json --ai-bom .ai-bom.yaml --output enriched.cdx.json
bomhound --in-place testdata/sample-sbom.cdx.json
```

### 2. UNIX Pipe Workflow
Stream an SBOM through `stdin` and write enriched output to `stdout` (`--json` parse errors and structured `slog` logs go strictly to `stderr`; `--log-format=json|text` defaults to `text` for CLI compatibility, and `--log-level=debug|info|warn|error` defaults to `info`):
```bash
cat testdata/sample-sbom.cdx.json | bomhound - > enriched-sbom.cdx.json
cat testdata/sample-sbom.cdx.json | bomhound --log-format=json --log-level=warn - > enriched-sbom.cdx.json
```

### 3. CI Gate Mode
Enforce coverage thresholds and exit with code 5 on failure by configuring `compliance` in `.bomhound.yaml`:
```bash
bomhound --config .bomhound.yaml testdata/sample-sbom.cdx.json
```

### 4. Direct Token via Stdin
In automated CI/CD runners where Locksmith is not available:
```bash
printf '%s' "$SECRET_TOKEN" | bomhound --token-stdin testdata/sample-sbom.cdx.json
```

---

## 💡 Core Use Cases & Recipes

Every primary developer use case is backed by dedicated, copy-pasteable recipes in [**`docs/use-cases/`**](docs/use-cases/README.md):

| Use Case | Scenario & Quick Recipe | Full Guide |
| :--- | :--- | :--- |
| **CycloneDX Legal License Enrichment** | Enrich bare SBOMs with complete license texts and author copyrights:<br/>`bomhound enrich --input bom.json --output enriched-bom.json` | [Guide](docs/use-cases/01-sbom-license-enrichment.md) |
| **Vanity Import URL Resolution** | Map vanity paths (`go.uber.org/zap`) to upstream Git repositories:<br/>`bomhound --config .bomhound.yaml bom.json` | [Guide](docs/use-cases/02-vanity-url-resolution.md) |
| **GitHub Actions In-Place Release Pipeline** | Enrich SBOMs in-place within CI release workflows:<br/>`bomhound --in-place bom.json` | [Guide](docs/use-cases/03-github-actions-release-pipeline.md) |
| **Progressive Legal Attribution Disclosure (`--why`)** | Explain Apache-2.0 §4c, 17 U.S.C. §1202, and CycloneDX `Evidence.Copyright` requirements:<br/>`bomhound explain attribution --why` | [Recipe](#progressive-disclosure---why--calm-summaries) |
| **EU CRA Lifecycle Evidence Bundle (`BS EN 40000-1-2`)** | Enrich CycloneDX 1.6 AI-BOM, sign DSSE OpenVEX, and assemble/verify deterministic offline CRA bundles:<br/>`bomhound bundle --cra ... && bomhound bundle --verify ...` | [Guide](docs/use-cases/eu-cra-lifecycle-evidence-bundle.md) |

### Progressive Disclosure (`--why`) & Calm Summaries

`bomhound` emits a calm ≤3-line copyright coverage summary on `stderr` (keeping `stdout` pure CycloneDX JSON for UNIX pipes) and supports UB-CLI-v2 progressive disclosure via `bomhound explain`:

```bash
# Default calm attribution explanation (<= 3 lines)
bomhound explain attribution

# Expand Apache-2.0 §4c & 17 U.S.C. §1202 rationale (--why) or machine-readable JSON (--json)
bomhound explain apache-4c --why
bomhound explain dmca-1202 --why
bomhound explain cyclonedx --json
```

Available `bomhound explain` topics: `attribution`, `cyclonedx`, `apache-4c`, `dmca-1202`, `sbom`.

---

### 5. Batch Directory Processing & Cache Maintenance
Process all SBOMs in a directory concurrently, using the per-key content-addressed cache under `~/.cache/bomhound/entries/`:
```bash
bomhound --concurrency 10 --output-dir ./enriched ./testdata/
bomhound cache inspect --json
bomhound cache vacuum
```

---

## Command-Line Options

```text
Usage:
  bomhound [flags] <sbom-file-or-dir>
  bomhound <generate|enrich|vex|bundle|doctor|cache|explain|policy|completion|version> [flags]

Root Flags:
  -c, --concurrency int          Number of concurrent workers (default 5)
  -o, --output-dir string        Directory to save enriched SBOMs (default "output")
  -i, --in-place                 Overwrite input SBOM files in-place
      --config string            Path to custom .bomhound.yaml configuration file
      --cache string             Path to legacy monolithic cache JSON file (default: ~/.cache/bomhound)
      --locksmith-key string     Key name for GitHub token in Locksmith vault (overrides config)
      --token-stdin              Read GitHub token from standard input
      --dry-run                  Preview enrichment plan without modifying files
      --diff                     Print target diff summary to stderr without mutating inputs
      --non-interactive          Fail fast with exit 2 if no file input is given on a TTY
  -j, --json                     Emit structured JSON reports / FixForwardError envelopes
  -q, --quiet                    Suppress informational stderr output
  -v, --version                  Print version information and exit

Exit Codes:
  0  ok | 1  runtime/I/O error | 2  usage/flag error | 5  compliance gate error | 10  verification/policy denial
```

---

## Configuration (`.bomhound.yaml`)

`bomhound` loads explicit `--config <path>` or trusted `~/.config/bomhound/config.{yaml,yml}` (untrusted CWD configs are never auto-loaded when `--config` is omitted).

Minimal `.bomhound.yaml`:

```yaml
version: "1"

auth:
  locksmith_key: "GH-Read" # Secret name in Locksmith ('locksmith add GH-Read')

exclude:
  purls:
    - "pkg:rpm/*"
    - "pkg:golang/mycompany.internal/*"
  names:
    - "@mycompany/*"

vanity_urls:
  "software.sslmate.com/src/go-pkcs12": "SSLMate/go-pkcs12"

cache:
  dir: "~/.cache/bomhound"
  ttl_days: 30

compliance:
  min_coverage_percent: 85.0
  fail_on_missing: false
```

---

## Using as a Go Library

`bomhound` exposes its core enrichment engine and embedded default caches for programmatic integration:

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/bonjoski/bomhound/pkg/bomhound"
)

func main() {
	ctx := context.Background()
	enricher := bomhound.NewEnricher()

	// Direct lookup for a package URL
	entry, err := enricher.LookupPURL(ctx, "pkg:golang/github.com/google/uuid@v1.6.0")
	if err != nil {
		log.Fatalf("Lookup failed: %v", err)
	}

	for _, c := range entry.Copyrights {
		fmt.Printf("Copyright: %s\n", c)
	}
}
```

---

## Security & Hardening

- **Credential Isolation**: GitHub tokens are never read from environment variables to prevent accidental exposure in `/proc/<pid>/environ`, subshells, logs, or CI runner dumps. Authentication is strictly config-driven: tokens are retrieved on-demand from the hardware-backed [Locksmith](https://github.com/bonjoski/locksmith) CLI vault (`locksmith get <key> -n`), piped via `--token-stdin`, or resolved via `gh auth token`. No credentials or personal vault keys are ever persisted or committed to git.
- **SSRF Mitigation**: Custom HTTP dialer enforces RFC 1918, RFC 3927, and RFC 4291 network boundaries, protecting against server-side request forgery when fetching Go vanity meta tags.
- **Denial-of-Service Protection**: All external response bodies are bounded by `io.LimitReader` (2MB max) to eliminate memory exhaustion from malicious redirects or responses.
- **Atomic File Writing**: File writes use temporary files and atomic `os.Rename` with strict permission bits (`0600` / `0644`), preventing partial writes and symlink destination hijacking.

---

## Development

```bash
# Run unit and adversarial test suites
make test

# Run vulnerability scanner
make vulncheck

# Run linter
make lint

# Build binary
make build
```

---

## Verifying Releases & SLSA Provenance

All official releases generate cryptographic SLSA v1.0 build provenance.

Verify a downloaded release archive:
```bash
gh attestation verify dist/bomhound_Linux_x86_64.tar.gz --repo bonjoski/bomhound
```

Or verify offline using Soulcaster:
```bash
soulcaster verify --attestation bomhound.intoto.jsonl bin/bomhound
```

---

## License

This project is licensed under the Apache 2.0 License. See [LICENSE](LICENSE) for details.

---

## Policy Manifest (`PPMS v1`) & Delegated Validation (`EPVP v1`)

Inspect `bomhound`'s canonical JSON policy manifest ([`policy.manifest.json`](policy.manifest.json)) or validate policy blocks fail-closed over `stdin` (zero `argv` secret leakage, zero interactive prompts):

```bash
# Emit canonical PPMS v1 policy manifest JSON
bomhound policy manifest

# Validate an EPVP v1 policy envelope via stdin (exits 0 if valid, 1 if invalid)
echo '{"protocol_version":"1.0","tool":"bomhound","policy":{"require_copyright_notice":true,"strict_license_attribution":true}}' | bomhound policy validate --stdin
```

When `BONJOSKI_POLICY_BOMHOUND` is set in the environment, `bomhound` validates it fail-closed at startup (`<=64 KiB`, strict PPMS v1 schema, unknown-field and trailing-token rejection, redacted `UB-CLI-v2` errors on exit `10`) and enforces `disallowed_licenses`, `strict_license_attribution`, `require_copyright_notice`, and `max_redirect_hops` across enrichment paths (`resolve_vanity_domains` and `offline_license_cache` are advisory schema fields; `--help`, `version`, `doctor`, `policy manifest`, and `policy validate` remain exempt).
