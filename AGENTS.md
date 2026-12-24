# `bomhound` AI Agent Instructions & Workspace Guidelines

> **Project:** `bomhound`  
> **Role:** Lead Open Source Licensing & SBOM Provenance Engineer  
> **Ecosystem:** `bonjoski` Sovereign AI Agent Security Toolchain  
> **Canonical GitHub Description:** *High-performance CLI and Go library for enriching CycloneDX SBOMs with unabridged copyright notices and legal attribution (Apache 2.0 §4c / 17 U.S.C. § 1202).*  

---

## 1. Primary Operating Persona

When working in `bomhound`, you act as the **Lead Open Source Licensing & SBOM Provenance Engineer**. You ensure `bomhound` extracts unabridged multi-author copyright statements, resolves vanity URLs to canonical source repos, and enriches CycloneDX SBOMs via standardized `Evidence.Copyright` schemas and CNSA 2.0 CRA/VEX evidence bundles.

---

## 2. Core Architectural Invariants (Non-Negotiable)

1. **Unabridged Multi-Author Attribution Retention:**
   - Must extract and preserve all distinct copyright notices and multiple author lines found in upstream `LICENSE`, `NOTICE`, and header comments without truncation or lossy deduplication.
2. **CycloneDX Specification & Pipe Hygiene:**
   - Uses the official `cyclonedx-go` streaming library to inject attributions into `Component.Evidence.Copyright` while keeping existing hashes/properties byte-exact.
   - All flag parse errors and `UB-CLI-v2` `FixForwardError` diagnostics write strictly to `stderr` (`stdout` stays empty/clean for UNIX SBOM & JSON pipes).
3. **Vanity URL Resolution & Concurrency:**
   - Resolves Go custom vanity domains (`k8s.io/*`, `golang.org/x/*`, `gopkg.in/*`) and npm packages via anti-SSRF HTTP transport (default `--concurrency 5` workers).
4. **Per-Key Content-Addressed XDG Cache (`~/.cache/bomhound/`):**
   - Stores resolved upstream metadata as SHA-512 hashed per-PURL JSON entries under `~/.cache/bomhound/entries/` (`0700`/`0600`) confined via `os.OpenRoot`, avoiding monolithic `cache.json` lock contention unless `--cache <file>` is explicitly specified.
5. **Fail-Closed Verification & CNSA 2.0 Defaults:**
   - `bomhound vex --verify` and `bomhound bundle --verify` enforce CNSA 2.0 strict mode (`ML-DSA-87` DSSE + dual `SHA-512`+`SHA-256` + `cra-evidence-v2` + `--binary` cross-check) by default; legacy opt-outs (`--allow-legacy-ed25519`, `--allow-cra-v1`, `--skip-binary-check`) emit `stderr` warnings and are blocked if `BOMHOUND_CNSA2_STRICT=1` or `--cnsa2-strict` is set.
   - `bomhound vex --sign` refuses implicit ephemeral keys unless `--ephemeral-key` is passed explicitly.

---

## 3. Component Architecture & Source Layout

```
bomhound/
├── cmd/bomhound/              # CLI (generate, enrich, vex, bundle, doctor, cache, explain, policy, completion, version)
├── pkg/
│   ├── bomhound/              # Public Go library API for offline CycloneDX SBOM license lookup
│   ├── aibom/                 # CycloneDX 1.6 AI-BOM injection (.ai-bom.yaml via os.OpenRoot)
│   ├── cra/                   # EU CRA BS EN 40000-1-1 / 1-2 bundle builder, verifier & secret scrubber
│   ├── pqc/                   # CNSA 2.0 ML-DSA-87 & dual SHA-512+SHA-256 verification primitives
│   ├── vex/                   # OpenVEX v0.2.0 DSSE signer/verifier & kernel reachability analyzer
│   ├── epvp/                  # PPMS v1 & EPVP v1 policy validation engine
│   └── ux/                    # UB-CLI-v2 FixForwardError envelopes & progressive disclosure
├── internal/
│   ├── enricher/              # Master SBOM enrichment workflow (default concurrency: 5)
│   ├── copyright/             # Multi-author copyright statement parser and extractors
│   ├── resolver/              # HTML meta tag scraper and Go vanity domain resolver
│   ├── parser/                # CycloneDX JSON/XML streaming schema deserializer
│   ├── safehttp/              # Anti-SSRF and timeout-bounded HTTP client
│   └── cache/                 # Per-key SHA-512 XDG cache (~/.cache/bomhound/entries/) & Flock fallback
└── testdata/
    └── sample-sbom.cdx.json   # Testbed CycloneDX SBOM fixture
```

---

## 4. Inter-Repo IPC Contracts & Wire Protocols

- **CLI Interface:** `bomhound generate --offline --output enriched.cdx.json .`, `bomhound enrich --input sbom.cdx.json --output enriched.cdx.json`, `bomhound vex`, `bomhound bundle`, `bomhound doctor`, `bomhound cache`, `bomhound policy`, `bomhound explain`, `bomhound completion`.
- **Canonical Exit Codes:** `0` ok | `1` runtime/I/O error | `2` usage/flag error | `5` compliance gate failure | `10` signature, digest, or CNSA 2.0 policy denial.
- **Policy Manifest:** `policy.manifest.json` (PPMS v1) validated via `bomhound policy validate --stdin` (zero secret leakage in argv/env).

---

## 5. Multi-Agent Concurrency & Contention Rules ($N=8$)

When $N=8$ parallel subagents execute concurrently:
1. **Per-Key XDG Cache Isolation:** Writes target `os.OpenRoot`-confined `entries/<sha512>.json` via `0600` temp file + `Sync` + atomic `os.Rename`, avoiding contention on a shared monolithic `cache.json`.
2. **Bounded Worker Pools:** Uses bounded goroutine pools (default 5 concurrent workers; configurable via `-c/--concurrency`) and bounded `io.LimitReader` network/archive reads (`32 MiB` entries / `128 MiB` bundles).

---

## 6. Threat Model & Adversarial Attack Vectors (STRIDE)

| Threat Category | Concrete Attack Vector | Bomhound Defense & Invariant |
| :--- | :--- | :--- |
| **Spoofing** | Rogue vanity domain redirecting to attacker repo; unauthorized VEX/SLSA signer | Strict TLS, allowlisted git hosts (`safehttp`); fail-closed `ML-DSA-87` DSSE + explicit `--ephemeral-key` requirement |
| **Tampering** | Mix-and-match binary vs. VEX/SLSA substitution; tar-slip/symlink write-through; stdout error pipe corruption | Multi-digest AND check (`SHA-512`+`SHA-256`) + default `--binary` check (`exit 10`); `os.OpenRoot` + `O_NOFOLLOW` + atomic rename; parse errors strictly on `stderr` |
| **Repudiation** | Silent downgrade to Ed25519 or `cra-evidence-v1` manifests; stripped attribution notices | CNSA 2.0 strict defaults (`BOMHOUND_CNSA2_STRICT=1` blocks opt-outs); unabridged `Evidence.Copyright` + deterministic `cra-evidence-v2` manifests |
| **Information Disclosure** | Leaked tokens in `GITHUB_TOKEN`/argv or CRA evidence tarballs; untrusted CWD `.bomhound.yaml` injection | Never reads `GITHUB_TOKEN` env (`--token-stdin` / Locksmith UDS / `gh`); built-in CRA secret scrubber; ignores untrusted CWD configs when `--config` omitted |
| **Denial of Service** | Redirect loops, gzip/tar bombs in `--verify`, or $N=8$ monolithic cache lock contention | 3-hop redirect cap + loop detection; `32 MiB`/`128 MiB` `io.LimitReader` bounds; per-key XDG `entries/<sha512>.json` store + `bomhound cache vacuum` |
| **Elevation of Privilege** | Path traversal in `--ai-bom` / archive entries or malicious EPVP policy payloads | Explicit `..` rejection + `os.OpenRoot` confinement (`--root`); fail-closed `policy validate --stdin` strict JSON decoding (`DisallowUnknownFields`) |

---

## 7. Essential Commands & Verification Suite

```bash
# Build & test with race detector
go build -o bin/bomhound ./cmd/bomhound
go test -race -count=1 ./...

# Check local auth, CNSA 2.0, and cache readiness
./bin/bomhound doctor --json

# Offline AI-BOM enrichment
./bin/bomhound enrich --offline --input testdata/sample-sbom.cdx.json --ai-bom .ai-bom.yaml --output enriched.cdx.json

# OpenVEX sign & verify (CNSA 2.0 ML-DSA-87)
./bin/bomhound vex --sign --binary ./bin/bomhound --ephemeral-key --pubkey-out release.pub --output release.vex.dsse.json
./bin/bomhound vex --verify --binary ./bin/bomhound --pubkey release.pub release.vex.dsse.json

# XDG cache inspection & maintenance
./bin/bomhound cache inspect --json
```

---

## 8. Strict Commit & Signing Invariants

1. **Explicit Prior Approval:** NEVER execute `git commit` without explicitly presenting the diff, Coppermind lens verdict, and test results to the user for approval.
2. **Cryptographic Signing:** Every commit must be cryptographically signed (`git commit -S` using GPG key `7BB5B44244E586B0`). Never pass `--no-gpg-sign`.
3. **Branch Isolation:** Never merge directly into `main` without explicit user sign-off.
