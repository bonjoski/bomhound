# Claude Code Guidelines for `bomhound`


## Build & Test Commands
- **Build Binary:** `go build -o bin/bomhound ./cmd/bomhound`
- **Unit Tests:** `go test -v ./...`
- **Linter:** `golangci-lint run`
- **Enrich SBOM:** `./bin/bomhound enrich --offline --input <input.json> --output <output.json>`
- **Pre-Flight Check:** `./bin/bomhound doctor --json`

## Code Style & Architectural Invariants
- Unabridged copyright notice preservation (Apache 2.0 §4c / 17 U.S.C. § 1202).
- Standard CycloneDX `Component.Evidence.Copyright` schema fidelity via `cyclonedx-go`.
- Go vanity domain resolution (`k8s.io/*`, `golang.org/x/*`, etc.) with 3-hop redirect limits.
- Per-key content-addressed local caching in `~/.cache/bomhound/entries/` (SHA-512) to eliminate rate limits.
- Fail closed on malformed CycloneDX schemas, implicit ephemeral VEX signing keys, or legacy CNSA 2.0 downgrades.

## Commit Invariants
- Mandatory cryptographic signing with GPG key `7BB5B44244E586B0` (`git commit -S`).
- Present diff and test output for explicit user sign-off before committing.
