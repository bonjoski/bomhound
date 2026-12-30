package pqc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	kitfsconfine "github.com/bonjoski/kit/fsconfine"
	kitintegrity "github.com/bonjoski/kit/integrity"
	kitpqc "github.com/bonjoski/kit/pqc"
)

const (
	// AlgMLDSA87 identifies NIST FIPS 204 ML-DSA-87 (CNSA 2.0 Level 5).
	AlgMLDSA87 = kitpqc.AlgMLDSA87
	// AlgEd25519 identifies legacy classical Ed25519 (read-only verification during migration).
	AlgEd25519 = kitpqc.AlgEd25519

	// MLDSA87SeedSize is the exact 32-byte FIPS 204 seed length for ML-DSA-87.
	MLDSA87SeedSize = kitpqc.MLDSA87SeedSize
	// MLDSA87PublicKeySize is the exact 2,592-byte encoded public key length for ML-DSA-87.
	MLDSA87PublicKeySize = kitpqc.MLDSA87PublicKeySize
	// MLDSA87SignatureSize is the exact 4,627-byte signature length for ML-DSA-87.
	MLDSA87SignatureSize = kitpqc.MLDSA87SignatureSize

	// CNSA2StrictEnv enables exclusive CNSA 2.0 verification (rejecting legacy Ed25519 / SHA-256-only).
	CNSA2StrictEnv = "BOMHOUND_CNSA2_STRICT"

	maxKeyFileBytes = 64 << 10 // 64 KiB
)

var (
	// ErrInvalidMLDSA87Key indicates a malformed or non-ML-DSA-87 key.
	ErrInvalidMLDSA87Key = kitpqc.ErrInvalidMLDSA87Key
	// ErrInvalidSignature indicates cryptographic signature verification failed.
	ErrInvalidSignature = kitpqc.ErrInvalidSignature
	// ErrLegacyRejectedStrict indicates a legacy classical signature or digest was rejected under CNSA 2.0 strict mode.
	ErrLegacyRejectedStrict = kitpqc.ErrLegacyRejectedStrict
	// ErrInsecureKeyPerms indicates a private key file on disk has unsafe permissions (must be 0600).
	ErrInsecureKeyPerms = errors.New("pqc: private key file has insecure permissions (expected 0600)")
	// ErrFIPSModuleIncompatible indicates Go FIPS 140-3 module v1.0.0 cannot execute ML-DSA-87.
	ErrFIPSModuleIncompatible = kitpqc.ErrFIPSModuleIncompatible
	// ErrDigestMismatch indicates a cryptographic digest mismatch or invalid digest format.
	ErrDigestMismatch = errors.New("pqc: cryptographic digest mismatch")
	// ErrSymlinkViolation indicates a refused symlink or path traversal while accessing key or artifact material.
	ErrSymlinkViolation = errors.New("pqc: refusing symlink path")
)

// DualDigests holds paired CNSA 2.0 primary SHA-512 and external interop SHA-256 hex digests
// computed over the exact same byte stream.
type DualDigests = kitintegrity.DualDigest

// VerifyingKey represents a trusted public key strictly pinned to its cryptographic algorithm
// (ML-DSA-87 primary, or legacy Ed25519 for read-only verification during migration).
type VerifyingKey struct {
	MLDSA87 *mldsa.PublicKey
	Ed25519 ed25519.PublicKey
}

func (k VerifyingKey) toKit() kitpqc.VerifyingKey {
	return kitpqc.VerifyingKey{MLDSA87: k.MLDSA87, Ed25519: k.Ed25519}
}

// IsZero reports whether no public key is populated.
func (k VerifyingKey) IsZero() bool { return k.toKit().IsZero() }

// Validate ensures the key is populated, unambiguous, and matches exact parameter bounds.
func (k VerifyingKey) Validate() error { return k.toKit().Validate() }

// Algorithm returns AlgMLDSA87, AlgEd25519, or "" if empty/ambiguous.
func (k VerifyingKey) Algorithm() string { return k.toKit().Algorithm() }

// RawBytes returns the canonical public key byte encoding.
func (k VerifyingKey) RawBytes() []byte { return k.toKit().RawBytes() }

// KeyID returns a deterministic 128-bit lowercase hex SHA-512 fingerprint of the public key bytes.
func (k VerifyingKey) KeyID() string { return k.toKit().KeyID() }

// Verify verifies sig over msg strictly pinned to this key's algorithm.
// Legacy Ed25519 keys fail closed with ErrLegacyRejectedStrict when strict or BOMHOUND_CNSA2_STRICT is active.
func (k VerifyingKey) Verify(msg, sig []byte, strict bool) error {
	return k.toKit().Verify(msg, sig, strict || IsCNSA2Strict())
}

// VerifyingKeyFromMLDSA87 wraps a validated *mldsa.PublicKey in a VerifyingKey.
func VerifyingKeyFromMLDSA87(pub *mldsa.PublicKey) (VerifyingKey, error) {
	vk, err := kitpqc.VerifyingKeyFromMLDSA87(pub)
	if err != nil {
		return VerifyingKey{}, err
	}
	return VerifyingKey{MLDSA87: vk.MLDSA87}, nil
}

// IsCNSA2Strict reports whether CNSA 2.0 strict mode is enabled via BOMHOUND_CNSA2_STRICT.
func IsCNSA2Strict() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(CNSA2StrictEnv)))
	return v == "1" || v == "true" || v == "yes"
}

// CheckFIPS140Compat verifies that if Go FIPS 140-3 mode is active, the underlying
// cryptographic module supports crypto/mldsa (>= v1.26.0, not v1.0.0).
func CheckFIPS140Compat() error { return kitpqc.CheckFIPS140Compat() }

// GenerateMLDSA87 generates a fresh FIPS 204 ML-DSA-87 keypair using Go 1.27 stdlib.
func GenerateMLDSA87() (*mldsa.PrivateKey, error) { return kitpqc.GenerateMLDSA87() }

// NewMLDSA87PrivateKeyFromSeed reconstructs an ML-DSA-87 private key from a 32-byte seed,
// clearing the temporary seed buffer immediately after instantiation.
func NewMLDSA87PrivateKeyFromSeed(seed []byte) (*mldsa.PrivateKey, error) {
	return kitpqc.NewMLDSA87PrivateKeyFromSeed(seed)
}

// ParseMLDSA87PublicKeyBytes validates exact 2,592-byte ML-DSA-87 public key bytes.
func ParseMLDSA87PublicKeyBytes(raw []byte) (*mldsa.PublicKey, error) {
	return kitpqc.ParseMLDSA87PublicKeyBytes(raw)
}

// SignMLDSA87 signs msg using a validated ML-DSA-87 private key.
func SignMLDSA87(priv *mldsa.PrivateKey, msg []byte) ([]byte, error) {
	return kitpqc.SignMLDSA87(priv, msg)
}

// EncodeMLDSA87PublicKeyPEM encodes an ML-DSA-87 public key into PKIX PEM format.
func EncodeMLDSA87PublicKeyPEM(pub *mldsa.PublicKey) ([]byte, error) {
	return kitpqc.EncodeMLDSA87PublicKeyPEM(pub)
}

// EncodeVerifyingKeyPEM encodes a VerifyingKey (ML-DSA-87 or legacy Ed25519) into PKIX PEM format.
func EncodeVerifyingKeyPEM(k VerifyingKey) ([]byte, error) {
	if err := k.Validate(); err != nil {
		return nil, err
	}
	if k.MLDSA87 != nil {
		return EncodeMLDSA87PublicKeyPEM(k.MLDSA87)
	}
	der, err := x509.MarshalPKIXPublicKey(k.Ed25519)
	if err != nil {
		return nil, fmt.Errorf("marshal PKIX Ed25519 public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// EncodeMLDSA87PrivateKeyPEM encodes an ML-DSA-87 private key into PKCS#8 PEM format.
func EncodeMLDSA87PrivateKeyPEM(priv *mldsa.PrivateKey) ([]byte, error) {
	return kitpqc.EncodeMLDSA87PrivateKeyPEM(priv)
}

// ParseMLDSA87PrivateKeyFile loads an ML-DSA-87 private key strictly from a regular non-symlink
// file on disk (enforcing 0600 permissions on non-Windows).
func ParseMLDSA87PrivateKeyFile(path string) (*mldsa.PrivateKey, error) {
	raw, err := readKeyFileStrict(path, true)
	if err != nil {
		return nil, err
	}
	return ParseMLDSA87PrivateKeyInline(raw)
}

// ParseMLDSA87PrivateKey loads an ML-DSA-87 private key from a file path (enforcing non-symlink
// and 0600 permissions on non-Windows), PKCS#8 PEM block, or 32-byte hex/base64 seed.
func ParseMLDSA87PrivateKey(input string) (*mldsa.PrivateKey, error) {
	raw, err := resolveKeyMaterial(input, true)
	if err != nil {
		return nil, err
	}
	return ParseMLDSA87PrivateKeyInline(raw)
}

// ParseMLDSA87PrivateKeyInline parses an ML-DSA-87 private key strictly from inline PEM, hex, or
// padded 44-char base64 seed material without touching the local filesystem.
func ParseMLDSA87PrivateKeyInline(raw string) (*mldsa.PrivateKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty key material")
	}

	if strings.Contains(raw, "-----BEGIN") {
		priv, pemErr := kitpqc.ParseMLDSA87PrivateKeyPEM([]byte(raw))
		if pemErr == nil {
			return priv, nil
		}
		block, rest := pem.Decode([]byte(raw))
		if block != nil {
			defer clear(block.Bytes)
			if len(bytes.TrimSpace(rest)) == 0 && block.Type != "ML-DSA-87 SEED" && block.Type != "ML-DSA-87 PRIVATE KEY" {
				if parsed, pErr := x509.ParsePKCS8PrivateKey(block.Bytes); pErr == nil {
					if edKey, isEd := parsed.(ed25519.PrivateKey); isEd {
						clear(edKey)
						return nil, fmt.Errorf("%w: Ed25519 signing keys are deprecated under CNSA 2.0; generate or provide an ML-DSA-87 private key", ErrLegacyRejectedStrict)
					}
				}
			}
		}
		return nil, pemErr
	}

	decoded, err := decodePrivateSeedEncoding(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: decode ML-DSA-87 seed: %v", ErrInvalidMLDSA87Key, err)
	}
	defer clear(decoded)

	return NewMLDSA87PrivateKeyFromSeed(decoded)
}

// ParseVerifyingKeyFile loads a public verifying key strictly from a regular non-symlink file on disk.
func ParseVerifyingKeyFile(path string) (VerifyingKey, error) {
	raw, err := readKeyFileStrict(path, false)
	if err != nil {
		return VerifyingKey{}, err
	}
	return ParseVerifyingKeyInline(raw)
}

// ParseVerifyingKey loads a public verifying key (ML-DSA-87 preferred, or legacy Ed25519 for read-only
// transition verification) from a file path, PKIX PEM block, hex string, or base64 string.
func ParseVerifyingKey(input string) (VerifyingKey, error) {
	raw, err := resolveKeyMaterial(input, false)
	if err != nil {
		return VerifyingKey{}, err
	}
	return ParseVerifyingKeyInline(raw)
}

// ParseVerifyingKeyInline parses a public verifying key strictly from inline PEM, hex, or base64
// material without touching the local filesystem.
func ParseVerifyingKeyInline(raw string) (VerifyingKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return VerifyingKey{}, errors.New("empty key material")
	}

	if strings.Contains(raw, "-----BEGIN") {
		vk, err := kitpqc.ParseVerifyingKeyPEM([]byte(raw))
		if err != nil {
			return VerifyingKey{}, err
		}
		return VerifyingKey{MLDSA87: vk.MLDSA87, Ed25519: vk.Ed25519}, nil
	}

	decoded, err := decodeHexOrBase64(raw)
	if err != nil {
		return VerifyingKey{}, fmt.Errorf("decode public key: %w", err)
	}
	switch len(decoded) {
	case MLDSA87PublicKeySize:
		pub, err := ParseMLDSA87PublicKeyBytes(decoded)
		if err != nil {
			return VerifyingKey{}, err
		}
		return VerifyingKey{MLDSA87: pub}, nil
	case ed25519.PublicKeySize:
		return VerifyingKey{Ed25519: ed25519.PublicKey(decoded)}, nil
	default:
		return VerifyingKey{}, fmt.Errorf("%w: unexpected public key length %d (expected %d-byte ML-DSA-87 or %d-byte legacy Ed25519)",
			ErrInvalidSignature, len(decoded), MLDSA87PublicKeySize, ed25519.PublicKeySize)
	}
}

// SHA512Hex computes the lowercase 128-character hex SHA-512 digest of data.
func SHA512Hex(data []byte) string {
	return kitintegrity.HashBytes(data).SHA512
}

// DualBytesDigests computes both primary SHA-512 and external interop SHA-256 digests of data.
func DualBytesDigests(data []byte) DualDigests {
	return kitintegrity.HashBytes(data)
}

// HashReaderDual streams r up to kit/integrity.DefaultMaxHashBytes (1 GiB) and computes
// paired SHA-512 and SHA-256 hex digests.
func HashReaderDual(r io.Reader) (DualDigests, error) {
	d, _, err := kitintegrity.HashReader(r, 0)
	return d, err
}

// HashFileDual computes paired SHA-512 and SHA-256 hex digests of a regular non-symlink file
// opened via os.OpenRoot with f.Stat/os.SameFile TOCTOU verification.
func HashFileDual(path string) (DualDigests, error) {
	if strings.TrimSpace(path) == "" {
		return DualDigests{}, errors.New("artifact path cannot be empty")
	}
	d, _, err := kitintegrity.HashFile(path, 0)
	if err != nil {
		return DualDigests{}, mapFSConfineErr(err)
	}
	return d, nil
}

// VerifyDigestSet performs fail-closed multi-digest AND verification against expected.
func VerifyDigestSet(digests map[string]string, expected DualDigests, strict bool) error {
	err := kitintegrity.VerifyDigestSet(digests, expected, strict || IsCNSA2Strict())
	if err == nil {
		return nil
	}
	if errors.Is(err, kitintegrity.ErrSHA512Required) {
		return fmt.Errorf("%w: %w", ErrLegacyRejectedStrict, err)
	}
	if errors.Is(err, kitintegrity.ErrDigestMismatch) {
		return fmt.Errorf("%w: %w", ErrDigestMismatch, err)
	}
	return err
}

// ValidateDigestSetFormat verifies that digests contains at least one recognized digest
// ("sha512" or "sha256") and that every present sha512/sha256 entry is well-formed hex
// without conflicting duplicate case keys.
func ValidateDigestSetFormat(digests map[string]string) error {
	if len(digests) == 0 {
		return fmt.Errorf("%w: empty digest set", ErrDigestMismatch)
	}
	var (
		seen512 bool
		seen256 bool
		val512  string
		val256  string
	)
	for k, v := range digests {
		alg := strings.ToLower(strings.TrimSpace(k))
		val := strings.ToLower(strings.TrimSpace(v))
		switch alg {
		case "sha512":
			if seen512 && val512 != val {
				return fmt.Errorf("%w: conflicting duplicate sha512 entries", ErrDigestMismatch)
			}
			seen512 = true
			val512 = val
			if !IsValidSHA512Hex(val) {
				return fmt.Errorf("%w: invalid sha512 digest format", ErrDigestMismatch)
			}
		case "sha256":
			if seen256 && val256 != val {
				return fmt.Errorf("%w: conflicting duplicate sha256 entries", ErrDigestMismatch)
			}
			seen256 = true
			val256 = val
			if !IsValidSHA256Hex(val) {
				return fmt.Errorf("%w: invalid sha256 digest format", ErrDigestMismatch)
			}
		}
	}
	if !seen512 && !seen256 {
		return fmt.Errorf("%w: missing sha512 or sha256 digest", ErrDigestMismatch)
	}
	return nil
}

// MatchesAnyDigest reports whether digests contains a well-formed sha512 or sha256 entry
// that constant-time matches expected.
func MatchesAnyDigest(digests map[string]string, expected DualDigests) bool {
	exp512 := strings.ToLower(strings.TrimSpace(expected.SHA512))
	exp256 := strings.ToLower(strings.TrimSpace(expected.SHA256))
	for k, v := range digests {
		alg := strings.ToLower(strings.TrimSpace(k))
		val := strings.ToLower(strings.TrimSpace(v))
		if alg == "sha512" && exp512 != "" && IsValidSHA512Hex(val) && subtle.ConstantTimeCompare([]byte(val), []byte(exp512)) == 1 {
			return true
		}
		if alg == "sha256" && exp256 != "" && IsValidSHA256Hex(val) && subtle.ConstantTimeCompare([]byte(val), []byte(exp256)) == 1 {
			return true
		}
	}
	return false
}

// IsValidSHA512Hex reports whether s is a valid 128-character lowercase hexadecimal digest.
func IsValidSHA512Hex(s string) bool { return kitintegrity.IsValidSHA512Hex(s) }

// IsValidSHA256Hex reports whether s is a valid 64-character lowercase hexadecimal digest.
func IsValidSHA256Hex(s string) bool { return kitintegrity.IsValidSHA256Hex(s) }

func mapFSConfineErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, kitfsconfine.ErrSymlink) || errors.Is(err, kitfsconfine.ErrFileReplaced) || isSymlinkOpenErr(err) {
		return fmt.Errorf("%w: %w", ErrSymlinkViolation, err)
	}
	if errors.Is(err, kitfsconfine.ErrPermTooOpen) {
		return fmt.Errorf("%w: %w", ErrInsecureKeyPerms, err)
	}
	return err
}

func isSymlinkOpenErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "too many levels of symbolic links") ||
		strings.Contains(msg, "eloop") ||
		strings.Contains(msg, "symlink") ||
		strings.Contains(msg, "escapes from parent")
}

func readKeyFileStrict(path string, requirePrivatePerms bool) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", errors.New("empty key file path")
	}
	if strings.ContainsAny(trimmed, "\n\r\x00") {
		return "", fmt.Errorf("invalid key file path %q", trimmed)
	}
	var validateFI func(os.FileInfo) error
	if requirePrivatePerms {
		validateFI = func(fi os.FileInfo) error {
			return kitfsconfine.CheckPermStrict(fi, 0o600)
		}
	}
	buf, err := kitfsconfine.ReadConfinedRegularFileWithCheck(trimmed, maxKeyFileBytes, validateFI)
	if err != nil {
		return "", mapFSConfineErr(err)
	}
	if requirePrivatePerms {
		defer clear(buf)
	}
	return strings.TrimSpace(string(buf)), nil
}

func looksLikeExplicitFilePath(s string) bool {
	if strings.Contains(s, "-----BEGIN") {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, "~/") || strings.Contains(s, `\`) {
		return true
	}
	if len(s) >= 2 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' {
		return true
	}
	lower := strings.ToLower(s)
	for _, ext := range []string{".pem", ".key", ".pub", ".seed", ".der", ".txt"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func isValidInlineKeyMaterial(s string, requirePrivatePerms bool) bool {
	if strings.Contains(s, "-----BEGIN") {
		return true
	}
	if requirePrivatePerms {
		b, err := decodePrivateSeedEncoding(s)
		if err != nil {
			return false
		}
		defer clear(b)
		return len(b) == MLDSA87SeedSize
	}
	b, err := decodeHexOrBase64(s)
	if err != nil {
		return false
	}
	return len(b) == MLDSA87PublicKeySize || len(b) == ed25519.PublicKeySize
}

func resolveKeyMaterial(input string, requirePrivatePerms bool) (string, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return "", errors.New("empty key material")
	}
	if !strings.Contains(trimmed, "\n") {
		if info, err := os.Lstat(trimmed); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("%w: refusing to load key material from symlink %q", ErrSymlinkViolation, trimmed)
			}
			if info.IsDir() {
				return "", fmt.Errorf("key path is a directory")
			}
			return readKeyFileStrict(trimmed, requirePrivatePerms)
		} else {
			if isValidInlineKeyMaterial(trimmed, requirePrivatePerms) {
				return trimmed, nil
			}
			if looksLikeExplicitFilePath(trimmed) {
				if requirePrivatePerms {
					if errors.Is(err, os.ErrNotExist) {
						return "", fmt.Errorf("private key file not found: %w", os.ErrNotExist)
					}
					return "", errors.New("failed to access private key file")
				}
				return "", fmt.Errorf("stat key file %q: %w", trimmed, err)
			}
			if requirePrivatePerms {
				return "", fmt.Errorf("%w: invalid private key material or missing key file", ErrInvalidMLDSA87Key)
			}
		}
	}
	return trimmed, nil
}

func decodePrivateSeedEncoding(s string) ([]byte, error) {
	if len(s) == MLDSA87SeedSize*2 {
		if b, err := hex.DecodeString(s); err == nil {
			return b, nil
		}
	}
	if len(s) == 44 && strings.HasSuffix(s, "=") {
		if b, err := base64.StdEncoding.Strict().DecodeString(s); err == nil && len(b) == MLDSA87SeedSize {
			return b, nil
		}
		if b, err := base64.URLEncoding.Strict().DecodeString(s); err == nil && len(b) == MLDSA87SeedSize {
			return b, nil
		}
	}
	return nil, errors.New("expected 64-char hex or padded 44-char base64 32-byte seed")
}

func decodeHexOrBase64(s string) ([]byte, error) {
	if b, err := hex.DecodeString(s); err == nil {
		return b, nil
	}
	return DecodeBase64Flexible(s)
}

// DecodeBase64Flexible decodes strict standard, raw standard, URL, or raw URL base64 strings.
func DecodeBase64Flexible(s string) ([]byte, error) {
	return kitpqc.DecodeBase64Flexible(s)
}
