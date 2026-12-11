package pqc

import (
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// AlgMLDSA87 identifies NIST FIPS 204 ML-DSA-87 (CNSA 2.0 Level 5).
	AlgMLDSA87 = "ML-DSA-87"
	// AlgEd25519 identifies legacy classical Ed25519 (read-only verification during migration).
	AlgEd25519 = "Ed25519"

	// MLDSA87SeedSize is the exact 32-byte FIPS 204 seed length for ML-DSA-87.
	MLDSA87SeedSize = mldsa.PrivateKeySize
	// MLDSA87PublicKeySize is the exact 2,592-byte encoded public key length for ML-DSA-87.
	MLDSA87PublicKeySize = 2592
	// MLDSA87SignatureSize is the exact 4,627-byte signature length for ML-DSA-87.
	MLDSA87SignatureSize = 4627

	// CNSA2StrictEnv enables exclusive CNSA 2.0 verification (rejecting legacy Ed25519 / SHA-256-only).
	CNSA2StrictEnv = "BOMHOUND_CNSA2_STRICT"

	maxKeyFileBytes = 64 << 10 // 64 KiB
)

var (
	// ErrInvalidMLDSA87Key indicates a malformed or non-ML-DSA-87 key.
	ErrInvalidMLDSA87Key = errors.New("pqc: invalid ML-DSA-87 key")
	// ErrInvalidSignature indicates cryptographic signature verification failed.
	ErrInvalidSignature = errors.New("pqc: signature verification failed")
	// ErrLegacyRejectedStrict indicates a legacy classical signature or digest was rejected under CNSA 2.0 strict mode.
	ErrLegacyRejectedStrict = errors.New("pqc: legacy classical algorithm rejected in CNSA 2.0 strict mode")
	// ErrInsecureKeyPerms indicates a private key file on disk has unsafe permissions (must be 0600).
	ErrInsecureKeyPerms = errors.New("pqc: private key file has insecure permissions (expected 0600)")
	// ErrFIPSModuleIncompatible indicates Go FIPS 140-3 module v1.0.0 cannot execute ML-DSA-87.
	ErrFIPSModuleIncompatible = errors.New("pqc: Go FIPS 140-3 module v1.0.0 does not support crypto/mldsa (requires >= v1.26.0)")
	// ErrDigestMismatch indicates a cryptographic digest mismatch or invalid digest format.
	ErrDigestMismatch = errors.New("pqc: cryptographic digest mismatch")
	// ErrSymlinkViolation indicates a refused symlink or path traversal while accessing key or artifact material.
	ErrSymlinkViolation = errors.New("pqc: refusing symlink path")
)

// DualDigests holds paired CNSA 2.0 primary SHA-512 and external interop SHA-256 hex digests
// computed over the exact same byte stream.
type DualDigests struct {
	SHA512 string
	SHA256 string
}

// VerifyingKey represents a trusted public key strictly pinned to its cryptographic algorithm
// (ML-DSA-87 primary, or legacy Ed25519 for read-only verification during migration).
type VerifyingKey struct {
	MLDSA87 *mldsa.PublicKey
	Ed25519 ed25519.PublicKey
}

// IsZero reports whether no public key is populated.
func (k VerifyingKey) IsZero() bool {
	return k.MLDSA87 == nil && len(k.Ed25519) == 0
}

// Validate ensures the key is populated, unambiguous, and matches exact parameter bounds.
func (k VerifyingKey) Validate() error {
	hasMLDSA := k.MLDSA87 != nil
	hasEd := len(k.Ed25519) > 0
	if !hasMLDSA && !hasEd {
		return fmt.Errorf("%w: empty verifying key", ErrInvalidSignature)
	}
	if hasMLDSA && hasEd {
		return fmt.Errorf("%w: ambiguous verifying key contains both ML-DSA-87 and Ed25519", ErrInvalidSignature)
	}
	if hasMLDSA {
		if k.MLDSA87.Parameters() != mldsa.MLDSA87() {
			return fmt.Errorf("%w: public key parameter set is not ML-DSA-87", ErrInvalidMLDSA87Key)
		}
		return nil
	}
	if len(k.Ed25519) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid Ed25519 public key length %d", ErrInvalidSignature, len(k.Ed25519))
	}
	return nil
}

// Algorithm returns AlgMLDSA87, AlgEd25519, or "" if empty/ambiguous.
func (k VerifyingKey) Algorithm() string {
	if err := k.Validate(); err != nil {
		return ""
	}
	if k.MLDSA87 != nil {
		return AlgMLDSA87
	}
	return AlgEd25519
}

// RawBytes returns the canonical public key byte encoding.
func (k VerifyingKey) RawBytes() []byte {
	if err := k.Validate(); err != nil {
		return nil
	}
	if k.MLDSA87 != nil {
		return k.MLDSA87.Bytes()
	}
	out := make([]byte, ed25519.PublicKeySize)
	copy(out, k.Ed25519)
	return out
}

// KeyID returns a deterministic 128-bit lowercase hex SHA-512 fingerprint of the public key bytes.
func (k VerifyingKey) KeyID() string {
	raw := k.RawBytes()
	if len(raw) == 0 {
		return ""
	}
	sum := sha512.Sum512(raw)
	return hex.EncodeToString(sum[:16])
}

// Verify verifies sig over msg strictly pinned to this key's algorithm.
// Legacy Ed25519 keys fail closed with ErrLegacyRejectedStrict when strict or BOMHOUND_CNSA2_STRICT is active.
func (k VerifyingKey) Verify(msg, sig []byte, strict bool) error {
	if err := k.Validate(); err != nil {
		return err
	}
	if k.MLDSA87 != nil {
		if err := CheckFIPS140Compat(); err != nil {
			return err
		}
		pub := k.MLDSA87
		if pub.Parameters() != mldsa.MLDSA87() {
			return fmt.Errorf("%w: public key parameter set is not ML-DSA-87", ErrInvalidMLDSA87Key)
		}
		if len(sig) != MLDSA87SignatureSize {
			return fmt.Errorf("%w: invalid ML-DSA-87 signature length %d (want %d)", ErrInvalidSignature, len(sig), MLDSA87SignatureSize)
		}
		if err := mldsa.Verify(pub, msg, sig, nil); err != nil {
			return ErrInvalidSignature
		}
		return nil
	}

	if strict || IsCNSA2Strict() {
		return fmt.Errorf("%w: Ed25519 verification blocked; re-sign with ML-DSA-87", ErrLegacyRejectedStrict)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid Ed25519 signature length %d (want %d)", ErrInvalidSignature, len(sig), ed25519.SignatureSize)
	}
	// cbom:ignore-non-crypto reason="read-only legacy Ed25519 verification during CNSA 2.0 dual-verify transition"
	if !ed25519.Verify(k.Ed25519, msg, sig) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyingKeyFromMLDSA87 wraps a validated *mldsa.PublicKey in a VerifyingKey.
func VerifyingKeyFromMLDSA87(pub *mldsa.PublicKey) (VerifyingKey, error) {
	if pub == nil {
		return VerifyingKey{}, fmt.Errorf("%w: nil ML-DSA-87 public key", ErrInvalidMLDSA87Key)
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return VerifyingKey{}, fmt.Errorf("%w: parameter set is not ML-DSA-87", ErrInvalidMLDSA87Key)
	}
	return VerifyingKey{MLDSA87: pub}, nil
}

// IsCNSA2Strict reports whether CNSA 2.0 strict mode is enabled via BOMHOUND_CNSA2_STRICT.
func IsCNSA2Strict() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(CNSA2StrictEnv)))
	return v == "1" || v == "true" || v == "yes"
}

// CheckFIPS140Compat verifies that if Go FIPS 140-3 mode is active, the underlying
// cryptographic module supports crypto/mldsa (>= v1.26.0, not v1.0.0).
func CheckFIPS140Compat() error {
	if !fips140.Enabled() && !fips140.Enforced() {
		return nil
	}
	ver := strings.TrimSpace(fips140.Version())
	if ver == "v1.0.0" {
		return fmt.Errorf("%w: active module=%s", ErrFIPSModuleIncompatible, ver)
	}
	return nil
}

// GenerateMLDSA87 generates a fresh FIPS 204 ML-DSA-87 keypair using Go 1.27 stdlib.
func GenerateMLDSA87() (*mldsa.PrivateKey, error) {
	if err := CheckFIPS140Compat(); err != nil {
		return nil, err
	}
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("generate ML-DSA-87 key: %w", err)
	}
	return priv, nil
}

// NewMLDSA87PrivateKeyFromSeed reconstructs an ML-DSA-87 private key from a 32-byte seed,
// clearing the temporary seed buffer immediately after instantiation.
func NewMLDSA87PrivateKeyFromSeed(seed []byte) (*mldsa.PrivateKey, error) {
	if err := CheckFIPS140Compat(); err != nil {
		return nil, err
	}
	if len(seed) != MLDSA87SeedSize {
		return nil, fmt.Errorf("%w: expected %d-byte seed, got %d", ErrInvalidMLDSA87Key, MLDSA87SeedSize, len(seed))
	}
	var buf [MLDSA87SeedSize]byte
	copy(buf[:], seed)
	defer clear(buf[:])

	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), buf[:])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidMLDSA87Key, err)
	}
	return priv, nil
}

// ParseMLDSA87PublicKeyBytes validates exact 2,592-byte ML-DSA-87 public key bytes.
func ParseMLDSA87PublicKeyBytes(raw []byte) (*mldsa.PublicKey, error) {
	if len(raw) != MLDSA87PublicKeySize {
		return nil, fmt.Errorf("%w: expected %d-byte public key, got %d", ErrInvalidMLDSA87Key, MLDSA87PublicKeySize, len(raw))
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidMLDSA87Key, err)
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%w: parameter set is not ML-DSA-87", ErrInvalidMLDSA87Key)
	}
	return pub, nil
}

// SignMLDSA87 signs msg using a validated ML-DSA-87 private key.
func SignMLDSA87(priv *mldsa.PrivateKey, msg []byte) ([]byte, error) {
	if err := CheckFIPS140Compat(); err != nil {
		return nil, err
	}
	if priv == nil {
		return nil, fmt.Errorf("%w: private key is nil", ErrInvalidMLDSA87Key)
	}
	if priv.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%w: private key parameter set is not ML-DSA-87", ErrInvalidMLDSA87Key)
	}
	sig, err := priv.Sign(nil, msg, nil)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-87 sign: %w", err)
	}
	if len(sig) != MLDSA87SignatureSize {
		return nil, fmt.Errorf("ML-DSA-87 sign produced unexpected length %d", len(sig))
	}
	return sig, nil
}

// EncodeMLDSA87PublicKeyPEM encodes an ML-DSA-87 public key into PKIX PEM format.
func EncodeMLDSA87PublicKeyPEM(pub *mldsa.PublicKey) ([]byte, error) {
	if pub == nil {
		return nil, fmt.Errorf("%w: nil ML-DSA-87 public key", ErrInvalidMLDSA87Key)
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%w: public key parameter set is not ML-DSA-87", ErrInvalidMLDSA87Key)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal PKIX ML-DSA-87 public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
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
	if priv == nil {
		return nil, fmt.Errorf("%w: nil ML-DSA-87 private key", ErrInvalidMLDSA87Key)
	}
	if priv.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%w: private key parameter set is not ML-DSA-87", ErrInvalidMLDSA87Key)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal PKCS#8 ML-DSA-87 private key: %w", err)
	}
	defer clear(der)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseMLDSA87PrivateKeyFile loads an ML-DSA-87 private key strictly from a regular non-symlink
// file on disk (enforcing 0600 permissions on non-Windows). Unlike ParseMLDSA87PrivateKey, a
// missing file path fails closed with an I/O error instead of being decoded as an inline seed.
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
// base64 material without ever touching the filesystem.
func ParseMLDSA87PrivateKeyInline(raw string) (*mldsa.PrivateKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty key material")
	}

	if strings.Contains(raw, "-----BEGIN") {
		block, _ := pem.Decode([]byte(raw))
		if block == nil {
			return nil, fmt.Errorf("%w: invalid PEM block for ML-DSA-87 private key", ErrInvalidMLDSA87Key)
		}
		defer clear(block.Bytes)

		if block.Type == "ML-DSA-87 SEED" || block.Type == "ML-DSA-87 PRIVATE KEY" {
			return NewMLDSA87PrivateKeyFromSeed(block.Bytes)
		}

		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parse PKCS#8 private key: %v", ErrInvalidMLDSA87Key, err)
		}
		if _, isEd := parsed.(ed25519.PrivateKey); isEd {
			return nil, fmt.Errorf("%w: Ed25519 signing keys are deprecated under CNSA 2.0; generate or provide an ML-DSA-87 private key", ErrLegacyRejectedStrict)
		}
		priv, ok := parsed.(*mldsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("%w: PKCS#8 private key is %T, expected *mldsa.PrivateKey", ErrInvalidMLDSA87Key, parsed)
		}
		if priv.PublicKey().Parameters() != mldsa.MLDSA87() {
			return nil, fmt.Errorf("%w: PKCS#8 ML-DSA key is not ML-DSA-87", ErrInvalidMLDSA87Key)
		}
		return priv, nil
	}

	decoded, err := decodeHexOrBase64(raw)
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
// material without ever accessing the local filesystem.
func ParseVerifyingKeyInline(raw string) (VerifyingKey, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return VerifyingKey{}, errors.New("empty key material")
	}

	if strings.Contains(raw, "-----BEGIN") {
		block, _ := pem.Decode([]byte(raw))
		if block == nil {
			return VerifyingKey{}, fmt.Errorf("%w: invalid PEM block for public key", ErrInvalidSignature)
		}
		if block.Type == "ML-DSA-87 PUBLIC KEY" {
			pub, err := ParseMLDSA87PublicKeyBytes(block.Bytes)
			if err != nil {
				return VerifyingKey{}, err
			}
			return VerifyingKey{MLDSA87: pub}, nil
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return VerifyingKey{}, fmt.Errorf("parse PKIX public key: %w", err)
		}
		switch pk := parsed.(type) {
		case *mldsa.PublicKey:
			if pk.Parameters() != mldsa.MLDSA87() {
				return VerifyingKey{}, fmt.Errorf("%w: PKIX ML-DSA key is not ML-DSA-87", ErrInvalidMLDSA87Key)
			}
			return VerifyingKey{MLDSA87: pk}, nil
		case ed25519.PublicKey:
			if len(pk) != ed25519.PublicKeySize {
				return VerifyingKey{}, fmt.Errorf("%w: invalid Ed25519 public key length %d", ErrInvalidSignature, len(pk))
			}
			return VerifyingKey{Ed25519: pk}, nil
		default:
			return VerifyingKey{}, fmt.Errorf("%w: unsupported PKIX public key type %T (expected ML-DSA-87 or legacy Ed25519)", ErrInvalidSignature, parsed)
		}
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
	sum := sha512.Sum512(data)
	return hex.EncodeToString(sum[:])
}

// DualBytesDigests computes both primary SHA-512 and external interop SHA-256 digests of data.
func DualBytesDigests(data []byte) DualDigests {
	s512 := sha512.Sum512(data)
	// cbom:ignore-non-crypto reason="external CycloneDX/in-toto dual-digest interop alongside primary SHA-512"
	s256 := sha256.Sum256(data)
	return DualDigests{
		SHA512: hex.EncodeToString(s512[:]),
		SHA256: hex.EncodeToString(s256[:]),
	}
}

// HashReaderDual streams r once and computes paired SHA-512 and SHA-256 hex digests.
func HashReaderDual(r io.Reader) (DualDigests, error) {
	h512 := sha512.New()
	// cbom:ignore-non-crypto reason="external CycloneDX/in-toto dual-digest interop alongside primary SHA-512"
	h256 := sha256.New()
	if _, err := io.Copy(io.MultiWriter(h512, h256), r); err != nil {
		return DualDigests{}, err
	}
	return DualDigests{
		SHA512: hex.EncodeToString(h512.Sum(nil)),
		SHA256: hex.EncodeToString(h256.Sum(nil)),
	}, nil
}

// HashFileDual computes paired SHA-512 and SHA-256 hex digests of a regular non-symlink file
// opened via os.OpenRoot with f.Stat/os.SameFile TOCTOU verification.
func HashFileDual(path string) (DualDigests, error) {
	if strings.TrimSpace(path) == "" {
		return DualDigests{}, errors.New("artifact path cannot be empty")
	}
	cleaned := filepath.Clean(path)
	lfi, err := os.Lstat(cleaned)
	if err != nil {
		return DualDigests{}, fmt.Errorf("stat artifact %q: %w", cleaned, err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return DualDigests{}, fmt.Errorf("%w: refusing to hash symlink artifact %q", ErrSymlinkViolation, cleaned)
	}
	if !lfi.Mode().IsRegular() {
		return DualDigests{}, fmt.Errorf("artifact %q is not a regular file", cleaned)
	}

	dir := filepath.Dir(cleaned)
	base := filepath.Base(cleaned)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return DualDigests{}, fmt.Errorf("open artifact parent %q: %w", dir, err)
	}
	defer root.Close()

	rfi, err := root.Lstat(base)
	if err != nil {
		return DualDigests{}, fmt.Errorf("lstat artifact %q: %w", cleaned, err)
	}
	if rfi.Mode()&os.ModeSymlink != 0 {
		return DualDigests{}, fmt.Errorf("%w: refusing to hash symlink artifact %q", ErrSymlinkViolation, cleaned)
	}
	if !rfi.Mode().IsRegular() {
		return DualDigests{}, fmt.Errorf("artifact %q is not a regular file", cleaned)
	}

	f, err := root.Open(base)
	if err != nil {
		return DualDigests{}, fmt.Errorf("open artifact %q: %w", cleaned, err)
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil {
		return DualDigests{}, fmt.Errorf("fstat artifact %q: %w", cleaned, err)
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(rfi, ffi) {
		return DualDigests{}, fmt.Errorf("%w: artifact %q changed during open", ErrSymlinkViolation, cleaned)
	}

	digests, err := HashReaderDual(f)
	if err != nil {
		return DualDigests{}, fmt.Errorf("hash artifact %q: %w", cleaned, err)
	}
	return digests, nil
}

// VerifyDigestSet performs fail-closed multi-digest AND verification against expected.
// Every recognized digest present in digests ("sha512" and/or "sha256") MUST be well-formed
// and constant-time equal to the corresponding expected digest.
// Under strict mode (strict || IsCNSA2Strict()), a valid "sha512" digest MUST be present.
func VerifyDigestSet(digests map[string]string, expected DualDigests, strict bool) error {
	if len(digests) == 0 {
		return fmt.Errorf("%w: empty digest set", ErrDigestMismatch)
	}

	exp512 := strings.ToLower(strings.TrimSpace(expected.SHA512))
	exp256 := strings.ToLower(strings.TrimSpace(expected.SHA256))
	if exp512 != "" && !IsValidSHA512Hex(exp512) {
		return fmt.Errorf("%w: expected sha512 is not a valid 128-char hex digest", ErrDigestMismatch)
	}
	if exp256 != "" && !IsValidSHA256Hex(exp256) {
		return fmt.Errorf("%w: expected sha256 is not a valid 64-char hex digest", ErrDigestMismatch)
	}
	if exp512 == "" && exp256 == "" {
		return fmt.Errorf("%w: expected digests cannot be empty", ErrDigestMismatch)
	}
	enforceStrict := strict || IsCNSA2Strict()
	if enforceStrict && exp512 == "" {
		return fmt.Errorf("%w: expected sha512 required in CNSA 2.0 strict mode", ErrLegacyRejectedStrict)
	}

	var (
		seen512    bool
		seen256    bool
		checked512 string
		checked256 string
	)

	for k, v := range digests {
		alg := strings.ToLower(strings.TrimSpace(k))
		val := strings.ToLower(strings.TrimSpace(v))
		switch alg {
		case "sha512":
			if seen512 && checked512 != val {
				return fmt.Errorf("%w: conflicting duplicate sha512 digest entries", ErrDigestMismatch)
			}
			seen512 = true
			checked512 = val
			if !IsValidSHA512Hex(val) {
				return fmt.Errorf("%w: malformed sha512 digest %q", ErrDigestMismatch, val)
			}
			if exp512 == "" {
				return fmt.Errorf("%w: sha512 digest present but no expected sha512 available to verify it", ErrDigestMismatch)
			}
			if subtle.ConstantTimeCompare([]byte(val), []byte(exp512)) != 1 {
				return fmt.Errorf("%w: sha512 digest %s != expected %s", ErrDigestMismatch, val, exp512)
			}
		case "sha256":
			if seen256 && checked256 != val {
				return fmt.Errorf("%w: conflicting duplicate sha256 digest entries", ErrDigestMismatch)
			}
			seen256 = true
			checked256 = val
			if !IsValidSHA256Hex(val) {
				return fmt.Errorf("%w: malformed sha256 digest %q", ErrDigestMismatch, val)
			}
			if exp256 == "" {
				return fmt.Errorf("%w: sha256 digest present but no expected sha256 available to verify it", ErrDigestMismatch)
			}
			if subtle.ConstantTimeCompare([]byte(val), []byte(exp256)) != 1 {
				return fmt.Errorf("%w: sha256 digest %s != expected %s", ErrDigestMismatch, val, exp256)
			}
		}
	}

	if !seen512 && !seen256 {
		return fmt.Errorf("%w: digest set contains neither sha512 nor sha256", ErrDigestMismatch)
	}
	if enforceStrict && !seen512 {
		return fmt.Errorf("%w: sha512 digest required in CNSA 2.0 strict mode (sha256-only rejected)", ErrLegacyRejectedStrict)
	}
	return nil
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
// that constant-time matches expected. Used to detect split-digest poisoning across multi-subject statements.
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
func IsValidSHA512Hex(s string) bool {
	return isLowerHexLen(s, 128)
}

// IsValidSHA256Hex reports whether s is a valid 64-character lowercase hexadecimal digest.
func IsValidSHA256Hex(s string) bool {
	return isLowerHexLen(s, 64)
}

func isLowerHexLen(s string, want int) bool {
	if len(s) != want {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func readKeyFileStrict(path string, requirePrivatePerms bool) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", errors.New("empty key file path")
	}
	if strings.ContainsAny(trimmed, "\n\r\x00") {
		return "", fmt.Errorf("invalid key file path %q", trimmed)
	}
	info, err := os.Lstat(trimmed)
	if err != nil {
		return "", fmt.Errorf("stat key file %q: %w", trimmed, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: refusing to load key material from symlink %q", ErrSymlinkViolation, trimmed)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("key file %q is not a regular file", trimmed)
	}

	dir := filepath.Dir(trimmed)
	base := filepath.Base(trimmed)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", fmt.Errorf("open key parent %q: %w", dir, err)
	}
	defer root.Close()

	rfi, err := root.Lstat(base)
	if err != nil {
		return "", fmt.Errorf("lstat key file %q: %w", trimmed, err)
	}
	if rfi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: refusing to load key material from symlink %q", ErrSymlinkViolation, trimmed)
	}
	if !rfi.Mode().IsRegular() {
		return "", fmt.Errorf("key file %q is not a regular file", trimmed)
	}

	f, err := root.Open(base)
	if err != nil {
		return "", fmt.Errorf("open key file %q: %w", trimmed, err)
	}
	defer f.Close()

	ffi, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("fstat key file %q: %w", trimmed, err)
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(rfi, ffi) {
		return "", fmt.Errorf("%w: key file %q changed during open", ErrSymlinkViolation, trimmed)
	}
	if requirePrivatePerms && runtime.GOOS != "windows" && ffi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%w: %s has mode %04o", ErrInsecureKeyPerms, trimmed, ffi.Mode().Perm())
	}

	buf, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("read key file %q: %w", trimmed, err)
	}
	if len(buf) > maxKeyFileBytes {
		return "", fmt.Errorf("key file %q exceeds %d bytes", trimmed, maxKeyFileBytes)
	}
	if requirePrivatePerms {
		defer clear(buf)
	}
	return strings.TrimSpace(string(buf)), nil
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
			if !info.IsDir() {
				return readKeyFileStrict(trimmed, requirePrivatePerms)
			}
		}
	}
	return trimmed, nil
}

func decodeHexOrBase64(s string) ([]byte, error) {
	if b, err := hex.DecodeString(s); err == nil {
		return b, nil
	}
	return DecodeBase64Flexible(s)
}

// DecodeBase64Flexible decodes standard, raw standard, URL, or raw URL base64 strings.
func DecodeBase64Flexible(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}
