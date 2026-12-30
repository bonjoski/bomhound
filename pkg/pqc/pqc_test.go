package pqc

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// RFC 8032 Section 7.1 Test Vector 1 (empty message) for read-only legacy Ed25519 transition tests
// without generating or signing with Ed25519 in test code.
const (
	rfc8032PubHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	rfc8032SigHex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
		"5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
	// PKCS#8 DER prefix for RFC 8032 test vector 1 seed (0x9d61b19d...) for ParseMLDSA87PrivateKey rejection test.
	rfc8032Ed25519PKCS8PEM = "-----BEGIN PRIVATE KEY-----\n" +
		"MC4CAQAwBQYDK2VwBCIEIJ1hsZ3vrp4e3L5R0X3O0r9w7gM9z2s8y7x6w5v4u3t2\n" +
		"-----END PRIVATE KEY-----\n"
)

func TestMLDSA87_SignVerifyAndPEMRoundTrip(t *testing.T) {
	priv, err := GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	pubPEM, err := EncodeMLDSA87PublicKeyPEM(priv.PublicKey())
	if err != nil {
		t.Fatalf("EncodeMLDSA87PublicKeyPEM: %v", err)
	}
	privPEM, err := EncodeMLDSA87PrivateKeyPEM(priv)
	if err != nil {
		t.Fatalf("EncodeMLDSA87PrivateKeyPEM: %v", err)
	}

	tmpDir := t.TempDir()
	privPath := filepath.Join(tmpDir, "mldsa87.key")
	pubPath := filepath.Join(tmpDir, "mldsa87.pub")
	if err := os.WriteFile(privPath, privPEM, 0600); err != nil {
		t.Fatalf("write priv key: %v", err)
	}
	if err := os.WriteFile(pubPath, pubPEM, 0644); err != nil {
		t.Fatalf("write pub key: %v", err)
	}

	loadedPriv, err := ParseMLDSA87PrivateKey(privPath)
	if err != nil {
		t.Fatalf("ParseMLDSA87PrivateKey: %v", err)
	}
	vk, err := ParseVerifyingKey(pubPath)
	if err != nil {
		t.Fatalf("ParseVerifyingKey: %v", err)
	}
	if vk.Algorithm() != AlgMLDSA87 {
		t.Fatalf("expected algorithm %s, got %s", AlgMLDSA87, vk.Algorithm())
	}
	if len(vk.KeyID()) != 32 {
		t.Fatalf("expected 32-char hex key ID, got %q", vk.KeyID())
	}

	msg := []byte("DSSEv1 28 application/vnd.in-toto+json 2 {}")
	sig, err := SignMLDSA87(loadedPriv, msg)
	if err != nil {
		t.Fatalf("SignMLDSA87: %v", err)
	}
	if len(sig) != MLDSA87SignatureSize {
		t.Fatalf("expected %d-byte ML-DSA-87 signature, got %d", MLDSA87SignatureSize, len(sig))
	}

	if err := vk.Verify(msg, sig, true); err != nil {
		t.Fatalf("Verify (strict) failed: %v", err)
	}

	// Tampered signature must fail closed.
	badSig := append([]byte(nil), sig...)
	badSig[0] ^= 0xff
	if err := vk.Verify(msg, badSig, true); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered sig, got %v", err)
	}

	// Raw 32-byte seed parsing roundtrip.
	seedHex := hex.EncodeToString(priv.Bytes())
	fromSeed, err := ParseMLDSA87PrivateKey(seedHex)
	if err != nil {
		t.Fatalf("ParseMLDSA87PrivateKey(seed): %v", err)
	}
	sig2, err := SignMLDSA87(fromSeed, msg)
	if err != nil {
		t.Fatalf("SignMLDSA87(seed): %v", err)
	}
	if err := vk.Verify(msg, sig2, true); err != nil {
		t.Fatalf("Verify(seed sig) failed: %v", err)
	}
}

func TestLegacyEd25519TransitionAndStrictRejection(t *testing.T) {
	pubBytes, _ := hex.DecodeString(rfc8032PubHex)
	sigBytes, _ := hex.DecodeString(rfc8032SigHex)

	vk, err := ParseVerifyingKey(rfc8032PubHex)
	if err != nil {
		t.Fatalf("ParseVerifyingKey(rfc8032): %v", err)
	}
	if vk.Algorithm() != AlgEd25519 {
		t.Fatalf("expected %s, got %s", AlgEd25519, vk.Algorithm())
	}

	// Non-strict mode accepts valid legacy Ed25519 verification.
	t.Setenv(CNSA2StrictEnv, "")
	if err := vk.Verify([]byte{}, sigBytes, false); err != nil {
		t.Fatalf("expected non-strict legacy Ed25519 verify to pass, got: %v", err)
	}

	// Explicit strict=true rejects legacy Ed25519 fail-closed.
	if err := vk.Verify([]byte{}, sigBytes, true); !errors.Is(err, ErrLegacyRejectedStrict) {
		t.Fatalf("expected ErrLegacyRejectedStrict under strict=true, got: %v", err)
	}

	// BOMHOUND_CNSA2_STRICT=1 rejects legacy Ed25519 fail-closed even when strict arg is false.
	t.Setenv(CNSA2StrictEnv, "1")
	if err := vk.Verify([]byte{}, sigBytes, false); !errors.Is(err, ErrLegacyRejectedStrict) {
		t.Fatalf("expected ErrLegacyRejectedStrict under env strict, got: %v", err)
	}

	// Ed25519 PKCS#8 private key MUST be rejected when loading a signing key.
	if _, err := ParseMLDSA87PrivateKey(rfc8032Ed25519PKCS8PEM); !errors.Is(err, ErrLegacyRejectedStrict) {
		t.Fatalf("expected ErrLegacyRejectedStrict for Ed25519 private key, got: %v", err)
	}

	// Ambiguous VerifyingKey containing both ML-DSA-87 and Ed25519 must fail closed.
	priv, _ := GenerateMLDSA87()
	ambig := VerifyingKey{MLDSA87: priv.PublicKey(), Ed25519: ed25519.PublicKey(pubBytes)}
	if err := ambig.Verify([]byte{}, sigBytes, false); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for ambiguous key, got: %v", err)
	}
}

func TestKeyFilePermissionsAndSymlinkRejection(t *testing.T) {
	priv, err := GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	privPEM, _ := EncodeMLDSA87PrivateKeyPEM(priv)
	tmpDir := t.TempDir()

	// Symlink key file rejected.
	realKey := filepath.Join(tmpDir, "real.key")
	if err := os.WriteFile(realKey, privPEM, 0600); err != nil {
		t.Fatalf("write real key: %v", err)
	}
	linkKey := filepath.Join(tmpDir, "link.key")
	if err := os.Symlink(realKey, linkKey); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := ParseMLDSA87PrivateKey(linkKey); !errors.Is(err, ErrSymlinkViolation) {
		t.Fatalf("expected ErrSymlinkViolation for symlink private key, got: %v", err)
	}

	// World-readable private key file rejected on non-Windows.
	if runtime.GOOS != "windows" {
		worldKey := filepath.Join(tmpDir, "world.key")
		if err := os.WriteFile(worldKey, privPEM, 0644); err != nil {
			t.Fatalf("write world key: %v", err)
		}
		if _, err := ParseMLDSA87PrivateKeyFile(worldKey); !errors.Is(err, ErrInsecureKeyPerms) {
			t.Fatalf("expected ErrInsecureKeyPerms for 0644 key, got: %v", err)
		}
	}

	// Missing 43-char base64url filename MUST fail closed with ENOENT in ParseMLDSA87PrivateKeyFile
	// instead of silently decoding as a deterministic 32-byte seed.
	missingLookalike := "release_signing_key_production_2026_mldsa87"
	if _, err := ParseMLDSA87PrivateKeyFile(missingLookalike); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist for missing 43-char filename, got: %v", err)
	}

	// ParseVerifyingKeyInline MUST NEVER read local files from disk.
	pubPEM, _ := EncodeMLDSA87PublicKeyPEM(priv.PublicKey())
	pubFile := filepath.Join(tmpDir, "local.pub")
	if err := os.WriteFile(pubFile, pubPEM, 0644); err != nil {
		t.Fatalf("write pub file: %v", err)
	}
	if _, err := ParseVerifyingKeyInline(pubFile); err == nil {
		t.Fatal("expected ParseVerifyingKeyInline to reject local filesystem path")
	}
}

func TestVerifyDigestSet_FailClosedANDSemantics(t *testing.T) {
	t.Setenv(CNSA2StrictEnv, "")
	d := DualBytesDigests([]byte("release-binary-payload"))
	bad512 := strings.Repeat("a", 128)
	bad256 := strings.Repeat("b", 64)

	// Dual valid passes both normal and strict.
	if err := VerifyDigestSet(map[string]string{"sha512": d.SHA512, "sha256": d.SHA256}, d, false); err != nil {
		t.Fatalf("dual valid normal failed: %v", err)
	}
	if err := VerifyDigestSet(map[string]string{"sha512": d.SHA512, "sha256": d.SHA256}, d, true); err != nil {
		t.Fatalf("dual valid strict failed: %v", err)
	}

	// SHA-512-only passes both normal and strict.
	if err := VerifyDigestSet(map[string]string{"sha512": d.SHA512}, d, true); err != nil {
		t.Fatalf("sha512-only strict failed: %v", err)
	}

	// Legacy SHA-256-only passes normal, fails strict.
	if err := VerifyDigestSet(map[string]string{"sha256": d.SHA256}, d, false); err != nil {
		t.Fatalf("sha256-only normal failed: %v", err)
	}
	if err := VerifyDigestSet(map[string]string{"sha256": d.SHA256}, d, true); !errors.Is(err, ErrLegacyRejectedStrict) {
		t.Fatalf("expected ErrLegacyRejectedStrict for sha256-only in strict mode, got: %v", err)
	}

	// Split-digest poisoning: matching sha512 + mismatched sha256 MUST fail closed!
	if err := VerifyDigestSet(map[string]string{"sha512": d.SHA512, "sha256": bad256}, d, true); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch when sha512 matches but sha256 disagrees, got: %v", err)
	}

	// Split-digest poisoning: matching sha256 + mismatched sha512 MUST fail closed!
	if err := VerifyDigestSet(map[string]string{"sha512": bad512, "sha256": d.SHA256}, d, false); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch when sha256 matches but sha512 disagrees, got: %v", err)
	}

	// Conflicting duplicate case keys MUST fail closed.
	if err := VerifyDigestSet(map[string]string{"sha512": d.SHA512, "SHA512": bad512}, d, true); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch for conflicting duplicate case keys, got: %v", err)
	}

	// Malformed sha256 alongside valid sha512 MUST fail closed.
	if err := VerifyDigestSet(map[string]string{"sha512": d.SHA512, "sha256": "not-hex"}, d, true); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch for malformed sha256, got: %v", err)
	}
}

func TestPQCContractShiftsAfterKitMigration(t *testing.T) {
	if _, err := ParseMLDSA87PrivateKeyInline(rfc8032Ed25519PKCS8PEM + "\nTRAILING_GARBAGE"); err == nil || errors.Is(err, ErrLegacyRejectedStrict) {
		t.Fatalf("expected trailing-data PEM error (not ErrLegacyRejectedStrict bypass), got: %v", err)
	}
	if err := mapFSConfineErr(syscall.ELOOP); !errors.Is(err, ErrSymlinkViolation) {
		t.Fatalf("expected syscall.ELOOP to map to ErrSymlinkViolation, got: %v", err)
	}
	d, err := HashReaderDual(bytes.NewReader([]byte("bomhound-digest-test")))
	if err != nil || d.SHA512 == "" || d.SHA256 == "" {
		t.Fatalf("HashReaderDual failed: d=%+v err=%v", d, err)
	}
}
