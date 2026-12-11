package vex

import (
	"bufio"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/bonjoski/bomhound/pkg/pqc"
)

const (
	// DSSEPayloadTypeInToto is the standard DSSE media type for in-toto statements.
	DSSEPayloadTypeInToto = "application/vnd.in-toto+json"

	// InTotoStatementTypeV1 is the in-toto v1.0 Statement _type URI.
	InTotoStatementTypeV1 = "https://in-toto.io/Statement/v1"

	// OpenVEXPredicateType is the OpenVEX v0.2.0 predicateType URI for in-toto statements.
	OpenVEXPredicateType = "https://openvex.dev/ns/v0.2.0"

	maxVEXDSSEBytes   = 32 << 20  // 32 MiB
	maxDSSESignatures = 16        // Cap signature entries per DSSE envelope to prevent CPU amplification
	maxSocketResp     = 128 << 10 // 128 KiB bounded UDS response cap
	socketTimeout     = 10 * time.Second
)

var locksmithSessionIDRe = regexp.MustCompile(`^sess_[0-9A-Za-z_-]{4,64}$`)

var (
	// ErrDSSEInvalidSignature indicates cryptographic verification of a DSSE envelope failed.
	ErrDSSEInvalidSignature = errors.New("DSSE signature verification failed")

	// ErrSubjectDigestMismatch indicates the attested subject digests do not match the expected binary digests.
	ErrSubjectDigestMismatch = errors.New("in-toto subject digest mismatch")

	// ErrLegacyAlgorithmRejected indicates a legacy Ed25519 signature or SHA-256-only digest was blocked in strict CNSA 2.0 mode.
	ErrLegacyAlgorithmRejected = pqc.ErrLegacyRejectedStrict
)

// DigestSet maps cryptographic hash algorithms to lowercase hex digests.
type DigestSet map[string]string

// ResourceDescriptor describes a bound in-toto subject artifact.
type ResourceDescriptor struct {
	Name   string    `json:"name"`
	Digest DigestSet `json:"digest"`
}

// InTotoVEXStatement wraps an OpenVEX v0.2.0 document in an in-toto v1.0 Statement.
type InTotoVEXStatement struct {
	Type          string               `json:"_type"`
	Subject       []ResourceDescriptor `json:"subject"`
	PredicateType string               `json:"predicateType"`
	Predicate     *OpenVEXDocument     `json:"predicate"`
}

// DSSESignature represents a single signature inside a DSSE v1.0 envelope.
type DSSESignature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

// DSSEEnvelope represents a Dead Simple Signing Envelope (DSSE v1.0).
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []DSSESignature `json:"signatures"`
}

// SignedVEXOptions configures CNSA 2.0 ML-DSA-87 DSSE signing for an OpenVEX document.
type SignedVEXOptions struct {
	ArtifactPath       string            // Binary whose dual SHA-512 + SHA-256 digests bind in-toto subject[0]
	LocksmithSocket    string            // Optional LOCKSMITH_SOCKET for ML-DSA-87 DSSE signing
	LocksmithSessionID string            // Optional session_id for Locksmith UDS sign_dsse (falls back to LOCKSMITH_SESSION_ID)
	OfflineKeyPath     string            // Optional local ML-DSA-87 private key file/PEM/seed
	PrivateKey         *mldsa.PrivateKey // Optional in-memory ML-DSA-87 private key
}

// VerifyVEXOptions configures DSSE OpenVEX verification with CNSA 2.0 policy controls.
type VerifyVEXOptions struct {
	PublicKey       pqc.VerifyingKey // Trusted ML-DSA-87 (primary) or legacy Ed25519 (transition) public key
	ExpectedDigests pqc.DualDigests  // Expected artifact SHA-512 and/or SHA-256 digests
	CNSA2Strict     bool             // Reject legacy Ed25519 signatures and SHA-256-only subjects
}

// ComputePAE constructs the DSSEv1 Pre-Authentication Encoding byte slice:
// "DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload
func ComputePAE(payloadType string, payload []byte) []byte {
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, len(prefix)+len(payload))
	copy(out, prefix)
	copy(out[len(prefix):], payload)
	return out
}

// KeyIDForPublicKey computes a deterministic 128-bit lowercase hex SHA-512 key identifier.
func KeyIDForPublicKey(pub pqc.VerifyingKey) string {
	return pub.KeyID()
}

// HashFileDual computes paired SHA-512 and SHA-256 hex digests of a regular non-symlink file.
func HashFileDual(path string) (pqc.DualDigests, error) {
	return pqc.HashFileDual(path)
}

// HashFileSHA512 computes the lowercase hex SHA-512 digest of a regular non-symlink file.
func HashFileSHA512(path string) (string, error) {
	d, err := pqc.HashFileDual(path)
	if err != nil {
		return "", err
	}
	return d.SHA512, nil
}

// HashFileSHA256 computes the lowercase hex SHA-256 interop digest of a regular non-symlink file.
func HashFileSHA256(path string) (string, error) {
	d, err := pqc.HashFileDual(path)
	if err != nil {
		return "", err
	}
	return d.SHA256, nil
}

// SignOpenVEX wraps doc inside an in-toto v1.0 Statement whose Subject[0] binds dual
// SHA-512 + SHA-256 digests of ArtifactPath, then signs the DSSE v1 envelope with ML-DSA-87.
func SignOpenVEX(doc *OpenVEXDocument, opts SignedVEXOptions) ([]byte, error) {
	dsseBytes, _, err := SignOpenVEXWithKey(doc, opts)
	return dsseBytes, err
}

// SignOpenVEXWithKey performs ML-DSA-87 DSSE signing and also returns the verifying public key.
func SignOpenVEXWithKey(doc *OpenVEXDocument, opts SignedVEXOptions) ([]byte, pqc.VerifyingKey, error) {
	if doc == nil {
		return nil, pqc.VerifyingKey{}, errors.New("cannot sign nil OpenVEX document")
	}
	if strings.TrimSpace(opts.ArtifactPath) == "" {
		return nil, pqc.VerifyingKey{}, errors.New("ArtifactPath is required to bind OpenVEX in-toto subject")
	}

	digests, err := pqc.HashFileDual(opts.ArtifactPath)
	if err != nil {
		return nil, pqc.VerifyingKey{}, err
	}

	stmt := &InTotoVEXStatement{
		Type: InTotoStatementTypeV1,
		Subject: []ResourceDescriptor{
			{
				Name: filepath.Base(filepath.Clean(opts.ArtifactPath)),
				Digest: DigestSet{
					"sha512": digests.SHA512,
					"sha256": digests.SHA256,
				},
			},
		},
		PredicateType: OpenVEXPredicateType,
		Predicate:     doc,
	}

	payloadBytes, err := json.Marshal(stmt)
	if err != nil {
		return nil, pqc.VerifyingKey{}, fmt.Errorf("marshal in-toto OpenVEX statement: %w", err)
	}

	pae := ComputePAE(DSSEPayloadTypeInToto, payloadBytes)

	var (
		sigBytes []byte
		keyID    string
		pubKey   pqc.VerifyingKey
	)

	switch {
	case opts.PrivateKey != nil:
		vk, err := pqc.VerifyingKeyFromMLDSA87(opts.PrivateKey.PublicKey())
		if err != nil {
			return nil, pqc.VerifyingKey{}, err
		}
		sig, err := pqc.SignMLDSA87(opts.PrivateKey, pae)
		if err != nil {
			return nil, pqc.VerifyingKey{}, err
		}
		pubKey = vk
		keyID = vk.KeyID()
		sigBytes = sig

	case strings.TrimSpace(opts.OfflineKeyPath) != "":
		priv, err := pqc.ParseMLDSA87PrivateKeyFile(opts.OfflineKeyPath)
		if err != nil {
			return nil, pqc.VerifyingKey{}, fmt.Errorf("load offline ML-DSA-87 private key: %w", err)
		}
		vk, err := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())
		if err != nil {
			return nil, pqc.VerifyingKey{}, err
		}
		sig, err := pqc.SignMLDSA87(priv, pae)
		if err != nil {
			return nil, pqc.VerifyingKey{}, err
		}
		pubKey = vk
		keyID = vk.KeyID()
		sigBytes = sig

	case strings.TrimSpace(opts.LocksmithSocket) != "":
		sessionID := strings.TrimSpace(opts.LocksmithSessionID)
		if sessionID == "" {
			sessionID = strings.TrimSpace(os.Getenv("LOCKSMITH_SESSION_ID"))
		}
		sig, kid, pub, err := signViaLocksmithSocket(opts.LocksmithSocket, sessionID, pae)
		if err != nil {
			return nil, pqc.VerifyingKey{}, fmt.Errorf("sign via locksmith socket: %w", err)
		}
		sigBytes = sig
		keyID = kid
		pubKey = pub

	default:
		priv, err := pqc.GenerateMLDSA87()
		if err != nil {
			return nil, pqc.VerifyingKey{}, fmt.Errorf("generate ephemeral ML-DSA-87 keypair: %w", err)
		}
		vk, err := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())
		if err != nil {
			return nil, pqc.VerifyingKey{}, err
		}
		sig, err := pqc.SignMLDSA87(priv, pae)
		if err != nil {
			return nil, pqc.VerifyingKey{}, err
		}
		pubKey = vk
		keyID = vk.KeyID()
		sigBytes = sig
	}

	env := &DSSEEnvelope{
		PayloadType: DSSEPayloadTypeInToto,
		Payload:     base64.StdEncoding.EncodeToString(payloadBytes),
		Signatures: []DSSESignature{
			{
				KeyID: keyID,
				Sig:   base64.StdEncoding.EncodeToString(sigBytes),
			},
		},
	}

	envBytes, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, pqc.VerifyingKey{}, fmt.Errorf("marshal DSSE envelope: %w", err)
	}
	return append(envBytes, '\n'), pubKey, nil
}

// VerifySignedOpenVEX verifies a DSSE v1 envelope wrapping an in-toto v1.0 OpenVEX
// statement and enforces fail-closed multi-digest AND subject binding against expectedDigests.
func VerifySignedOpenVEX(dsseBytes []byte, pubKey pqc.VerifyingKey, expectedDigests pqc.DualDigests) (*InTotoVEXStatement, error) {
	return VerifySignedOpenVEXWithOptions(dsseBytes, VerifyVEXOptions{
		PublicKey:       pubKey,
		ExpectedDigests: expectedDigests,
		CNSA2Strict:     pqc.IsCNSA2Strict(),
	})
}

// VerifySignedOpenVEXWithOptions verifies a DSSE v1 envelope with explicit CNSA 2.0 strictness controls.
func VerifySignedOpenVEXWithOptions(dsseBytes []byte, opts VerifyVEXOptions) (*InTotoVEXStatement, error) {
	if len(dsseBytes) == 0 {
		return nil, fmt.Errorf("%w: empty DSSE input", ErrDSSEInvalidSignature)
	}
	if len(dsseBytes) > maxVEXDSSEBytes {
		return nil, fmt.Errorf("DSSE OpenVEX exceeds maximum allowed size (%d bytes)", maxVEXDSSEBytes)
	}
	if err := opts.PublicKey.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDSSEInvalidSignature, err)
	}
	strict := opts.CNSA2Strict || pqc.IsCNSA2Strict()
	if strict && opts.PublicKey.Algorithm() == pqc.AlgEd25519 {
		return nil, fmt.Errorf("%w: %w", ErrDSSEInvalidSignature, pqc.ErrLegacyRejectedStrict)
	}

	var env DSSEEnvelope
	if err := json.Unmarshal(dsseBytes, &env); err != nil {
		return nil, fmt.Errorf("unmarshal DSSE envelope: %w", err)
	}
	if env.PayloadType == "" && len(env.Signatures) == 0 {
		return nil, fmt.Errorf("%w: unsigned OpenVEX rejected", ErrDSSEInvalidSignature)
	}
	if env.PayloadType != DSSEPayloadTypeInToto {
		return nil, fmt.Errorf("%w: unexpected payloadType %q (want %q)", ErrDSSEInvalidSignature, env.PayloadType, DSSEPayloadTypeInToto)
	}
	if env.Payload == "" {
		return nil, fmt.Errorf("%w: empty DSSE payload", ErrDSSEInvalidSignature)
	}
	if len(env.Signatures) == 0 {
		return nil, fmt.Errorf("%w: DSSE envelope contains zero signatures", ErrDSSEInvalidSignature)
	}
	if len(env.Signatures) > maxDSSESignatures {
		return nil, fmt.Errorf("%w: DSSE envelope exceeds maximum signature count (%d)", ErrDSSEInvalidSignature, maxDSSESignatures)
	}

	payloadBytes, err := pqc.DecodeBase64Flexible(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w: decode base64 payload: %v", ErrDSSEInvalidSignature, err)
	}
	if len(payloadBytes) > maxVEXDSSEBytes {
		return nil, fmt.Errorf("decoded OpenVEX payload exceeds maximum allowed size (%d bytes)", maxVEXDSSEBytes)
	}

	pae := ComputePAE(env.PayloadType, payloadBytes)
	verified := false
	var lastStrictErr error
	for _, entry := range env.Signatures {
		sigBytes, err := pqc.DecodeBase64Flexible(entry.Sig)
		if err != nil {
			continue
		}
		if err := opts.PublicKey.Verify(pae, sigBytes, strict); err == nil {
			verified = true
			break
		} else if errors.Is(err, pqc.ErrLegacyRejectedStrict) || errors.Is(err, pqc.ErrFIPSModuleIncompatible) {
			lastStrictErr = err
		}
	}
	if !verified {
		if lastStrictErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrDSSEInvalidSignature, lastStrictErr)
		}
		return nil, ErrDSSEInvalidSignature
	}

	stmt, err := ParseInTotoVEXStatement(payloadBytes)
	if err != nil {
		return nil, err
	}

	if err := VerifyVEXSubjectDigest(stmt, opts.ExpectedDigests, strict); err != nil {
		return nil, err
	}
	return stmt, nil
}

// ParseInTotoVEXStatement parses and validates an in-toto v1.0 OpenVEX statement payload.
func ParseInTotoVEXStatement(payload []byte) (*InTotoVEXStatement, error) {
	if len(payload) > maxVEXDSSEBytes {
		return nil, fmt.Errorf("in-toto VEX statement exceeds maximum allowed size (%d bytes)", maxVEXDSSEBytes)
	}
	var stmt InTotoVEXStatement
	if err := json.Unmarshal(payload, &stmt); err != nil {
		return nil, fmt.Errorf("unmarshal in-toto VEX statement: %w", err)
	}
	if stmt.Type != InTotoStatementTypeV1 {
		return nil, fmt.Errorf("invalid in-toto _type %q (want %q)", stmt.Type, InTotoStatementTypeV1)
	}
	if stmt.PredicateType != OpenVEXPredicateType {
		return nil, fmt.Errorf("invalid OpenVEX predicateType %q (want %q)", stmt.PredicateType, OpenVEXPredicateType)
	}
	if len(stmt.Subject) == 0 {
		return nil, errors.New("in-toto VEX statement has empty subject list")
	}
	if stmt.Predicate == nil {
		return nil, errors.New("in-toto VEX statement has nil OpenVEX predicate")
	}
	for i, s := range stmt.Subject {
		if strings.TrimSpace(s.Name) == "" {
			return nil, fmt.Errorf("subject[%d] name is required", i)
		}
		if err := pqc.ValidateDigestSetFormat(s.Digest); err != nil {
			return nil, fmt.Errorf("subject[%d] %q has missing or invalid digest: %w", i, s.Name, err)
		}
	}
	return &stmt, nil
}

// ParseUnverifiedDSSEVEX extracts the in-toto VEX statement from a DSSE envelope (or raw statement)
// WITHOUT verifying its cryptographic signature. Only use when explicitly permitted for local dry-runs.
func ParseUnverifiedDSSEVEX(data []byte) (*InTotoVEXStatement, []byte, error) {
	if len(data) > maxVEXDSSEBytes {
		return nil, nil, fmt.Errorf("VEX document exceeds maximum allowed size (%d bytes)", maxVEXDSSEBytes)
	}
	var env DSSEEnvelope
	if err := json.Unmarshal(data, &env); err == nil && env.PayloadType == DSSEPayloadTypeInToto && env.Payload != "" {
		payloadBytes, err := pqc.DecodeBase64Flexible(env.Payload)
		if err != nil {
			return nil, nil, fmt.Errorf("decode DSSE VEX payload: %w", err)
		}
		stmt, err := ParseInTotoVEXStatement(payloadBytes)
		if err != nil {
			return nil, nil, err
		}
		return stmt, payloadBytes, nil
	}

	stmt, err := ParseInTotoVEXStatement(data)
	if err != nil {
		return nil, nil, err
	}
	return stmt, data, nil
}

// VerifyVEXSubjectDigest performs fail-closed multi-digest AND verification of stmt.Subject[0].Digest
// against expected. Every present digest (sha512 and/or sha256) MUST match expected in constant time.
func VerifyVEXSubjectDigest(stmt *InTotoVEXStatement, expected pqc.DualDigests, strict bool) error {
	if stmt == nil || len(stmt.Subject) == 0 {
		return fmt.Errorf("%w: missing subject", ErrSubjectDigestMismatch)
	}
	if err := pqc.VerifyDigestSet(stmt.Subject[0].Digest, expected, strict); err != nil {
		if errors.Is(err, pqc.ErrLegacyRejectedStrict) {
			return fmt.Errorf("%w: %w", ErrSubjectDigestMismatch, err)
		}
		return fmt.Errorf("%w: %v", ErrSubjectDigestMismatch, err)
	}
	return nil
}

type locksmithSignRequest struct {
	Version   string `json:"version"`
	Action    string `json:"action"`
	SessionID string `json:"session_id"`
	PAEB64    string `json:"pae_b64"`
}

type locksmithSignResponse struct {
	Status       string `json:"status,omitempty"`
	KeyID        string `json:"keyid,omitempty"`
	SigB64       string `json:"sig_b64,omitempty"`
	PubKeyB64    string `json:"pubkey_b64,omitempty"`
	PublicKeyPEM string `json:"public_key_pem,omitempty"`
	Error        string `json:"error,omitempty"`
}

func resolveLocksmithSessionID(sessionID string) (string, error) {
	if sessionID != "" {
		if !locksmithSessionIDRe.MatchString(sessionID) {
			return "", fmt.Errorf("invalid Locksmith session_id %q (must match %s)", sessionID, locksmithSessionIDRe.String())
		}
		return sessionID, nil
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("generate Locksmith session_id: %w", err)
	}
	return "sess_bomhound_" + hex.EncodeToString(rnd[:]), nil
}

func signViaLocksmithSocket(socketPath, sessionID string, pae []byte) ([]byte, string, pqc.VerifyingKey, error) {
	resolvedSession, err := resolveLocksmithSessionID(sessionID)
	if err != nil {
		return nil, "", pqc.VerifyingKey{}, err
	}

	conn, err := net.DialTimeout("unix", socketPath, socketTimeout)
	if err != nil {
		return nil, "", pqc.VerifyingKey{}, fmt.Errorf("dial unix socket %q: %w", socketPath, err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(socketTimeout)); err != nil {
		return nil, "", pqc.VerifyingKey{}, fmt.Errorf("set socket deadline: %w", err)
	}

	req := locksmithSignRequest{
		Version:   "1.0",
		Action:    "sign_dsse",
		SessionID: resolvedSession,
		PAEB64:    base64.StdEncoding.EncodeToString(pae),
	}
	reqBytes, err := json.Marshal(req)
	if err != nil {
		return nil, "", pqc.VerifyingKey{}, fmt.Errorf("marshal locksmith request: %w", err)
	}
	reqBytes = append(reqBytes, '\n')
	if _, err := conn.Write(reqBytes); err != nil {
		return nil, "", pqc.VerifyingKey{}, fmt.Errorf("write locksmith request: %w", err)
	}

	reader := bufio.NewReader(io.LimitReader(conn, maxSocketResp))
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, "", pqc.VerifyingKey{}, fmt.Errorf("read locksmith response: %w", err)
	}
	if len(line) == 0 {
		return nil, "", pqc.VerifyingKey{}, errors.New("empty response from locksmith socket")
	}

	var resp locksmithSignResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, "", pqc.VerifyingKey{}, fmt.Errorf("unmarshal locksmith response: %w", err)
	}
	if resp.Error != "" {
		return nil, "", pqc.VerifyingKey{}, fmt.Errorf("locksmith error: %s", resp.Error)
	}
	if status := strings.ToUpper(strings.TrimSpace(resp.Status)); status != "" && status != "GRANTED" && status != "OK" {
		return nil, "", pqc.VerifyingKey{}, fmt.Errorf("locksmith rejected sign_dsse with status %q", resp.Status)
	}

	sigBytes, err := pqc.DecodeBase64Flexible(resp.SigB64)
	if err != nil || len(sigBytes) != pqc.MLDSA87SignatureSize {
		return nil, "", pqc.VerifyingKey{}, fmt.Errorf("invalid ML-DSA-87 signature returned by locksmith (got %d bytes, want %d)", len(sigBytes), pqc.MLDSA87SignatureSize)
	}

	var pub pqc.VerifyingKey
	switch {
	case strings.TrimSpace(resp.PubKeyB64) != "":
		rawPub, err := pqc.DecodeBase64Flexible(strings.TrimSpace(resp.PubKeyB64))
		if err != nil {
			return nil, "", pqc.VerifyingKey{}, fmt.Errorf("decode pubkey_b64 returned by locksmith: %w", err)
		}
		mldsaPub, err := pqc.ParseMLDSA87PublicKeyBytes(rawPub)
		if err != nil {
			return nil, "", pqc.VerifyingKey{}, fmt.Errorf("parse ML-DSA-87 pubkey_b64 returned by locksmith: %w", err)
		}
		pub = pqc.VerifyingKey{MLDSA87: mldsaPub}
	case strings.TrimSpace(resp.PublicKeyPEM) != "":
		// Strictly inline-only parsing: NEVER allow an untrusted IPC peer to trigger local filesystem opens.
		parsedPub, err := pqc.ParseVerifyingKeyInline(resp.PublicKeyPEM)
		if err != nil {
			return nil, "", pqc.VerifyingKey{}, fmt.Errorf("parse public_key_pem returned by locksmith: %w", err)
		}
		pub = parsedPub
	default:
		return nil, "", pqc.VerifyingKey{}, errors.New("locksmith response omitted public key (pubkey_b64 or public_key_pem required for fail-closed self-verification)")
	}

	if pub.Algorithm() != pqc.AlgMLDSA87 {
		return nil, "", pqc.VerifyingKey{}, fmt.Errorf("%w: locksmith returned non-ML-DSA-87 public key (%s)", pqc.ErrLegacyRejectedStrict, pub.Algorithm())
	}
	if err := pub.Verify(pae, sigBytes, true); err != nil {
		return nil, "", pqc.VerifyingKey{}, errors.New("locksmith returned ML-DSA-87 signature failing self-verification")
	}

	keyID := resp.KeyID
	if keyID == "" {
		keyID = pub.KeyID()
	}

	return sigBytes, keyID, pub, nil
}

// EncodePublicKeyPEM encodes a verifying public key (ML-DSA-87 or legacy Ed25519) into PKIX PEM format.
func EncodePublicKeyPEM(pub pqc.VerifyingKey) ([]byte, error) {
	return pqc.EncodeVerifyingKeyPEM(pub)
}

// EncodeMLDSA87PublicKeyPEM encodes an ML-DSA-87 public key into PKIX PEM format.
func EncodeMLDSA87PublicKeyPEM(pub *mldsa.PublicKey) ([]byte, error) {
	return pqc.EncodeMLDSA87PublicKeyPEM(pub)
}

// EncodeMLDSA87PrivateKeyPEM encodes an ML-DSA-87 private key into PKCS#8 PEM format.
func EncodeMLDSA87PrivateKeyPEM(priv *mldsa.PrivateKey) ([]byte, error) {
	return pqc.EncodeMLDSA87PrivateKeyPEM(priv)
}

// ParseMLDSA87PrivateKey loads an ML-DSA-87 private key from a file path, PEM block, or 32-byte seed.
func ParseMLDSA87PrivateKey(input string) (*mldsa.PrivateKey, error) {
	return pqc.ParseMLDSA87PrivateKey(input)
}

// ParseVerifyingKey loads an ML-DSA-87 (primary) or legacy Ed25519 (transition) public key.
func ParseVerifyingKey(input string) (pqc.VerifyingKey, error) {
	return pqc.ParseVerifyingKey(input)
}

// ParseVerifyingKeyFile loads an ML-DSA-87 or legacy Ed25519 public key strictly from a regular file on disk.
func ParseVerifyingKeyFile(path string) (pqc.VerifyingKey, error) {
	return pqc.ParseVerifyingKeyFile(path)
}
