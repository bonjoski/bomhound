package vex

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bonjoski/bomhound/pkg/pqc"
)

func TestSignAndVerifyOpenVEX_MLDSA87LocalKeyAndEphemeral(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "myapp")
	if err := os.WriteFile(binPath, []byte("deterministic-release-binary-v1"), 0600); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	expectedDigests, err := HashFileDual(binPath)
	if err != nil {
		t.Fatalf("HashFileDual: %v", err)
	}

	doc := NewOpenVEXDocument("bomhound-test")
	doc.Statements = append(doc.Statements, Statement{
		Vulnerability: VulnerabilityIdent{Name: "CVE-2026-0001"},
		Products:      []string{"pkg:generic/myapp@1.0.0"},
		Status:        StatusNotAffected,
		Justification: JustificationVulnerableCodeNotPresent,
	})

	// 1. Offline ML-DSA-87 PEM key file signing
	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	pub, err := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())
	if err != nil {
		t.Fatalf("VerifyingKeyFromMLDSA87: %v", err)
	}
	privPEM, err := EncodeMLDSA87PrivateKeyPEM(priv)
	if err != nil {
		t.Fatalf("EncodeMLDSA87PrivateKeyPEM: %v", err)
	}
	keyPath := filepath.Join(tmpDir, "signing.key")
	if err := os.WriteFile(keyPath, privPEM, 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	dsseBytes, err := SignOpenVEX(doc, SignedVEXOptions{
		ArtifactPath:   binPath,
		OfflineKeyPath: keyPath,
	})
	if err != nil {
		t.Fatalf("SignOpenVEX failed: %v", err)
	}

	stmt, err := VerifySignedOpenVEXWithOptions(dsseBytes, VerifyVEXOptions{
		PublicKey:       pub,
		ExpectedDigests: expectedDigests,
		CNSA2Strict:     true,
	})
	if err != nil {
		t.Fatalf("VerifySignedOpenVEXWithOptions (strict) failed: %v", err)
	}
	if stmt.Type != InTotoStatementTypeV1 {
		t.Errorf("got _type=%q, want %q", stmt.Type, InTotoStatementTypeV1)
	}
	if stmt.PredicateType != OpenVEXPredicateType {
		t.Errorf("got predicateType=%q, want %q", stmt.PredicateType, OpenVEXPredicateType)
	}
	if stmt.Subject[0].Name != "myapp" {
		t.Errorf("expected basename subject 'myapp' (no host path), got %q", stmt.Subject[0].Name)
	}
	if stmt.Subject[0].Digest["sha512"] != expectedDigests.SHA512 {
		t.Errorf("sha512 digest mismatch: got %s, want %s", stmt.Subject[0].Digest["sha512"], expectedDigests.SHA512)
	}
	if stmt.Subject[0].Digest["sha256"] != expectedDigests.SHA256 {
		t.Errorf("sha256 digest mismatch: got %s, want %s", stmt.Subject[0].Digest["sha256"], expectedDigests.SHA256)
	}

	// 2. Ephemeral offline ML-DSA-87 keypair mode
	ephDSSE, ephPub, err := SignOpenVEXWithKey(doc, SignedVEXOptions{ArtifactPath: binPath})
	if err != nil {
		t.Fatalf("ephemeral SignOpenVEXWithKey failed: %v", err)
	}
	if ephPub.Algorithm() != pqc.AlgMLDSA87 {
		t.Fatalf("expected ephemeral key algorithm %s, got %s", pqc.AlgMLDSA87, ephPub.Algorithm())
	}
	if _, err := VerifySignedOpenVEX(ephDSSE, ephPub, expectedDigests); err != nil {
		t.Fatalf("VerifySignedOpenVEX ephemeral failed: %v", err)
	}
}

func TestSignOpenVEX_LocksmithSocketMLDSA87(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "service-bin")
	if err := os.WriteFile(binPath, []byte("socket-signed-binary"), 0600); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	expectedDigests, err := HashFileDual(binPath)
	if err != nil {
		t.Fatalf("HashFileDual: %v", err)
	}

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatalf("GenerateMLDSA87: %v", err)
	}
	pub, _ := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())

	baseTmp := "/tmp"
	if runtime.GOOS == "windows" {
		baseTmp = os.TempDir()
	}
	sockDir, err := os.MkdirTemp(baseTmp, "bh-")
	if err != nil {
		t.Fatalf("mkdirtemp for unix socket: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "l.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	// Serve 4 sequential calls: (1) GRANTED + auto-generated sess_bomhound_*, (2) missing pubkey rejected,
	// (3) file-path public_key_pem rejected, (4) DENIED status rejected.
	pubPEM, _ := EncodeMLDSA87PublicKeyPEM(priv.PublicKey())
	localPubPath := filepath.Join(tmpDir, "local-trap.pub")
	_ = os.WriteFile(localPubPath, pubPEM, 0644)

	done := make(chan error, 1)
	go func() {
		for call := 0; call < 4; call++ {
			conn, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			line, err := bufio.NewReader(conn).ReadBytes('\n')
			if err != nil {
				_ = conn.Close()
				done <- err
				return
			}
			var req locksmithSignRequest
			if err := json.Unmarshal(line, &req); err != nil {
				_ = conn.Close()
				done <- err
				return
			}
			if req.Version != "1.0" || req.Action != "sign_dsse" || !locksmithSessionIDRe.MatchString(req.SessionID) {
				_ = conn.Close()
				done <- errors.New("invalid locksmith request contract: " + string(line))
				return
			}
			pae, err := base64.StdEncoding.DecodeString(req.PAEB64)
			if err != nil {
				_ = conn.Close()
				done <- err
				return
			}
			sig, err := pqc.SignMLDSA87(priv, pae)
			if err != nil {
				_ = conn.Close()
				done <- err
				return
			}
			var resp locksmithSignResponse
			switch call {
			case 0:
				resp = locksmithSignResponse{
					Status:    "GRANTED",
					KeyID:     KeyIDForPublicKey(pub),
					SigB64:    base64.StdEncoding.EncodeToString(sig),
					PubKeyB64: base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
				}
			case 1:
				// Omit both pubkey_b64 and public_key_pem -> client MUST fail closed!
				resp = locksmithSignResponse{
					Status: "GRANTED",
					SigB64: base64.StdEncoding.EncodeToString(sig),
				}
			case 2:
				// Attempt local file path injection via public_key_pem -> client MUST fail closed!
				resp = locksmithSignResponse{
					Status:       "GRANTED",
					SigB64:       base64.StdEncoding.EncodeToString(sig),
					PublicKeyPEM: localPubPath,
				}
			case 3:
				// Non-GRANTED status ("DENIED") MUST fail closed!
				resp = locksmithSignResponse{
					Status:    "DENIED",
					KeyID:     KeyIDForPublicKey(pub),
					SigB64:    base64.StdEncoding.EncodeToString(sig),
					PubKeyB64: base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
				}
			}
			out, _ := json.Marshal(resp)
			_, err = conn.Write(append(out, '\n'))
			_ = conn.Close()
			if err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()

	doc := NewOpenVEXDocument("socket-test")
	// Call 1: omit LocksmithSessionID so auto-generated sess_bomhound_* is verified.
	t.Setenv("LOCKSMITH_SESSION_ID", "")
	dsseBytes, gotPub, err := SignOpenVEXWithKey(doc, SignedVEXOptions{
		ArtifactPath:    binPath,
		LocksmithSocket: sockPath,
	})
	if err != nil {
		t.Fatalf("SignOpenVEXWithKey via socket failed: %v", err)
	}
	// Call 2: missing public key MUST fail closed.
	if _, _, err := SignOpenVEXWithKey(doc, SignedVEXOptions{
		ArtifactPath:       binPath,
		LocksmithSocket:    sockPath,
		LocksmithSessionID: "sess_valid_test_01",
	}); err == nil {
		t.Fatal("expected fail-closed error when locksmith omits public key")
	}
	// Call 3: filesystem path in public_key_pem MUST fail closed.
	if _, _, err := SignOpenVEXWithKey(doc, SignedVEXOptions{
		ArtifactPath:       binPath,
		LocksmithSocket:    sockPath,
		LocksmithSessionID: "sess_valid_test_02",
	}); err == nil {
		t.Fatal("expected fail-closed error when locksmith returns filesystem path in public_key_pem")
	}
	// Call 4: DENIED status MUST fail closed.
	if _, _, err := SignOpenVEXWithKey(doc, SignedVEXOptions{
		ArtifactPath:       binPath,
		LocksmithSocket:    sockPath,
		LocksmithSessionID: "sess_valid_test_03",
	}); err == nil {
		t.Fatal("expected fail-closed error when locksmith returns DENIED status")
	}
	if srvErr := <-done; srvErr != nil {
		t.Fatalf("mock locksmith server error: %v", srvErr)
	}
	if _, err := VerifySignedOpenVEXWithOptions(dsseBytes, VerifyVEXOptions{
		PublicKey:       gotPub,
		ExpectedDigests: expectedDigests,
		CNSA2Strict:     true,
	}); err != nil {
		t.Fatalf("VerifySignedOpenVEXWithOptions failed: %v", err)
	}

	// Invalid explicit session_id rejected before dialing socket.
	if _, _, err := SignOpenVEXWithKey(doc, SignedVEXOptions{
		ArtifactPath:       binPath,
		LocksmithSocket:    sockPath,
		LocksmithSessionID: "bad-session-no-prefix",
	}); err == nil {
		t.Fatal("expected invalid LocksmithSessionID to fail closed")
	}
}

func TestVerifySignedOpenVEX_FailClosedAndSplitDigest(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "app")
	if err := os.WriteFile(binPath, []byte("original-binary"), 0600); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	expectedDigests, _ := HashFileDual(binPath)

	priv, _ := pqc.GenerateMLDSA87()
	pub, _ := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())
	wrongPriv, _ := pqc.GenerateMLDSA87()
	wrongPub, _ := pqc.VerifyingKeyFromMLDSA87(wrongPriv.PublicKey())

	doc := NewOpenVEXDocument("fail-closed-test")
	dsseBytes, err := SignOpenVEX(doc, SignedVEXOptions{
		ArtifactPath: binPath,
		PrivateKey:   priv,
	})
	if err != nil {
		t.Fatalf("SignOpenVEX: %v", err)
	}

	// Wrong public key
	if _, err := VerifySignedOpenVEX(dsseBytes, wrongPub, expectedDigests); !errors.Is(err, ErrDSSEInvalidSignature) {
		t.Errorf("expected ErrDSSEInvalidSignature for wrong key, got: %v", err)
	}

	// Wrong subject digest (SHA-512 wrong, SHA-256 right -> MUST fail closed!)
	splitDigestsA := pqc.DualDigests{SHA512: strings.Repeat("a", 128), SHA256: expectedDigests.SHA256}
	if _, err := VerifySignedOpenVEX(dsseBytes, pub, splitDigestsA); !errors.Is(err, ErrSubjectDigestMismatch) {
		t.Errorf("expected ErrSubjectDigestMismatch for split sha512 mismatch, got: %v", err)
	}

	// Wrong subject digest (SHA-512 right, SHA-256 wrong -> MUST fail closed!)
	splitDigestsB := pqc.DualDigests{SHA512: expectedDigests.SHA512, SHA256: strings.Repeat("b", 64)}
	if _, err := VerifySignedOpenVEX(dsseBytes, pub, splitDigestsB); !errors.Is(err, ErrSubjectDigestMismatch) {
		t.Errorf("expected ErrSubjectDigestMismatch for split sha256 mismatch, got: %v", err)
	}

	// Unsigned raw OpenVEX document
	rawVEX, _ := doc.ToJSON()
	if _, err := VerifySignedOpenVEX(rawVEX, pub, expectedDigests); !errors.Is(err, ErrDSSEInvalidSignature) {
		t.Errorf("expected ErrDSSEInvalidSignature for unsigned VEX, got: %v", err)
	}

	// Symlink artifact refused
	linkPath := filepath.Join(tmpDir, "symlink-bin")
	if err := os.Symlink(binPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := SignOpenVEX(doc, SignedVEXOptions{ArtifactPath: linkPath, PrivateKey: priv}); err == nil {
		t.Error("expected symlink artifact to be rejected fail-closed")
	}

	// Legacy SHA-256-only VEX signed with ML-DSA-87 passes non-strict, fails strict!
	legacyStmt := &InTotoVEXStatement{
		Type: InTotoStatementTypeV1,
		Subject: []ResourceDescriptor{
			{Name: "app", Digest: DigestSet{"sha256": expectedDigests.SHA256}},
		},
		PredicateType: OpenVEXPredicateType,
		Predicate:     doc,
	}
	legacyPayload, _ := json.Marshal(legacyStmt)
	legacySig, _ := pqc.SignMLDSA87(priv, ComputePAE(DSSEPayloadTypeInToto, legacyPayload))
	legacyEnv, _ := json.Marshal(&DSSEEnvelope{
		PayloadType: DSSEPayloadTypeInToto,
		Payload:     base64.StdEncoding.EncodeToString(legacyPayload),
		Signatures:  []DSSESignature{{KeyID: pub.KeyID(), Sig: base64.StdEncoding.EncodeToString(legacySig)}},
	})
	t.Setenv(pqc.CNSA2StrictEnv, "")
	if _, err := VerifySignedOpenVEXWithOptions(legacyEnv, VerifyVEXOptions{
		PublicKey:       pub,
		ExpectedDigests: expectedDigests,
		CNSA2Strict:     false,
	}); err != nil {
		t.Fatalf("expected non-strict SHA-256-only VEX to verify during migration, got: %v", err)
	}
	if _, err := VerifySignedOpenVEXWithOptions(legacyEnv, VerifyVEXOptions{
		PublicKey:       pub,
		ExpectedDigests: expectedDigests,
		CNSA2Strict:     true,
	}); !errors.Is(err, pqc.ErrLegacyRejectedStrict) {
		t.Fatalf("expected ErrLegacyRejectedStrict for SHA-256-only VEX in strict mode, got: %v", err)
	}
}
