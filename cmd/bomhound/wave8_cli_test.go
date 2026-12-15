package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/bomhound/internal/cache"
	"github.com/bonjoski/bomhound/pkg/cra"
	"github.com/bonjoski/bomhound/pkg/pqc"
	"github.com/bonjoski/bomhound/pkg/vex"
)

func TestHelpAndSubcommandsRouteToStdoutExitZero(t *testing.T) {
	cases := [][]string{
		{"doctor", "--help"},
		{"cache", "--help"},
		{"completion", "--help"},
		{"enrich", "-h"},
		{"vex", "--help"},
		{"bundle", "--help"},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		code := runCLI(args, strings.NewReader(""), &stdout, &stderr)
		if code != 0 || stderr.Len() != 0 || stdout.Len() == 0 {
			t.Fatalf("%v: expected exit 0 stdout only, got code=%d stdout=%d stderr=%q", args, code, stdout.Len(), stderr.String())
		}
	}
}

func TestVEX_DefaultStrictAndExplicitEphemeralKey(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "app")
	if err := os.WriteFile(bin, []byte("test-binary"), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. vex --sign without --key, LOCKSMITH_SOCKET, or --ephemeral-key MUST fail closed exit 2.
	t.Setenv("LOCKSMITH_SOCKET", "")
	var out1, err1 bytes.Buffer
	code := runCLI([]string{"vex", "--sign", "--binary", bin, "--json"}, strings.NewReader(""), &out1, &err1)
	if code != 2 || out1.Len() != 0 || !strings.Contains(err1.String(), "BOMHOUND_VEX_KEY_REQUIRED") {
		t.Fatalf("expected exit 2 BOMHOUND_VEX_KEY_REQUIRED, got code=%d out=%q err=%q", code, out1.String(), err1.String())
	}

	// 2. vex --sign with explicit --ephemeral-key succeeds and emits JSON summary.
	vexPath := filepath.Join(tmp, "app.vex.dsse.json")
	pubPath := filepath.Join(tmp, "app.pub")
	var out2, err2 bytes.Buffer
	code = runCLI([]string{"vex", "--sign", "--binary", bin, "--ephemeral-key", "--pubkey-out", pubPath, "--output", vexPath, "--json"}, strings.NewReader(""), &out2, &err2)
	if code != 0 {
		t.Fatalf("expected --ephemeral-key sign exit 0, got %d stderr=%q", code, err2.String())
	}
	var signReport map[string]any
	if err := json.Unmarshal(out2.Bytes(), &signReport); err != nil {
		t.Fatalf("invalid sign JSON: %v (%q)", err, out2.String())
	}
	if signReport["status"] != "signed" || signReport["ephemeral"] != true {
		t.Fatalf("unexpected sign JSON: %v", signReport)
	}

	// 3. Legacy Ed25519 signature MUST be rejected by default on vex --verify.
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPubDER, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	edPubPath := filepath.Join(tmp, "ed.pub")
	if err := os.WriteFile(edPubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edPubDER}), 0644); err != nil {
		t.Fatal(err)
	}
	sum256 := sha256.Sum256([]byte("test-binary"))
	stmt := vex.InTotoVEXStatement{
		Type: vex.InTotoStatementTypeV1,
		Subject: []vex.ResourceDescriptor{{
			Name:   "app",
			Digest: vex.DigestSet{"sha256": string(pqc.DualBytesDigests([]byte("test-binary")).SHA256)},
		}},
		PredicateType: vex.OpenVEXPredicateType,
		Predicate:     vex.NewOpenVEXDocument("test"),
	}
	_ = sum256
	payload, _ := json.Marshal(stmt)
	sig := ed25519.Sign(edPriv, vex.ComputePAE(vex.DSSEPayloadTypeInToto, payload))
	envBytes, _ := json.Marshal(vex.DSSEEnvelope{
		PayloadType: vex.DSSEPayloadTypeInToto,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []vex.DSSESignature{{KeyID: "legacy", Sig: base64.StdEncoding.EncodeToString(sig)}},
	})
	edVEXPath := filepath.Join(tmp, "legacy.vex.dsse.json")
	if err := os.WriteFile(edVEXPath, envBytes, 0600); err != nil {
		t.Fatal(err)
	}

	var out3, err3 bytes.Buffer
	code = runCLI([]string{"vex", "--verify", "--binary", bin, "--pubkey", edPubPath, "--json", edVEXPath}, strings.NewReader(""), &out3, &err3)
	if code != cra.ExitCodeDigestMismatch {
		t.Fatalf("expected default CNSA 2.0 to reject Ed25519 with exit %d, got %d err=%q", cra.ExitCodeDigestMismatch, code, err3.String())
	}

	// 4. --allow-legacy-ed25519 permits transition verify unless BOMHOUND_CNSA2_STRICT=1 is set.
	var out4, err4 bytes.Buffer
	code = runCLI([]string{"vex", "--verify", "--allow-legacy-ed25519", "--binary", bin, "--pubkey", edPubPath, "--json", edVEXPath}, strings.NewReader(""), &out4, &err4)
	if code != 0 || !strings.Contains(err4.String(), "WARN:") {
		t.Fatalf("expected --allow-legacy-ed25519 exit 0 with WARN stderr, got code=%d out=%q err=%q", code, out4.String(), err4.String())
	}

	t.Setenv("BOMHOUND_CNSA2_STRICT", "1")
	var out5, err5 bytes.Buffer
	code = runCLI([]string{"vex", "--verify", "--allow-legacy-ed25519", "--binary", bin, "--pubkey", edPubPath, "--json", edVEXPath}, strings.NewReader(""), &out5, &err5)
	if code != 2 {
		t.Fatalf("expected BOMHOUND_CNSA2_STRICT=1 to block --allow-legacy-ed25519 with exit 2, got %d err=%q", code, err5.String())
	}
}

func TestBundleVerify_RequiresBinaryByDefaultAndSupportsSkipAndJSON(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "demo")
	if err := os.WriteFile(bin, []byte("demo-bin"), 0600); err != nil {
		t.Fatal(err)
	}
	sbom := filepath.Join(tmp, "sbom.cdx.json")
	if err := os.WriteFile(sbom, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[]}`), 0600); err != nil {
		t.Fatal(err)
	}

	priv, err := pqc.GenerateMLDSA87()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := pqc.VerifyingKeyFromMLDSA87(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	privPEM, _ := vex.EncodeMLDSA87PrivateKeyPEM(priv)
	keyPath := filepath.Join(tmp, "rel.key")
	pubPath := filepath.Join(tmp, "rel.pub")
	if err := os.WriteFile(keyPath, privPEM, 0600); err != nil {
		t.Fatal(err)
	}
	pubPEM, _ := vex.EncodePublicKeyPEM(pub)
	if err := os.WriteFile(pubPath, pubPEM, 0644); err != nil {
		t.Fatal(err)
	}

	vexPath := filepath.Join(tmp, "demo.vex.dsse.json")
	if code := runVEX([]string{"--sign", "--binary", bin, "--key", keyPath, "--output", vexPath}); code != 0 {
		t.Fatalf("vex sign failed: %d", code)
	}

	// Unsigned SLSA is blocked unless --allow-unsigned-local, so generate signed SLSA statement.
	dig, _ := vex.HashFileDual(bin)
	slsaStmt, _ := json.Marshal(map[string]any{
		"_type":         vex.InTotoStatementTypeV1,
		"subject":       []map[string]any{{"name": "demo", "digest": map[string]string{"sha512": dig.SHA512, "sha256": dig.SHA256}}},
		"predicateType": cra.SLSAPredicateTypeV1,
		"predicate":     map[string]any{"buildDefinition": map[string]any{"buildType": "https://bonjoski.github.io/soulcaster/build/v1"}},
	})
	slsaSig, _ := pqc.SignMLDSA87(priv, vex.ComputePAE(vex.DSSEPayloadTypeInToto, slsaStmt))
	slsaEnv, _ := json.Marshal(vex.DSSEEnvelope{
		PayloadType: vex.DSSEPayloadTypeInToto,
		Payload:     base64.StdEncoding.EncodeToString(slsaStmt),
		Signatures:  []vex.DSSESignature{{KeyID: pub.KeyID(), Sig: base64.StdEncoding.EncodeToString(slsaSig)}},
	})
	slsaPath := filepath.Join(tmp, "demo.intoto.jsonl")
	if err := os.WriteFile(slsaPath, append(slsaEnv, '\n'), 0600); err != nil {
		t.Fatal(err)
	}

	bundlePath := filepath.Join(tmp, "demo-cra.tar.gz")
	var craOut, craErr bytes.Buffer
	if code := runCLI([]string{"bundle", "--cra", "--root", tmp, "--binary", bin, "--sbom", sbom, "--vex", vexPath, "--provenance", slsaPath, "--pubkey", pubPath, "--out", bundlePath, "--json"}, strings.NewReader(""), &craOut, &craErr); code != 0 {
		t.Fatalf("bundle --cra --json failed (%d): %s", code, craErr.String())
	}

	// Missing --binary MUST fail closed with exit 2 unless --skip-binary-check is set.
	var noBinOut, noBinErr bytes.Buffer
	code := runCLI([]string{"bundle", "--verify", "--pubkey", pubPath, "--json", bundlePath}, strings.NewReader(""), &noBinOut, &noBinErr)
	if code != 2 || !strings.Contains(noBinErr.String(), "BOMHOUND_BUNDLE_BINARY_REQUIRED") {
		t.Fatalf("expected exit 2 BOMHOUND_BUNDLE_BINARY_REQUIRED, got %d err=%q", code, noBinErr.String())
	}

	var skipOut, skipErr bytes.Buffer
	code = runCLI([]string{"bundle", "--verify", "--skip-binary-check", "--pubkey", pubPath, "--json", bundlePath}, strings.NewReader(""), &skipOut, &skipErr)
	if code != 0 || !strings.Contains(skipErr.String(), "WARN:") {
		t.Fatalf("expected --skip-binary-check exit 0 with WARN stderr, got code=%d out=%q err=%q", code, skipOut.String(), skipErr.String())
	}

	// BOMHOUND_CNSA2_STRICT=1 MUST block --skip-binary-check with exit 2.
	t.Setenv("BOMHOUND_CNSA2_STRICT", "1")
	var strictSkipOut, strictSkipErr bytes.Buffer
	code = runCLI([]string{"bundle", "--verify", "--skip-binary-check", "--pubkey", pubPath, "--json", bundlePath}, strings.NewReader(""), &strictSkipOut, &strictSkipErr)
	if code != 2 || !strings.Contains(strictSkipErr.String(), "BOMHOUND_STRICT_CONFLICT") {
		t.Fatalf("expected BOMHOUND_STRICT_CONFLICT on strict + --skip-binary-check, got %d err=%q", code, strictSkipErr.String())
	}

	// Negative test: empty cache dir on CleanDir fails closed without touching CWD.
	if _, cErr := cache.CleanDir(""); cErr == nil {
		t.Fatal("expected CleanDir(\"\") to fail closed")
	}

	// Negative test: enrich -i - --token-stdin returns exit 2 BOMHOUND_STDIN_COLLISION.
	var colOut, colErr bytes.Buffer
	code = runCLI([]string{"enrich", "--token-stdin", "-i", "-", "--json"}, strings.NewReader("{}"), &colOut, &colErr)
	if code != 2 || !strings.Contains(colErr.String(), "BOMHOUND_STDIN_COLLISION") {
		t.Fatalf("expected BOMHOUND_STDIN_COLLISION exit 2, got %d err=%q", code, colErr.String())
	}
}

func TestDoctorCacheCompletionAndDryRun(t *testing.T) {
	tmp := t.TempDir()
	cacheDir := filepath.Join(tmp, "cache")

	// Doctor --fix --json initializes XDG cache 0700 and outputs READY/DEGRADED JSON.
	var dOut, dErr bytes.Buffer
	code := runCLI([]string{"doctor", "--fix", "--cache-dir", cacheDir, "--json"}, strings.NewReader(""), &dOut, &dErr)
	if code != 0 {
		t.Fatalf("doctor --fix failed: code=%d err=%q", code, dErr.String())
	}
	var docJSON map[string]any
	if err := json.Unmarshal(dOut.Bytes(), &docJSON); err != nil {
		t.Fatalf("doctor JSON invalid: %v (%q)", err, dOut.String())
	}

	c := cache.New()
	if err := c.SetDirStore(cacheDir); err != nil {
		t.Fatal(err)
	}
	c.SetResolvedPURL("pkg:golang/example/foo@v1.0.0", "https://github.com/example/foo")

	var cOut, cErr bytes.Buffer
	if code := runCLI([]string{"cache", "inspect", "--dir", cacheDir, "--json"}, strings.NewReader(""), &cOut, &cErr); code != 0 {
		t.Fatalf("cache inspect failed: %d err=%q", code, cErr.String())
	}
	if !strings.Contains(cOut.String(), `"entry_count":1`) {
		t.Fatalf("expected entry_count:1 in cache inspect, got %q", cOut.String())
	}

	if code := runCLI([]string{"cache", "clean", "--dir", cacheDir, "--json"}, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); code != 0 {
		t.Fatal("cache clean failed")
	}

	// Completion scripts.
	for _, sh := range []string{"bash", "zsh", "fish"} {
		var shOut, shErr bytes.Buffer
		if code := runCLI([]string{"completion", sh}, strings.NewReader(""), &shOut, &shErr); code != 0 || shOut.Len() == 0 {
			t.Fatalf("completion %s failed: code=%d err=%q", sh, code, shErr.String())
		}
	}

	// enrich --offline --dry-run does NOT overwrite --in-place file.
	sbomPath := filepath.Join(tmp, "sbom.cdx.json")
	orig := `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[]}`
	if err := os.WriteFile(sbomPath, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}
	var eOut, eErr bytes.Buffer
	code = runCLI([]string{"enrich", "--offline", "--in-place", "--dry-run", "--json", "--input", sbomPath}, strings.NewReader(""), &eOut, &eErr)
	if code != 0 || !strings.Contains(eOut.String(), `"dry_run":true`) {
		t.Fatalf("enrich --dry-run failed: code=%d out=%q err=%q", code, eOut.String(), eErr.String())
	}
	after, _ := os.ReadFile(sbomPath)
	if string(after) != orig {
		t.Fatalf("enrich --dry-run mutated input file")
	}
}
