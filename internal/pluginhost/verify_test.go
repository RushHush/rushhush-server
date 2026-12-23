package pluginhost

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"testing"
)

func sampleIndexEntry(t *testing.T) IndexEntry {
	t.Helper()
	var idx struct {
		Plugins []struct {
			ID          string   `json:"id"`
			Version     string   `json:"version"`
			APIVersion  int      `json:"apiVersion"`
			Kind        string   `json:"kind"`
			Platforms   []string `json:"platforms"`
			Permissions []string `json:"permissions"`
			KeyID       string   `json:"keyId"`
			SHA256      string   `json:"sha256"`
			Size        int64    `json:"size"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal(readFixture(t, "registry-index/valid/official-sample.json"), &idx); err != nil {
		t.Fatal(err)
	}
	for _, p := range idx.Plugins {
		if p.ID == "community.room-bot" {
			return IndexEntry{ID: p.ID, Version: p.Version, APIVersion: p.APIVersion, Kind: p.Kind, Platforms: p.Platforms,
				Permissions: p.Permissions, KeyID: p.KeyID, SHA256: p.SHA256, Size: p.Size}
		}
	}
	t.Fatal("room-bot entry missing")
	return IndexEntry{}
}

// TestVerifierVectors ports check_verifier() of rushhush-docs
// scripts/validate_plugin_specs.py: every vector must yield the exact error code.
func TestVerifierVectors(t *testing.T) {
	_, pub, kid := testKey(t)
	files := samplePackageFiles(t)
	good := buildZip(t, files)
	// The committed reference package (built by the docs script) must be byte-identical
	// in content semantics and match the official sample index entry digest.
	reference := readFixture(t, "community.room-bot-0.1.0.rhplugin")
	entry := sampleIndexEntry(t)

	base := VerifyOptions{Host: HostDesktop, HostVersion: "0.2.0", TrustedKeys: map[string]ed25519.PublicKey{kid: pub}}
	with := func(f func(*VerifyOptions)) VerifyOptions {
		o := base
		f(&o)
		return o
	}

	manifest := files["manifest.json"]
	sigFile := files["signature.json"]
	var sig map[string]any
	if err := json.Unmarshal(sigFile, &sig); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(sig["signature"].(string))
	// malleated signature: S' = S + L still fits in 32 bytes
	l, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	sLE := append([]byte(nil), raw[32:]...)
	reverse(sLE)
	s := new(big.Int).Add(new(big.Int).SetBytes(sLE), l)
	sBytes := s.FillBytes(make([]byte, 32))
	reverse(sBytes)
	mal := append(append([]byte(nil), raw[:32]...), sBytes...)
	malleated := cloneMap(sig)
	malleated["signature"] = base64.StdEncoding.EncodeToString(mal)
	mismatch := cloneMap(sig)
	mismatch["keyId"] = "sha256:" + string(bytes.Repeat([]byte("0"), 64))

	badEntry := entry
	badEntry.SHA256 = string(bytes.Repeat([]byte("0"), 64))
	idEntry := entry
	idEntry.ID = "community.other"
	permEntry := entry
	permEntry.Permissions = []string{"net.http"}

	vectors := []struct {
		label string
		data  []byte
		opts  VerifyOptions
		code  string
	}{
		{"valid", good, base, ""},
		{"valid-reference", reference, base, ""},
		{"valid+index", reference, with(func(o *VerifyOptions) { o.IndexEntry = &entry }), ""},
		{"valid-server-host", good, with(func(o *VerifyOptions) { o.Host = HostServer }), ""},
		{"tampered-payload", buildZip(t, withFiles(files, map[string][]byte{"plugin.wasm": []byte("\x00asm\x01\x00\x00\x00\x00")})), base, CodeHashMismatch},
		{"extra-file", buildZip(t, withFiles(files, map[string][]byte{"evil.bin": []byte("x")})), base, CodeFileSetMismatch},
		{"missing-file", buildZip(t, withFiles(files, nil, "plugin.wasm")), base, CodeFileSetMismatch},
		{"tampered-manifest", buildZip(t, withFiles(files, map[string][]byte{"manifest.json": bytes.Replace(manifest, []byte(`"0.1.0"`), []byte(`"9.9.9"`), 1)})), base, CodeSignatureInvalid},
		{"unsigned", buildZip(t, withFiles(files, nil, "signature.json")), base, CodeSignatureMissing},
		{"untrusted-key", good, with(func(o *VerifyOptions) { o.TrustedKeys = nil }), CodeSignatureUntrusted},
		{"revoked-key", good, with(func(o *VerifyOptions) { o.RevokedKeys = map[string]bool{kid: true} }), CodeSignatureKeyRevoked},
		{"revoked-key-dev", good, with(func(o *VerifyOptions) { o.RevokedKeys = map[string]bool{kid: true}; o.DevMode = true }), CodeSignatureKeyRevoked},
		{"malleable-signature", buildZip(t, withFiles(files, map[string][]byte{"signature.json": mustJSON(t, malleated)})), base, CodeSignatureInvalid},
		{"keyid-mismatch", buildZip(t, withFiles(files, map[string][]byte{"signature.json": mustJSON(t, mismatch)})), base, CodeSignatureInvalid},
		{"zip-slip", buildZip(t, withFiles(files, map[string][]byte{"../evil.txt": []byte("x")})), base, CodePackageUnsafePath},
		{"absolute-path", buildZip(t, withFiles(files, map[string][]byte{"/etc/passwd": []byte("x")})), base, CodePackageUnsafePath},
		{"backslash-path", buildZip(t, withFiles(files, map[string][]byte{`a\b.txt`: []byte("x")})), base, CodePackageUnsafePath},
		{"drive-path", buildZip(t, withFiles(files, map[string][]byte{"C:/x.txt": []byte("x")})), base, CodePackageUnsafePath},
		{"case-collision", buildZip(t, withFiles(files, map[string][]byte{"Plugin.WASM": []byte("x")})), base, CodePackageUnsafePath},
		{"not-a-zip", []byte("PK nope"), base, CodePackageInvalid},
		{"no-manifest", buildZip(t, withFiles(files, nil, "manifest.json")), base, CodePackageInvalid},
		{"no-hashes", buildZip(t, withFiles(files, nil, "hashes.json")), base, CodePackageInvalid},
		{"web-host", good, with(func(o *VerifyOptions) { o.Host = "web" }), CodePlatformUnsupported},
		{"host-too-old", good, with(func(o *VerifyOptions) { o.HostVersion = "0.1.9" }), CodeVersionIncompatible},
		{"host-prerelease-too-old", good, with(func(o *VerifyOptions) { o.HostVersion = "0.2.0-dev" }), CodeVersionIncompatible},
		{"index-sha-mismatch", reference, with(func(o *VerifyOptions) { o.IndexEntry = &badEntry }), CodeHashMismatch},
		{"index-id-mismatch", reference, with(func(o *VerifyOptions) { o.IndexEntry = &idEntry }), CodeIndexMismatch},
		{"index-perm-mismatch", reference, with(func(o *VerifyOptions) { o.IndexEntry = &permEntry }), CodeIndexMismatch},
		{"float-in-manifest", buildZip(t, withFiles(files, map[string][]byte{"manifest.json": bytes.Replace(manifest, []byte(`"apiVersion": 2`), []byte(`"apiVersion": 2.0`), 1)})), base, CodeManifestInvalid},
		{"api-version-3", buildZip(t, withFiles(files, map[string][]byte{"manifest.json": bytes.Replace(manifest, []byte(`"apiVersion": 2`), []byte(`"apiVersion": 3`), 1)})), base, CodeAPIVersionUnsupported},
		{"bad-hashes-json", buildZip(t, withFiles(files, map[string][]byte{"hashes.json": []byte(`{"schemaVersion":1}`)})), base, CodeHashesInvalid},
		{"bad-signature-json", buildZip(t, withFiles(files, map[string][]byte{"signature.json": []byte(`{"schemaVersion":1,"schemaVersion":1}`)})), base, CodeSignatureInvalid},
		{"too-large", make([]byte, maxPackageBytes+1), base, CodePackageTooLarge},
	}
	for _, v := range vectors {
		res, err := VerifyPackageBytes(v.data, v.opts)
		got := CodeOf(err)
		if err != nil && got == "" {
			t.Errorf("%s: non-spec error %v", v.label, err)
			continue
		}
		if got != v.code {
			t.Errorf("%s: got %q (%v), want %q", v.label, got, err, v.code)
			continue
		}
		if v.code == "" && res.SignatureStatus != SignatureVerified {
			t.Errorf("%s: signatureStatus=%s, want verified", v.label, res.SignatureStatus)
		}
	}

	// developer mode relaxations
	res, err := VerifyPackageBytes(buildZip(t, withFiles(files, nil, "signature.json")), with(func(o *VerifyOptions) { o.DevMode = true }))
	if err != nil || res.SignatureStatus != SignatureUnsigned {
		t.Errorf("dev-mode unsigned: %v %+v", err, res)
	}
	res, err = VerifyPackageBytes(good, with(func(o *VerifyOptions) { o.TrustedKeys = nil; o.DevMode = true }))
	if err != nil || res.SignatureStatus != SignatureUntrusted {
		t.Errorf("dev-mode untrusted: %v %+v", err, res)
	}
	// dev mode never relaxes an invalid signature or a digest mismatch
	if _, err := VerifyPackageBytes(buildZip(t, withFiles(files, map[string][]byte{"signature.json": mustJSON(t, malleated)})), with(func(o *VerifyOptions) { o.DevMode = true })); CodeOf(err) != CodeSignatureInvalid {
		t.Errorf("dev-mode malleable: %v", err)
	}
	if _, err := VerifyPackageBytes(buildZip(t, withFiles(files, map[string][]byte{"plugin.wasm": []byte("\x00asm\x01\x00\x00\x00\x00")})), with(func(o *VerifyOptions) { o.DevMode = true })); CodeOf(err) != CodeHashMismatch {
		t.Errorf("dev-mode tampered payload: %v", err)
	}
}

func TestParseTrustedKey(t *testing.T) {
	_, pub, kid := testKey(t)
	b64 := base64.StdEncoding.EncodeToString(pub)
	for _, s := range []string{b64, kid + "=" + b64, "  " + b64 + " "} {
		id, k, err := ParseTrustedKey(s)
		if err != nil || id != kid || !bytes.Equal(k, pub) {
			t.Errorf("ParseTrustedKey(%q) = %s, %v", s, id, err)
		}
	}
	for _, s := range []string{"", "nope", "sha256:" + string(bytes.Repeat([]byte("0"), 64)) + "=" + b64, base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, _, err := ParseTrustedKey(s); err == nil {
			t.Errorf("ParseTrustedKey(%q) accepted", s)
		}
	}
}

func TestVerifierNegativeAndLyingSize(t *testing.T) {
	if _, err := VerifyPackage(bytes.NewReader(nil), -1, VerifyOptions{}); CodeOf(err) != CodePackageInvalid {
		t.Fatalf("negative size: %v", err)
	}
	// Spec §2.3: central directory size must match hashes.json size (cannot claim tiny
	// central directory size to bypass zip-bomb limits while hashes.json declares more).
	src := &pkgSource{
		files: map[string]*pkgEntry{
			"manifest.json": {name: "manifest.json", size: 2, open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader([]byte("{}"))), nil }},
		},
	}
	e := &pkgEntry{
		name: "plugin.wasm",
		size: 4, // central directory claims 4 bytes
		open: func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("A"), 1024))), nil
		},
	}
	if err := checkDigest(e, FileDigest{SHA256: "0000000000000000000000000000000000000000000000000000000000000000", Size: 1024}); CodeOf(err) != CodeHashMismatch {
		t.Fatalf("lying central dir size: %v", err)
	}
	// Also test readSmallJSON rejects entry whose actual stream exceeds header size.
	src.files["manifest.json"] = &pkgEntry{
		name: "manifest.json",
		size: 2,
		open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader([]byte(`{"a":1}`))), nil },
	}
	if _, err := readSmallJSON(src, "manifest.json", CodeManifestInvalid); CodeOf(err) != CodeManifestInvalid {
		t.Fatalf("lying json size: %v", err)
	}
}

func TestDefaultOptionsNeverTrustTestKey(t *testing.T) {
	ref := readFixture(t, "community.room-bot-0.1.0.rhplugin")
	if _, err := VerifyPackageBytes(ref, VerifyOptions{Host: HostServer, HostVersion: "0.2.0"}); CodeOf(err) != CodeSignatureUntrusted {
		t.Fatalf("default VerifyOptions must NOT trust spec test key, got %v", err)
	}
}

func reverse(b []byte) {
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
}

func cloneMap(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}
