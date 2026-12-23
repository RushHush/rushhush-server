package pluginhost

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

const fixtureDir = "testdata/plugin-v2"

func readFixture(t testing.TB, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtureDir, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// testKey returns the spec TEST-ONLY signing key from test-key.json.
func testKey(t testing.TB) (ed25519.PrivateKey, ed25519.PublicKey, string) {
	t.Helper()
	var tk struct {
		KeyID     string `json:"keyId"`
		PublicKey string `json:"publicKey"`
		SeedHex   string `json:"seedHex"`
	}
	if err := json.Unmarshal(readFixture(t, "test-key.json"), &tk); err != nil {
		t.Fatal(err)
	}
	seed, err := hex.DecodeString(tk.SeedHex)
	if err != nil {
		t.Fatal(err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	if base64.StdEncoding.EncodeToString(pub) != tk.PublicKey || KeyID(pub) != tk.KeyID {
		t.Fatal("test-key.json is inconsistent")
	}
	return priv, pub, tk.KeyID
}

// buildZip mirrors build_package() of rushhush-docs scripts/validate_plugin_specs.py:
// sorted entries, STORED, fixed timestamp, Unix creator, 0100644 attributes. Names
// are written verbatim so adversarial names can be tested.
func buildZip(t testing.TB, files map[string][]byte) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range names {
		fh := &zip.FileHeader{
			Name:     n,
			Method:   zip.Store,
			Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC),
		}
		fh.CreatorVersion = 3<<8 | 20
		fh.ExternalAttrs = 0o100644 << 16
		w, err := zw.CreateHeader(fh)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(files[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// samplePackageFiles returns the docs signed sample package members.
func samplePackageFiles(t testing.TB) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, n := range []string{"manifest.json", "hashes.json", "signature.json", "plugin.wasm"} {
		out[n] = readFixture(t, "signed-package/"+n)
	}
	return out
}

func withFiles(base map[string][]byte, extra map[string][]byte, drop ...string) map[string][]byte {
	out := map[string][]byte{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	for _, d := range drop {
		delete(out, d)
	}
	return out
}

// signedPackage builds and signs a package around payload files (manifest.json
// included) using priv. sign=false omits signature.json.
func signedPackage(t testing.TB, priv ed25519.PrivateKey, payload map[string][]byte, sign bool) []byte {
	t.Helper()
	files := map[string]any{}
	for n, b := range payload {
		sum := sha256.Sum256(b)
		files[n] = map[string]any{"sha256": hex.EncodeToString(sum[:]), "size": int64(len(b))}
	}
	hashes := map[string]any{"schemaVersion": int64(1), "algorithm": "sha256", "files": files}
	hashesJSON, err := canonicalJSON(hashes)
	if err != nil {
		t.Fatal(err)
	}
	all := withFiles(payload, map[string][]byte{"hashes.json": hashesJSON})
	if sign {
		mraw, err := parseStrictJSON(payload["manifest.json"])
		if err != nil {
			t.Fatal(err)
		}
		pub := priv.Public().(ed25519.PublicKey)
		kid := KeyID(pub)
		signedAt := "2026-12-23T12:00:00Z"
		hraw, _ := parseStrictJSON(hashesJSON)
		canon, err := canonicalJSON(map[string]any{"hashes": hraw, "keyId": kid, "manifest": mraw, "signedAt": signedAt})
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(priv, append([]byte(signingDomain), canon...))
		sigJSON, _ := json.MarshalIndent(map[string]any{
			"schemaVersion": 1,
			"algorithm":     "ed25519",
			"keyId":         kid,
			"publicKey":     base64.StdEncoding.EncodeToString(pub),
			"signedAt":      signedAt,
			"signature":     base64.StdEncoding.EncodeToString(sig),
		}, "", "  ")
		all["signature.json"] = sigJSON
	}
	return buildZip(t, all)
}

func wasmFixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "wasm", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// wasmManifest returns a minimal server wasm manifest.
func wasmManifest(id, version string, perms []string, extra map[string]any) []byte {
	m := map[string]any{
		"id":         id,
		"name":       "Test " + id,
		"version":    version,
		"apiVersion": 2,
		"kind":       "wasm",
		"platforms":  []string{"server"},
		"entrypoint": "plugin.wasm",
	}
	if perms != nil {
		m["permissions"] = perms
	}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return b
}
