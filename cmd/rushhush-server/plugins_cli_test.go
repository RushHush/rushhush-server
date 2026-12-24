package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/rushhush/rushhush-server/internal/api"
	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/pluginhost"
	"gopkg.in/yaml.v3"
)

func buildCLITestPackage(t *testing.T, priv ed25519.PrivateKey, id, version string, tamper bool) ([]byte, string, string) {
	t.Helper()
	wasmBytes, err := os.ReadFile(filepath.Join("..", "..", "internal", "pluginhost", "testdata", "wasm", "events.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	manifestMap := map[string]any{
		"apiVersion":  2,
		"entrypoint":  "plugin.wasm",
		"id":          id,
		"kind":        "wasm",
		"name":        "CLI " + id,
		"permissions": []string{"message.read", "message.send", "storage.kv"},
		"platforms":   []string{"server"},
		"version":     version,
	}
	manifestBytes, _ := json.Marshal(manifestMap)
	payload := map[string][]byte{
		"manifest.json": manifestBytes,
		"plugin.wasm":   wasmBytes,
	}
	hFiles := map[string]any{}
	for n, b := range payload {
		s := sha256.Sum256(b)
		hFiles[n] = map[string]any{"sha256": hex.EncodeToString(s[:]), "size": int64(len(b))}
	}
	hashesMap := map[string]any{
		"algorithm":     "sha256",
		"files":         hFiles,
		"schemaVersion": 1,
	}
	hashesBytes, _ := json.Marshal(hashesMap)

	pub := priv.Public().(ed25519.PublicKey)
	keyID := pluginhost.KeyID(pub)
	signedAt := "2026-12-24T12:00:00Z"
	canon, _ := json.Marshal(map[string]any{
		"hashes":   hashesMap,
		"keyId":    keyID,
		"manifest": manifestMap,
		"signedAt": signedAt,
	})
	sig := ed25519.Sign(priv, append([]byte("RushHush-Plugin-Signature-v1\n"), canon...))
	sigBytes, _ := json.Marshal(map[string]any{
		"algorithm":     "ed25519",
		"keyId":         keyID,
		"publicKey":     base64.StdEncoding.EncodeToString(pub),
		"schemaVersion": 1,
		"signature":     base64.StdEncoding.EncodeToString(sig),
		"signedAt":      signedAt,
	})
	all := map[string][]byte{
		"manifest.json":  manifestBytes,
		"plugin.wasm":    wasmBytes,
		"hashes.json":    hashesBytes,
		"signature.json": sigBytes,
	}
	if tamper {
		bad := append([]byte(nil), all["plugin.wasm"]...)
		bad[len(bad)-1] ^= 0xff
		all["plugin.wasm"] = bad
	}

	names := make([]string, 0, len(all))
	for n := range all {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range names {
		fh := &zip.FileHeader{
			Name:           n,
			Method:         zip.Store,
			Modified:       time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC),
			CreatorVersion: 3<<8 | 20,
			ExternalAttrs:  0o100644 << 16,
		}
		w, _ := zw.CreateHeader(fh)
		_, _ = w.Write(all[n])
	}
	_ = zw.Close()
	pkg := buf.Bytes()
	sum := sha256.Sum256(pkg)
	return pkg, hex.EncodeToString(sum[:]), keyID
}

func writeTestConfig(t *testing.T, dir string, cfg config.Config) string {
	t.Helper()
	raw, err := yaml.Marshal(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runCLI(t *testing.T, cfgPath string, args ...string) (string, error) {
	t.Helper()
	var out, errBuf bytes.Buffer
	full := append([]string{"-config", cfgPath}, args...)
	err := runPluginsCLIWithIO(cfgPath, full, &out, &errBuf)
	return out.String(), err
}

func TestPluginsCLILocalRoundtrip(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keyID := pluginhost.KeyID(pub)
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	cfg := config.Default()
	cfg.Server.DataDir = dir
	cfg.WasmPlugins.Enabled = true
	cfg.WasmPlugins.Interpreter = true
	cfg.Plugins.TrustedPublicKeys = []string{pubB64}
	cfgPath := writeTestConfig(t, dir, cfg)

	pkgBytes, _, _ := buildCLITestPackage(t, priv, "rushhush.cli-demo", "1.0.0", false)
	pkgPath := filepath.Join(dir, "rushhush.cli-demo-1.0.0.rhplugin")
	if err := os.WriteFile(pkgPath, pkgBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Empty list
	out, err := runCLI(t, cfgPath, "list")
	if err != nil || !strings.Contains(out, "No server wasm plugins installed") {
		t.Fatalf("expected empty list, got err=%v out=%q", err, out)
	}

	// Install local file
	out, err = runCLI(t, cfgPath, "install", pkgPath)
	if err != nil || !strings.Contains(out, "Installed rushhush.cli-demo@1.0.0") || !strings.Contains(out, keyID) {
		t.Fatalf("install local failed: err=%v out=%q", err, out)
	}

	// List shows disabled
	out, err = runCLI(t, cfgPath, "list")
	if err != nil || !strings.Contains(out, "rushhush.cli-demo") || !strings.Contains(out, "disabled") {
		t.Fatalf("list after install unexpected: err=%v out=%q", err, out)
	}

	// Enable
	out, err = runCLI(t, cfgPath, "enable", "rushhush.cli-demo")
	if err != nil || !strings.Contains(out, "Enabled rushhush.cli-demo") {
		t.Fatalf("enable failed: err=%v out=%q", err, out)
	}
	out, err = runCLI(t, cfgPath, "list")
	if err != nil || !strings.Contains(out, "enabled") {
		t.Fatalf("list after enable unexpected: err=%v out=%q", err, out)
	}

	// Disable
	out, err = runCLI(t, cfgPath, "disable", "rushhush.cli-demo")
	if err != nil || !strings.Contains(out, "Disabled rushhush.cli-demo") {
		t.Fatalf("disable failed: err=%v out=%q", err, out)
	}

	// Remove
	out, err = runCLI(t, cfgPath, "remove", "rushhush.cli-demo")
	if err != nil || !strings.Contains(out, "Removed rushhush.cli-demo") {
		t.Fatalf("remove failed: err=%v out=%q", err, out)
	}
	out, err = runCLI(t, cfgPath, "list")
	if err != nil || !strings.Contains(out, "No server wasm plugins installed") {
		t.Fatalf("expected empty list after remove, got err=%v out=%q", err, out)
	}
}

func TestPluginsCLIRegistryAndTrustUnion(t *testing.T) {
	dir := t.TempDir()
	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	key1 := pluginhost.KeyID(pub1)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	key2 := pluginhost.KeyID(pub2)
	revPub, revPriv, _ := ed25519.GenerateKey(rand.Reader)
	revKey := pluginhost.KeyID(revPub)
	_, untrustedPriv, _ := ed25519.GenerateKey(rand.Reader)

	p1, sha1, _ := buildCLITestPackage(t, priv1, "rushhush.from-plugins", "1.0.0", false)
	p2, sha2, _ := buildCLITestPackage(t, priv2, "rushhush.from-wasm", "2.1.0", false)
	pRev, shaRev, keyRev := buildCLITestPackage(t, revPriv, "rushhush.revoked", "1.0.0", false)
	pUnt, shaUnt, keyUnt := buildCLITestPackage(t, untrustedPriv, "rushhush.untrusted", "1.0.0", false)
	pTamp, shaTamp, _ := buildCLITestPackage(t, priv1, "rushhush.tampered", "1.0.0", true)
	_ = keyRev

	mux := http.NewServeMux()
	mux.HandleFunc("GET /p1.rhplugin", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(p1) })
	mux.HandleFunc("GET /p2.rhplugin", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(p2) })
	mux.HandleFunc("GET /prev.rhplugin", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(pRev) })
	mux.HandleFunc("GET /punt.rhplugin", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(pUnt) })
	mux.HandleFunc("GET /ptamp.rhplugin", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(pTamp) })
	mux.HandleFunc("GET /index.json", func(w http.ResponseWriter, _ *http.Request) {
		idx := api.PluginRegistryFullIndex{
			SchemaVersion: 1,
			RegistryName:  "CLI Test Registry",
			UpdatedAt:     "2026-12-24T12:00:00Z",
			Plugins: []api.PluginRegistryFullEntry{
				{ID: "rushhush.from-plugins", Name: "P1", Version: "1.0.0", APIVersion: 2, Kind: "wasm", Platforms: []string{"server"}, Permissions: []string{"message.read", "message.send", "storage.kv"}, DownloadURL: "p1.rhplugin", SHA256: sha1, Size: int64(len(p1)), KeyID: key1},
				{ID: "rushhush.from-wasm", Name: "P2", Version: "2.1.0", APIVersion: 2, Kind: "wasm", Platforms: []string{"server"}, Permissions: []string{"message.read", "message.send", "storage.kv"}, DownloadURL: "p2.rhplugin", SHA256: sha2, Size: int64(len(p2)), KeyID: key2},
				{ID: "rushhush.revoked", Name: "Rev", Version: "1.0.0", APIVersion: 2, Kind: "wasm", Platforms: []string{"server"}, Permissions: []string{"message.read", "message.send", "storage.kv"}, DownloadURL: "prev.rhplugin", SHA256: shaRev, Size: int64(len(pRev)), KeyID: revKey},
				{ID: "rushhush.untrusted", Name: "Unt", Version: "1.0.0", APIVersion: 2, Kind: "wasm", Platforms: []string{"server"}, Permissions: []string{"message.read", "message.send", "storage.kv"}, DownloadURL: "punt.rhplugin", SHA256: shaUnt, Size: int64(len(pUnt)), KeyID: keyUnt},
				{ID: "rushhush.tampered", Name: "Tamp", Version: "1.0.0", APIVersion: 2, Kind: "wasm", Platforms: []string{"server"}, Permissions: []string{"message.read", "message.send", "storage.kv"}, DownloadURL: "ptamp.rhplugin", SHA256: shaTamp, Size: int64(len(pTamp)), KeyID: key1},
			},
		}
		_ = json.NewEncoder(w).Encode(idx)
	})
	regSrv := httptest.NewServer(mux)
	t.Cleanup(regSrv.Close)

	cfg := config.Default()
	cfg.Server.DataDir = dir
	cfg.WasmPlugins.Enabled = true
	cfg.WasmPlugins.Interpreter = true
	cfg.Plugins.RegistryURL = regSrv.URL + "/index.json"
	cfg.Plugins.TrustedPublicKeys = []string{base64.StdEncoding.EncodeToString(pub1)}
	cfg.WasmPlugins.TrustedPublicKeys = []string{base64.StdEncoding.EncodeToString(pub2), base64.StdEncoding.EncodeToString(revPub)}
	cfg.WasmPlugins.RevokedKeyIDs = []string{revKey}
	cfgPath := writeTestConfig(t, dir, cfg)

	// Trusted via cfg.Plugins.TrustedPublicKeys
	out, err := runCLI(t, cfgPath, "install", "rushhush.from-plugins")
	if err != nil || !strings.Contains(out, "Installed rushhush.from-plugins@1.0.0") {
		t.Fatalf("expected p1 install ok, got err=%v out=%q", err, out)
	}

	// Trusted via cfg.WasmPlugins.TrustedPublicKeys with explicit @version
	out, err = runCLI(t, cfgPath, "install", "rushhush.from-wasm@2.1.0")
	if err != nil || !strings.Contains(out, "Installed rushhush.from-wasm@2.1.0") {
		t.Fatalf("expected p2 install ok, got err=%v out=%q", err, out)
	}

	// Revoked rejected even though in TrustedPublicKeys
	if _, err := runCLI(t, cfgPath, "install", "rushhush.revoked"); err == nil || !strings.Contains(err.Error(), "PLUGIN_SIGNATURE_KEY_REVOKED") {
		t.Fatalf("expected revoked error, got %v", err)
	}

	// Untrusted rejected
	if _, err := runCLI(t, cfgPath, "install", "rushhush.untrusted"); err == nil || !strings.Contains(err.Error(), "PLUGIN_SIGNATURE_UNTRUSTED_KEY") {
		t.Fatalf("expected untrusted error, got %v", err)
	}

	// Tampered rejected
	if _, err := runCLI(t, cfgPath, "install", "rushhush.tampered"); err == nil || !strings.Contains(err.Error(), "PLUGIN_HASH_MISMATCH") {
		t.Fatalf("expected tampered hash mismatch, got %v", err)
	}
}
