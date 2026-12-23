package config

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Public key of specs/fixtures/plugin-v2/test-key.json (rushhush-docs).
const testPubKey = "qB2YlhBo9XWWCqgIEwtG6uYdi8IYpquwwC8nh+i/lH0="
const testKeyID = "sha256:b8fb78af3ff9f41a5e9cf6c4ade3f2ea4bb5ec7e1d8df3cd59571c6781a13227"

func TestDefaultPluginsConfig(t *testing.T) {
	p := Default().Plugins
	if p.RegistryURL != DefaultPluginRegistryURL || DefaultPluginRegistryURL != "https://rushhush.github.io/rushhush-plugins/index.json" {
		t.Fatalf("unexpected default registry url %q", p.RegistryURL)
	}
	if p.TrustedPublicKeys == nil || len(p.TrustedPublicKeys) != 0 {
		t.Fatalf("expected empty non-nil trusted keys, got %#v", p.TrustedPublicKeys)
	}
	if p.AllowOfficialFallback {
		t.Fatal("allow_official_fallback must default to false")
	}
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	body = strings.ReplaceAll(body, "{{DATA}}", filepath.ToSlash(filepath.Join(dir, "data")))
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadOrInitWithoutPluginsBlockIsBackwardCompatible(t *testing.T) {
	path := writeConfig(t, "server:\n  name: Legacy\n  data_dir: \"{{DATA}}\"\n")
	cfg, _, err := LoadOrInit(path)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	if cfg.Server.Name != "Legacy" {
		t.Fatalf("server name not loaded: %q", cfg.Server.Name)
	}
	if cfg.Plugins.RegistryURL != DefaultPluginRegistryURL || len(cfg.Plugins.TrustedPublicKeys) != 0 || cfg.Plugins.AllowOfficialFallback {
		t.Fatalf("expected default plugins config, got %#v", cfg.Plugins)
	}
}

func TestLoadOrInitYAMLPluginsOverride(t *testing.T) {
	path := writeConfig(t, "server:\n  data_dir: \"{{DATA}}\"\nplugins:\n  registry_url: \"https://plugins.example.com/index.json\"\n  trusted_public_keys:\n    - \""+testPubKey+"\"\n    - \""+testKeyID+"="+testPubKey+"\"\n  allow_official_fallback: true\n")
	cfg, _, err := LoadOrInit(path)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	if cfg.Plugins.RegistryURL != "https://plugins.example.com/index.json" {
		t.Fatalf("registry url = %q", cfg.Plugins.RegistryURL)
	}
	if len(cfg.Plugins.TrustedPublicKeys) != 1 || cfg.Plugins.TrustedPublicKeys[0] != testPubKey {
		t.Fatalf("trusted keys not normalized/deduped: %#v", cfg.Plugins.TrustedPublicKeys)
	}
	if !cfg.Plugins.AllowOfficialFallback {
		t.Fatal("allow_official_fallback not loaded")
	}
}

func TestLoadOrInitEmptyRegistryURLFallsBackToOfficial(t *testing.T) {
	path := writeConfig(t, "server:\n  data_dir: \"{{DATA}}\"\nplugins:\n  registry_url: \"\"\n  trusted_public_keys: null\n")
	cfg, _, err := LoadOrInit(path)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	if cfg.Plugins.RegistryURL != DefaultPluginRegistryURL || cfg.Plugins.TrustedPublicKeys == nil {
		t.Fatalf("unexpected plugins config %#v", cfg.Plugins)
	}
}

func TestLoadOrInitRejectsInvalidPluginsConfig(t *testing.T) {
	path := writeConfig(t, "server:\n  data_dir: \"{{DATA}}\"\nplugins:\n  registry_url: \"http://plugins.example.com/index.json\"\n")
	if _, _, err := LoadOrInit(path); err == nil || !errors.Is(err, ErrPluginRegistryURLInvalid) {
		t.Fatalf("expected ErrPluginRegistryURLInvalid, got %v", err)
	}
	path = writeConfig(t, "server:\n  data_dir: \"{{DATA}}\"\nplugins:\n  trusted_public_keys: [\"not-a-key\"]\n")
	if _, _, err := LoadOrInit(path); err == nil || !errors.Is(err, ErrPluginTrustedKeyInvalid) {
		t.Fatalf("expected ErrPluginTrustedKeyInvalid, got %v", err)
	}
}

func TestNormalizePluginRegistryURL(t *testing.T) {
	ok := map[string]string{
		"":                                       DefaultPluginRegistryURL,
		"   ":                                    DefaultPluginRegistryURL,
		"https://plugins.example.com/index.json": "https://plugins.example.com/index.json",
		"HTTPS://Plugins.Example.com/x/index.json?v=1": "https://plugins.example.com/x/index.json?v=1",
		"https://example.com:8443/index.json":          "https://example.com:8443/index.json",
		"http://localhost:8080/index.json":             "http://localhost:8080/index.json",
		"http://127.0.0.1/index.json":                  "http://127.0.0.1/index.json",
		"http://192.168.1.10:9000/index.json":          "http://192.168.1.10:9000/index.json",
		"http://10.0.0.5/index.json":                   "http://10.0.0.5/index.json",
		"http://172.16.3.4/index.json":                 "http://172.16.3.4/index.json",
		"http://[::1]:8080/index.json":                 "http://[::1]:8080/index.json",
		"http://[fd00::1]/index.json":                  "http://[fd00::1]/index.json",
	}
	for in, want := range ok {
		got, err := NormalizePluginRegistryURL(in)
		if err != nil || got != want {
			t.Errorf("NormalizePluginRegistryURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"http://plugins.example.com/index.json", // public http
		"http://8.8.8.8/index.json",
		"http://172.32.0.1/index.json", // outside 172.16/12
		"http://foo.localhost/index.json",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"data:application/json,{}",
		"ftp://example.com/index.json",
		"//example.com/index.json",
		"/index.json",
		"index.json",
		"https://user:pass@example.com/index.json",
		"https://user@example.com/index.json",
		"https://example.com/index.json#frag",
		"https://example.com/index.json#",
		"https:///index.json",
		"https:example.com/index.json",
		"https://169.254.169.254/latest/meta-data",
		"http://169.254.169.254/latest/meta-data",
		"https://0.0.0.0/index.json",
		"https://[::]/index.json",
		"https://224.0.0.1/index.json",
		"https://exa mple.com/index.json",
		"https://example.com/in dex.json",
		"https://example.com\\@evil.com/index.json",
		"https://example.com/\x00",
		"https://[fe80::1%25eth0]/index.json",
		"http://[fe80::1%25eth0]/index.json",
		"https://2852039166/index.json",
		"https://0xa9fea9fe/index.json",
		"https://0251.0376.0251.0376/index.json",
		"https://169.254.169.254./index.json",
		"https://" + strings.Repeat("a", 2100) + ".com/",
	}
	for _, in := range bad {
		if got, err := NormalizePluginRegistryURL(in); err == nil {
			t.Errorf("NormalizePluginRegistryURL(%q) = %q, want error", in, got)
		} else if !errors.Is(err, ErrPluginRegistryURLInvalid) {
			t.Errorf("NormalizePluginRegistryURL(%q) error %v not ErrPluginRegistryURLInvalid", in, err)
		}
	}
}

func TestParseTrustedPublicKey(t *testing.T) {
	canon, id, err := ParseTrustedPublicKey("  " + testPubKey + " ")
	if err != nil || canon != testPubKey || id != testKeyID {
		t.Fatalf("ParseTrustedPublicKey = %q, %q, %v", canon, id, err)
	}
	canon, id, err = ParseTrustedPublicKey(strings.ToUpper(testKeyID[:7]) + testKeyID[7:] + "=" + testPubKey)
	if err != nil || canon != testPubKey || id != testKeyID {
		t.Fatalf("ParseTrustedPublicKey(keyId=pub) = %q, %q, %v", canon, id, err)
	}

	pub, _, _ := ed25519.GenerateKey(nil)
	other := base64.StdEncoding.EncodeToString(pub)
	sum := sha256.Sum256(pub)
	if _, id, err := ParseTrustedPublicKey(other); err != nil || id != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("generated key rejected: %v (%s)", err, id)
	}

	bad := []string{
		"",
		"not-a-key",
		testKeyID,                          // keyId alone
		testKeyID + "=" + other,            // fingerprint mismatch
		"sha256:abcd=" + testPubKey,        // short fingerprint
		strings.TrimRight(testPubKey, "="), // unpadded
		base64.URLEncoding.EncodeToString(make([]byte, 31)) + "AAAA", // wrong length/alphabet
		base64.StdEncoding.EncodeToString(make([]byte, 33)),          // 33 bytes
		"qB2YlhBo9XWWCqgIEwtG6uYdi8IYpquwwC8nh-i_lH0=",               // url alphabet
		"qB2YlhBo9XWWCqgIEwtG6uYdi8IYpquwwC8nh+i/lH1=",               // non-canonical trailing bits
	}
	for _, in := range bad {
		if _, _, err := ParseTrustedPublicKey(in); err == nil || !errors.Is(err, ErrPluginTrustedKeyInvalid) {
			t.Errorf("ParseTrustedPublicKey(%q) err = %v, want ErrPluginTrustedKeyInvalid", in, err)
		}
	}
}

func TestNormalizeTrustedPublicKeysLimitAndDedup(t *testing.T) {
	keys, err := NormalizeTrustedPublicKeys(nil)
	if err != nil || keys == nil || len(keys) != 0 {
		t.Fatalf("nil input -> %#v, %v", keys, err)
	}
	keys, err = NormalizeTrustedPublicKeys([]string{testPubKey, " ", testKeyID + "=" + testPubKey})
	if err != nil || len(keys) != 1 {
		t.Fatalf("dedup failed: %#v, %v", keys, err)
	}
	many := make([]string, 0, 33)
	for i := 0; i < 33; i++ {
		pub, _, _ := ed25519.GenerateKey(nil)
		many = append(many, base64.StdEncoding.EncodeToString(pub))
	}
	if _, err := NormalizeTrustedPublicKeys(many); err == nil {
		t.Fatal("expected error for > 32 keys")
	}
}

func TestResolvePluginsPrecedence(t *testing.T) {
	base := PluginsConfig{RegistryURL: "https://yaml.example.com/index.json", TrustedPublicKeys: []string{testPubKey}, AllowOfficialFallback: true}

	got := ResolvePlugins(base, PluginOverrides{})
	if got.RegistryURL != base.RegistryURL || len(got.TrustedPublicKeys) != 1 || !got.AllowOfficialFallback {
		t.Fatalf("no override should keep yaml: %#v", got)
	}

	u := "https://db.example.com/index.json"
	empty := []string{}
	got = ResolvePlugins(base, PluginOverrides{RegistryURL: &u, TrustedPublicKeys: &empty})
	if got.RegistryURL != u || len(got.TrustedPublicKeys) != 0 || got.TrustedPublicKeys == nil {
		t.Fatalf("db override should win: %#v", got)
	}

	reset := ""
	got = ResolvePlugins(base, PluginOverrides{RegistryURL: &reset})
	if got.RegistryURL != DefaultPluginRegistryURL {
		t.Fatalf("empty override should reset to official default, got %q", got.RegistryURL)
	}

	corrupt := "javascript:alert(1)"
	got = ResolvePlugins(base, PluginOverrides{RegistryURL: &corrupt})
	if got.RegistryURL != base.RegistryURL {
		t.Fatalf("invalid persisted override must be ignored, got %q", got.RegistryURL)
	}

	got = ResolvePlugins(PluginsConfig{}, PluginOverrides{})
	if got.RegistryURL != DefaultPluginRegistryURL || got.TrustedPublicKeys == nil {
		t.Fatalf("zero config should resolve to defaults: %#v", got)
	}
}
