package config

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// DefaultPluginRegistryURL is the built-in official plugin registry index
// (rushhush-docs specs/plugin-v2-server-desktop.md §5.1).
const DefaultPluginRegistryURL = "https://rushhush.github.io/rushhush-plugins/index.json"

const (
	maxPluginRegistryURLLen = 2048
	maxTrustedPublicKeys    = 32
	ed25519PublicKeyLen     = 32
	pluginKeyIDPrefix       = "sha256:"
)

// PluginsConfig is the `plugins:` block of config.yaml.
type PluginsConfig struct {
	// RegistryURL is the plugin registry index.json URL. Empty means the
	// official default registry.
	RegistryURL string `json:"registry_url" yaml:"registry_url"`
	// TrustedPublicKeys lists Ed25519 public keys (standard Base64, 32 raw
	// bytes) for a custom registry. Clients must still confirm them with the
	// user before trusting them.
	TrustedPublicKeys []string `json:"trusted_public_keys" yaml:"trusted_public_keys"`
	// AllowOfficialFallback allows falling back to the official registry
	// when the custom registry is unreachable (default false).
	AllowOfficialFallback bool `json:"allow_official_fallback" yaml:"allow_official_fallback"`
}

// ErrPluginRegistryURLInvalid maps to PLUGIN_REGISTRY_URL_INVALID.
var ErrPluginRegistryURLInvalid = errors.New("invalid plugin registry url")

// ErrPluginTrustedKeyInvalid is returned for malformed trusted public keys.
var ErrPluginTrustedKeyInvalid = errors.New("invalid plugin trusted public key")

// Normalize validates the block and returns a normalized copy (empty
// registry URL -> official default, keys canonicalized and deduplicated).
func (p PluginsConfig) Normalize() (PluginsConfig, error) {
	u, err := NormalizePluginRegistryURL(p.RegistryURL)
	if err != nil {
		return p, err
	}
	keys, err := NormalizeTrustedPublicKeys(p.TrustedPublicKeys)
	if err != nil {
		return p, err
	}
	p.RegistryURL = u
	p.TrustedPublicKeys = keys
	return p, nil
}

// NormalizePluginRegistryURL validates a registry index URL and returns its
// normalized form. Empty input resolves to DefaultPluginRegistryURL.
//
// Rules: absolute `https://` URL; `http://` only for localhost, loopback or
// private-LAN IP literals; no userinfo, no fragment, no other schemes; IP
// literals that are link-local (e.g. cloud metadata 169.254.169.254),
// unspecified or multicast are always rejected.
func NormalizePluginRegistryURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultPluginRegistryURL, nil
	}
	invalid := func(reason string) (string, error) {
		return "", fmt.Errorf("%w: %s", ErrPluginRegistryURLInvalid, reason)
	}
	if len(raw) > maxPluginRegistryURLLen {
		return invalid("url too long")
	}
	for _, r := range raw {
		if r < 0x21 || r == 0x7f || r == '\\' {
			return invalid("url contains whitespace, control or backslash characters")
		}
	}
	if strings.Contains(raw, "#") {
		return invalid("fragments are not allowed")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return invalid("malformed url")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return invalid("scheme must be https (or http for localhost / private LAN)")
	}
	if u.Opaque != "" || u.Host == "" {
		return invalid("url must be absolute with a host")
	}
	if u.User != nil {
		return invalid("userinfo is not allowed")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return invalid("missing host")
	}
	if p := u.Port(); p != "" && strings.HasPrefix(p, "0") {
		return invalid("invalid port")
	}
	if strings.Contains(host, "%") {
		return invalid("IPv6 zone identifiers are not allowed")
	}
	ip := net.ParseIP(host)
	if ip == nil && isNumericLikeHost(host) {
		// e.g. 2852039166 or 0xa9fea9fe: non-dotted IPv4 forms some resolvers accept.
		return invalid("non-standard numeric IP host")
	}
	if ip != nil && (ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast()) {
		return invalid("link-local, unspecified or multicast hosts are not allowed")
	}
	if scheme == "http" && !isLocalOrPrivateHost(host, ip) {
		return invalid("http is only allowed for localhost or private LAN addresses; use https")
	}
	u.Scheme = scheme
	u.Host = strings.ToLower(u.Host)
	return u.String(), nil
}

// isNumericLikeHost reports whether a non-IP host's last label is numeric or
// hex (0x...). Real TLDs are never numeric, so such hosts can only be
// alternative IPv4 spellings.
func isNumericLikeHost(host string) bool {
	host = strings.TrimSuffix(host, ".")
	last := host
	if i := strings.LastIndexByte(host, '.'); i >= 0 {
		last = host[i+1:]
	}
	if last == "" {
		return false
	}
	if strings.HasPrefix(last, "0x") {
		return true
	}
	for _, r := range last {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func isLocalOrPrivateHost(host string, ip net.IP) bool {
	if host == "localhost" {
		return true
	}
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

// IsOfficialPluginRegistry reports whether u is the built-in official registry.
func IsOfficialPluginRegistry(u string) bool {
	return u == DefaultPluginRegistryURL
}

// PluginKeyID returns `sha256:<hex>` for a raw 32-byte Ed25519 public key.
func PluginKeyID(pub []byte) string {
	sum := sha256.Sum256(pub)
	return pluginKeyIDPrefix + hex.EncodeToString(sum[:])
}

// ParseTrustedPublicKey accepts a standard Base64 (padded, 44 chars) raw
// Ed25519 public key, or `sha256:<64 hex>=<base64>` whose fingerprint must
// match the key. It returns the canonical Base64 form and the keyId.
func ParseTrustedPublicKey(raw string) (canonical string, keyID string, err error) {
	s := strings.TrimSpace(raw)
	invalid := func(reason string) (string, string, error) {
		return "", "", fmt.Errorf("%w: %s", ErrPluginTrustedKeyInvalid, reason)
	}
	wantID := ""
	if strings.HasPrefix(strings.ToLower(s), pluginKeyIDPrefix) {
		idx := strings.IndexByte(s, '=')
		if idx < 0 {
			return invalid("keyId alone is not a public key; use base64 public key or sha256:<hex>=<base64>")
		}
		wantID = strings.ToLower(s[:idx])
		s = s[idx+1:]
		hexPart := wantID[len(pluginKeyIDPrefix):]
		if len(hexPart) != 64 {
			return invalid("keyId must be sha256:<64 hex>")
		}
		if _, hErr := hex.DecodeString(hexPart); hErr != nil {
			return invalid("keyId must be sha256:<64 hex>")
		}
	}
	if len(s) != 44 {
		return invalid("public key must be 44-char standard base64 of 32 bytes")
	}
	pub, dErr := base64.StdEncoding.Strict().DecodeString(s)
	if dErr != nil || len(pub) != ed25519PublicKeyLen {
		return invalid("public key must be standard base64 of 32 bytes")
	}
	if base64.StdEncoding.EncodeToString(pub) != s {
		return invalid("public key base64 is not canonical")
	}
	id := PluginKeyID(pub)
	if wantID != "" && wantID != id {
		return invalid("keyId does not match public key")
	}
	return s, id, nil
}

// NormalizeTrustedPublicKeys validates, canonicalizes and deduplicates keys
// (first-seen order). It never returns nil.
func NormalizeTrustedPublicKeys(keys []string) ([]string, error) {
	out := make([]string, 0, len(keys))
	seen := make(map[string]struct{}, len(keys))
	for i, k := range keys {
		if strings.TrimSpace(k) == "" {
			continue
		}
		canon, _, err := ParseTrustedPublicKey(k)
		if err != nil {
			return nil, fmt.Errorf("trusted key #%d: %w", i, err)
		}
		if _, ok := seen[canon]; ok {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	if len(out) > maxTrustedPublicKeys {
		return nil, fmt.Errorf("%w: at most %d keys", ErrPluginTrustedKeyInvalid, maxTrustedPublicKeys)
	}
	return out, nil
}

// PluginOverrides are runtime overrides persisted in SQLite
// server_settings.plugins_json. A nil field means "not overridden, use
// config.yaml". RegistryURL "" means "explicitly use the official default".
type PluginOverrides struct {
	RegistryURL       *string   `json:"registryUrl,omitempty"`
	TrustedPublicKeys *[]string `json:"trustedPublicKeys,omitempty"`
}

// ResolvePlugins applies runtime overrides on top of the (normalized) static
// config. Invalid persisted overrides are ignored (static config wins).
func ResolvePlugins(base PluginsConfig, ov PluginOverrides) PluginsConfig {
	out := base
	if n, err := base.Normalize(); err == nil {
		out = n
	} else {
		out.RegistryURL = DefaultPluginRegistryURL
		out.TrustedPublicKeys = []string{}
	}
	if ov.RegistryURL != nil {
		if u, err := NormalizePluginRegistryURL(*ov.RegistryURL); err == nil {
			out.RegistryURL = u
		}
	}
	if ov.TrustedPublicKeys != nil {
		if keys, err := NormalizeTrustedPublicKeys(*ov.TrustedPublicKeys); err == nil {
			out.TrustedPublicKeys = keys
		}
	}
	if out.TrustedPublicKeys == nil {
		out.TrustedPublicKeys = []string{}
	} else {
		out.TrustedPublicKeys = append([]string{}, out.TrustedPublicKeys...)
	}
	return out
}
