package pluginhost

import (
	"crypto/ed25519"
	"encoding/base64"
)

// SpecTestKeyID is the keyId of the rushhush-docs spec fixture test key.
// It MUST NEVER be added to OfficialPublicKeyEntries.
const SpecTestKeyID = "sha256:b8fb78af3ff9f41a5e9cf6c4ade3f2ea4bb5ec7e1d8df3cd59571c6781a13227"

// OfficialKey describes a compiled-in official RushHush plugin signing key.
type OfficialKey struct {
	Name         string
	KeyID        string
	PublicKeyB64 string
}

// OfficialPublicKeyEntries holds the compiled-in official Ed25519 public keys
// published at https://rushhush.github.io/plugins/keys/official.json.
var OfficialPublicKeyEntries = []OfficialKey{
	{
		Name:         "RushHush Official Release Key 2026",
		KeyID:        "sha256:2d94352beed5b15df7062a7bacb5d28aac54dce6603e767e8f13ea96b0ee051a",
		PublicKeyB64: "2ZYoEaguB29NLNJLYmNaR6gqte4SKSNtzBCDoMzwEXE=",
	},
}

// OfficialRevokedKeyIDs holds built-in revoked official signing keyIds.
var OfficialRevokedKeyIDs = []string{}

// OfficialRevokedKeys returns the built-in revoked keyId set.
func OfficialRevokedKeys() map[string]bool {
	out := make(map[string]bool, len(OfficialRevokedKeyIDs))
	for _, kid := range OfficialRevokedKeyIDs {
		out[kid] = true
	}
	return out
}

// OfficialTrustedKeys returns the parsed built-in official Ed25519 public keys
// excluding SpecTestKeyID and any revoked keyId.
func OfficialTrustedKeys() map[string]ed25519.PublicKey {
	revoked := OfficialRevokedKeys()
	out := make(map[string]ed25519.PublicKey, len(OfficialPublicKeyEntries))
	for _, entry := range OfficialPublicKeyEntries {
		if entry.KeyID == SpecTestKeyID || revoked[entry.KeyID] {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(entry.PublicKeyB64)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		pub := ed25519.PublicKey(raw)
		if KeyID(pub) != entry.KeyID {
			continue
		}
		out[entry.KeyID] = pub
	}
	return out
}
