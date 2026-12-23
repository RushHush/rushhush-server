package pluginhost

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

func TestOfficialTrustedKeys(t *testing.T) {
	if len(OfficialPublicKeyEntries) == 0 {
		t.Fatal("expected at least one official public key entry")
	}
	trusted := OfficialTrustedKeys()
	if len(trusted) != len(OfficialPublicKeyEntries) {
		t.Fatalf("expected %d trusted official keys, got %d", len(OfficialPublicKeyEntries), len(trusted))
	}
	if _, ok := trusted[SpecTestKeyID]; ok {
		t.Fatal("spec fixture test key MUST NEVER be trusted as an official key")
	}
	for _, entry := range OfficialPublicKeyEntries {
		if entry.KeyID == SpecTestKeyID {
			t.Fatalf("spec fixture test key found in OfficialPublicKeyEntries: %s", entry.KeyID)
		}
		raw, err := base64.StdEncoding.DecodeString(entry.PublicKeyB64)
		if err != nil {
			t.Fatalf("decode publicKey %q: %v", entry.Name, err)
		}
		if len(raw) != ed25519.PublicKeySize {
			t.Fatalf("publicKey %q length = %d, want 32", entry.Name, len(raw))
		}
		pub := ed25519.PublicKey(raw)
		if got := KeyID(pub); got != entry.KeyID {
			t.Fatalf("keyId mismatch for %q: got %s, want %s", entry.Name, got, entry.KeyID)
		}
		if _, ok := trusted[entry.KeyID]; !ok {
			t.Fatalf("expected %s to be present in OfficialTrustedKeys()", entry.KeyID)
		}
	}
}
