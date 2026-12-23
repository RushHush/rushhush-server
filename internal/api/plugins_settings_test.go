package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/rushhush/rushhush-server/internal/auth"
	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/store"
)

const pluginTestPubKey = "qB2YlhBo9XWWCqgIEwtG6uYdi8IYpquwwC8nh+i/lH0="

func loginAs(t *testing.T, baseURL string, st *store.Store, username string, role protocol.Role) string {
	t.Helper()
	hash, err := auth.HashPassword("PluginPass123!")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(username, username, hash, role, false); err != nil {
		t.Fatal(err)
	}
	resp, raw := doJSON(t, "POST", baseURL+"/api/v1/auth/login", "", map[string]any{"username": username, "password": "PluginPass123!"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login %s failed: %d %s", username, resp.StatusCode, raw)
	}
	var ar protocol.AuthResponse
	if err := json.Unmarshal(raw, &ar); err != nil {
		t.Fatal(err)
	}
	return ar.Tokens.AccessToken
}

func getServerInfo(t *testing.T, baseURL string) (protocol.ServerInfo, map[string]any) {
	t.Helper()
	resp, raw := doJSON(t, "GET", baseURL+"/api/v1/server/info", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("server/info: %d %s", resp.StatusCode, raw)
	}
	var info protocol.ServerInfo
	var rawMap map[string]any
	_ = json.Unmarshal(raw, &info)
	_ = json.Unmarshal(raw, &rawMap)
	return info, rawMap
}

func TestPluginRegistrySettings(t *testing.T) {
	ts, st, _ := setupTestServer(t)
	admin := loginAs(t, ts.URL, st, "plugadmin", protocol.RoleAdmin)
	member := loginAs(t, ts.URL, st, "plugmember", protocol.RoleMember)

	// Default: official registry, exact JSON field name.
	info, rawInfo := getServerInfo(t, ts.URL)
	if info.PluginRegistryURL != config.DefaultPluginRegistryURL {
		t.Fatalf("default pluginRegistryUrl = %q", info.PluginRegistryURL)
	}
	if rawInfo["pluginRegistryUrl"] != config.DefaultPluginRegistryURL {
		t.Fatalf("server/info JSON missing pluginRegistryUrl: %v", rawInfo)
	}

	resp, raw := doJSON(t, "GET", ts.URL+"/api/v1/admin/settings", admin, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin settings: %d %s", resp.StatusCode, raw)
	}
	var settings map[string]any
	_ = json.Unmarshal(raw, &settings)
	if settings["pluginRegistryUrl"] != config.DefaultPluginRegistryURL {
		t.Fatalf("admin settings pluginRegistryUrl = %v", settings["pluginRegistryUrl"])
	}
	if keys, ok := settings["pluginTrustedKeys"].([]any); !ok || len(keys) != 0 {
		t.Fatalf("admin settings pluginTrustedKeys should be [] got %v", settings["pluginTrustedKeys"])
	}
	origName := settings["name"]

	// Non-admin is forbidden for both GET and PATCH.
	for _, method := range []string{"GET", "PATCH"} {
		resp, raw = doJSON(t, method, ts.URL+"/api/v1/admin/settings", member, map[string]any{"pluginRegistryUrl": "https://evil.example.com/index.json"})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("member %s admin/settings: expected 403, got %d %s", method, resp.StatusCode, raw)
		}
	}
	resp, _ = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/settings", "", map[string]any{"pluginRegistryUrl": "https://evil.example.com/index.json"})
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("anonymous PATCH should be rejected, got %d", resp.StatusCode)
	}

	// Invalid URLs and keys are rejected with no side effects.
	badURLs := []string{
		"http://plugins.example.com/index.json",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"https://user:pw@example.com/index.json",
		"https://example.com/index.json#x",
		"https://169.254.169.254/index.json",
		"relative/index.json",
	}
	for _, u := range badURLs {
		resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/settings", admin, map[string]any{"pluginRegistryUrl": u})
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "PLUGIN_REGISTRY_URL_INVALID") {
			t.Fatalf("PATCH %q: expected 400 PLUGIN_REGISTRY_URL_INVALID, got %d %s", u, resp.StatusCode, raw)
		}
	}
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/settings", admin, map[string]any{"pluginTrustedKeys": []string{"not-a-key"}})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad key: expected 400, got %d %s", resp.StatusCode, raw)
	}
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/settings", admin, map[string]any{
		"pluginRegistryUrl": "https://ok.example.com/index.json",
		"pluginTrustedKeys": []string{"sha256:0000000000000000000000000000000000000000000000000000000000000000=" + pluginTestPubKey},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("mismatched keyId: expected 400, got %d %s", resp.StatusCode, raw)
	}
	if info, _ = getServerInfo(t, ts.URL); info.PluginRegistryURL != config.DefaultPluginRegistryURL {
		t.Fatalf("rejected PATCH must not change config, got %q", info.PluginRegistryURL)
	}

	// Valid https + key: applied immediately (no restart), other settings untouched.
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/settings", admin, map[string]any{
		"pluginRegistryUrl": "https://plugins.example.com/index.json",
		"pluginTrustedKeys": []string{pluginTestPubKey, pluginTestPubKey},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("valid PATCH: %d %s", resp.StatusCode, raw)
	}
	var patched protocol.ServerSettings
	_ = json.Unmarshal(raw, &patched)
	if patched.PluginRegistryURL != "https://plugins.example.com/index.json" || len(patched.PluginTrustedKeys) != 1 {
		t.Fatalf("PATCH response = %#v", patched)
	}
	if patched.Name != origName {
		t.Fatalf("partial PATCH must not clobber name: %q vs %v", patched.Name, origName)
	}
	info, _ = getServerInfo(t, ts.URL)
	if info.PluginRegistryURL != "https://plugins.example.com/index.json" || len(info.PluginTrustedKeys) != 1 || info.PluginTrustedKeys[0] != pluginTestPubKey {
		t.Fatalf("server/info not updated: %#v", info)
	}

	// Persisted in SQLite.
	ov, err := st.GetPluginOverrides()
	if err != nil || ov.RegistryURL == nil || *ov.RegistryURL != "https://plugins.example.com/index.json" {
		t.Fatalf("override not persisted: %#v %v", ov, err)
	}

	// Legacy full-body PATCH without plugin fields keeps plugin overrides.
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/settings", admin, map[string]any{
		"name": "Renamed", "registrationMode": "invite", "allowGuest": true, "maxUsers": 50,
		"defaultTransportMode": "auto", "defaultP2pMaxPeers": 6, "extraBootstrapPeers": []string{},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("legacy PATCH: %d %s", resp.StatusCode, raw)
	}
	info, _ = getServerInfo(t, ts.URL)
	if info.Name != "Renamed" || info.PluginRegistryURL != "https://plugins.example.com/index.json" {
		t.Fatalf("legacy PATCH changed plugin config or failed rename: %#v", info)
	}

	// http on private LAN is accepted.
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/settings", admin, map[string]any{"pluginRegistryUrl": "http://192.168.1.20:8080/index.json"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("LAN http PATCH: %d %s", resp.StatusCode, raw)
	}
	if info, _ = getServerInfo(t, ts.URL); info.PluginRegistryURL != "http://192.168.1.20:8080/index.json" {
		t.Fatalf("LAN url not applied: %q", info.PluginRegistryURL)
	}

	// Empty string resets to official default; empty array clears keys.
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/settings", admin, map[string]any{"pluginRegistryUrl": "", "pluginTrustedKeys": []string{}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reset PATCH: %d %s", resp.StatusCode, raw)
	}
	info, rawInfo = getServerInfo(t, ts.URL)
	if info.PluginRegistryURL != config.DefaultPluginRegistryURL || len(info.PluginTrustedKeys) != 0 {
		t.Fatalf("reset not applied: %#v", info)
	}

	// Audit log records plugin changes.
	resp, raw = doJSON(t, "GET", ts.URL+"/api/v1/admin/audit-logs?limit=50", admin, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "settings.plugins_updated") || !strings.Contains(string(raw), "sha256:b8fb78af") {
		t.Fatalf("expected settings.plugins_updated audit log with keyId, got %d %s", resp.StatusCode, raw)
	}
}
