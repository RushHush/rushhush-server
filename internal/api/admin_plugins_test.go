package api_test

import (
	"archive/zip"
	"bytes"
	"context"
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
	"github.com/rushhush/rushhush-server/internal/auth"
	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/logbuf"
	"github.com/rushhush/rushhush-server/internal/mesh"
	"github.com/rushhush/rushhush-server/internal/pluginhost"
	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/sfu"
	"github.com/rushhush/rushhush-server/internal/store"
	"github.com/rushhush/rushhush-server/internal/supervisor"
	"github.com/rushhush/rushhush-server/internal/ws"
)

type testPluginAdminAdapter struct {
	host *pluginhost.Host
}

func toTestAdminInfo(in pluginhost.Info) api.AdminPluginInfo {
	perms := make([]string, len(in.Permissions))
	copy(perms, in.Permissions)
	return api.AdminPluginInfo{
		ID:              in.ID,
		Name:            in.Name,
		Version:         in.Version,
		Kind:            in.Kind,
		Permissions:     perms,
		SignatureStatus: in.SignatureStatus,
		KeyID:           in.KeyID,
		State:           string(in.State),
		Enabled:         in.Enabled,
		Running:         in.State == pluginhost.StateEnabled,
		MemoryLimitMiB:  in.MemoryLimitMiB,
		LastError:       in.LastError,
		DroppedEvents:   in.DroppedEvents,
	}
}

func (a *testPluginAdminAdapter) List() []api.AdminPluginInfo {
	src := a.host.List()
	out := make([]api.AdminPluginInfo, 0, len(src))
	for _, in := range src {
		out = append(out, toTestAdminInfo(in))
	}
	return out
}

func (a *testPluginAdminAdapter) Get(id string) (api.AdminPluginInfo, error) {
	in, err := a.host.Get(id)
	if err != nil {
		return api.AdminPluginInfo{}, err
	}
	return toTestAdminInfo(in), nil
}

func (a *testPluginAdminAdapter) Install(ctx context.Context, data []byte) (api.AdminPluginInfo, error) {
	in, err := a.host.Install(ctx, data)
	if err != nil {
		return api.AdminPluginInfo{}, err
	}
	return toTestAdminInfo(in), nil
}

func (a *testPluginAdminAdapter) InstallFromRegistry(ctx context.Context, data []byte, entry api.PluginIndexEntry) (api.AdminPluginInfo, error) {
	var perms []string
	if entry.Permissions != nil {
		perms = append([]string(nil), entry.Permissions...)
	}
	in, err := a.host.InstallFromRegistry(ctx, data, pluginhost.IndexEntry{
		ID:          entry.ID,
		Version:     entry.Version,
		APIVersion:  entry.APIVersion,
		Kind:        entry.Kind,
		Platforms:   append([]string(nil), entry.Platforms...),
		Permissions: perms,
		KeyID:       entry.KeyID,
		SHA256:      entry.SHA256,
		Size:        entry.Size,
	})
	if err != nil {
		return api.AdminPluginInfo{}, err
	}
	return toTestAdminInfo(in), nil
}

func (a *testPluginAdminAdapter) Enable(ctx context.Context, id string) error {
	return a.host.Enable(ctx, id)
}

func (a *testPluginAdminAdapter) Disable(ctx context.Context, id string) error {
	return a.host.Disable(ctx, id)
}

func (a *testPluginAdminAdapter) Uninstall(ctx context.Context, id string) error {
	return a.host.Uninstall(ctx, id)
}

func setupTestServerWithPlugins(t *testing.T, withHost bool, trusted map[string]ed25519.PublicKey, revoked map[string]bool) (*httptest.Server, *api.Server, *store.Store, *pluginhost.Host) {
	t.Helper()
	cfg := config.Default()
	cfg.Server.DataDir = t.TempDir()
	cfg.Auth.JWTSecret = "test-jwt-secret-key-0123456789abcdef"
	cfg.SFU.UDPPort = 0
	cfg.EasyTier.ServerID = "stest1234567"

	st, err := store.Open(":memory:", cfg)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	am := auth.NewManager(cfg.Auth.JWTSecret, 15*time.Minute)
	mm := mesh.NewManager(cfg.EasyTier.ServerID, []string{"udp://127.0.0.1:11010"})
	ring := logbuf.New(100)
	sup := supervisor.New()
	var srv *api.Server
	hub := ws.NewHub(st, am, func() protocol.ServerInfo { return srv.ServerInfo() })
	engine, err := sfu.New(sfu.Config{UDPPort: 0}, hub.SendToUser, hub.BroadcastToRoom)
	if err != nil {
		t.Fatalf("new sfu: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	hub.AttachSFU(engine)
	srv = api.New(cfg, "0.1.0", st, am, mm, hub, sup, engine)
	srv.SetLogBuffer(ring)
	srv.SetConfigPath(filepath.Join(cfg.Server.DataDir, "config.yaml"))

	var host *pluginhost.Host
	if withHost {
		host, err = pluginhost.New(pluginhost.Options{
			Dir:         filepath.Join(cfg.Server.DataDir, "plugins"),
			HostVersion: "0.1.0",
			TrustedKeys: trusted,
			RevokedKeys: revoked,
			Interpreter: true,
			Messenger:   srv,
		})
		if err != nil {
			t.Fatalf("new pluginhost: %v", err)
		}
		t.Cleanup(func() { _ = host.Close(context.Background()) })
		srv.SetPluginAdmin(&testPluginAdminAdapter{host: host})
	}

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, srv, st, host
}

func seedAdminAndMember(t *testing.T, ts *httptest.Server, st *store.Store) (adminToken, memberToken string) {
	t.Helper()
	ah, _ := auth.HashPassword("AdminPass123!")
	if _, err := st.CreateUser("admin", "Admin", ah, protocol.RoleOwner, false); err != nil {
		t.Fatal(err)
	}
	mh, _ := auth.HashPassword("MemberPass123!")
	if _, err := st.CreateUser("member", "Member", mh, protocol.RoleMember, false); err != nil {
		t.Fatal(err)
	}
	_, rawA := doJSON(t, "POST", ts.URL+"/api/v1/auth/login", "", map[string]any{"username": "admin", "password": "AdminPass123!"})
	var authA protocol.AuthResponse
	_ = json.Unmarshal(rawA, &authA)
	_, rawM := doJSON(t, "POST", ts.URL+"/api/v1/auth/login", "", map[string]any{"username": "member", "password": "MemberPass123!"})
	var authM protocol.AuthResponse
	_ = json.Unmarshal(rawM, &authM)
	return authA.Tokens.AccessToken, authM.Tokens.AccessToken
}

func buildSignedWasmPackage(t *testing.T, priv ed25519.PrivateKey, id, version string, perms []string, sign bool, tamperWasm bool) ([]byte, string, string) {
	t.Helper()
	wasmBytes, err := os.ReadFile(filepath.Join("..", "pluginhost", "testdata", "wasm", "events.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	manifestMap := map[string]any{
		"apiVersion":  2,
		"entrypoint":  "plugin.wasm",
		"id":          id,
		"kind":        "wasm",
		"name":        "Test " + id,
		"permissions": perms,
		"platforms":   []string{"server"},
		"version":     version,
	}
	manifestBytes, err := json.Marshal(manifestMap)
	if err != nil {
		t.Fatal(err)
	}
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
	hashesBytes, err := json.Marshal(hashesMap)
	if err != nil {
		t.Fatal(err)
	}
	all := map[string][]byte{
		"manifest.json": manifestBytes,
		"plugin.wasm":   wasmBytes,
		"hashes.json":   hashesBytes,
	}
	var keyID string
	if sign {
		pub := priv.Public().(ed25519.PublicKey)
		keyID = pluginhost.KeyID(pub)
		signedAt := "2026-12-24T12:00:00Z"
		// Keys are sorted so encoding/json produces canonical JSON.
		canon, err := json.Marshal(map[string]any{
			"hashes":   hashesMap,
			"keyId":    keyID,
			"manifest": manifestMap,
			"signedAt": signedAt,
		})
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(priv, append([]byte("RushHush-Plugin-Signature-v1\n"), canon...))
		sigBytes, _ := json.Marshal(map[string]any{
			"algorithm":     "ed25519",
			"keyId":         keyID,
			"publicKey":     base64.StdEncoding.EncodeToString(pub),
			"schemaVersion": 1,
			"signature":     base64.StdEncoding.EncodeToString(sig),
			"signedAt":      signedAt,
		})
		all["signature.json"] = sigBytes
	}
	if tamperWasm {
		corrupt := append([]byte(nil), all["plugin.wasm"]...)
		corrupt[len(corrupt)-1] ^= 0xff
		all["plugin.wasm"] = corrupt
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
		w, err := zw.CreateHeader(fh)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(all[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	pkg := buf.Bytes()
	sum := sha256.Sum256(pkg)
	return pkg, hex.EncodeToString(sum[:]), keyID
}

func doRaw(t *testing.T, method, url, token, contentType string, body []byte) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, url, bytes.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	_, _ = out.ReadFrom(resp.Body)
	return resp, out.Bytes()
}

func TestAdminPluginsAuthAndDisabledHost(t *testing.T) {
	ts, _, st, _ := setupTestServerWithPlugins(t, false, nil, nil)
	adminTok, memberTok := seedAdminAndMember(t, ts, st)

	// Unauthenticated -> 401
	resp, _ := doJSON(t, "GET", ts.URL+"/api/v1/admin/plugins", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauth, got %d", resp.StatusCode)
	}

	// Non-admin -> 403 on all endpoints
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/v1/admin/plugins"},
		{"POST", "/api/v1/admin/plugins/install"},
		{"POST", "/api/v1/admin/plugins/test.bot/enable"},
		{"POST", "/api/v1/admin/plugins/test.bot/disable"},
		{"DELETE", "/api/v1/admin/plugins/test.bot"},
	} {
		resp, _ = doJSON(t, tc.method, ts.URL+tc.path, memberTok, map[string]any{"id": "test.bot"})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s: expected 403 for member, got %d", tc.method, tc.path, resp.StatusCode)
		}
	}

	// Disabled host returns empty list + enabled:false on GET
	resp, raw := doJSON(t, "GET", ts.URL+"/api/v1/admin/plugins", adminTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 disabled GET, got %d: %s", resp.StatusCode, raw)
	}
	var listResp struct {
		Enabled bool                  `json:"enabled"`
		Plugins []api.AdminPluginInfo `json:"plugins"`
	}
	if err := json.Unmarshal(raw, &listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Enabled || len(listResp.Plugins) != 0 {
		t.Fatalf("expected enabled=false & empty plugins, got %+v", listResp)
	}

	// Mutating endpoints return 503 PLUGIN_HOST_DISABLED
	for _, tc := range []struct{ method, path string }{
		{"POST", "/api/v1/admin/plugins/install"},
		{"POST", "/api/v1/admin/plugins/test.bot/enable"},
		{"POST", "/api/v1/admin/plugins/test.bot/disable"},
		{"DELETE", "/api/v1/admin/plugins/test.bot"},
	} {
		resp, raw = doJSON(t, tc.method, ts.URL+tc.path, adminTok, map[string]any{"id": "test.bot"})
		if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(raw), api.ErrCodePluginHostDisabled) {
			t.Fatalf("%s %s: expected 503 PLUGIN_HOST_DISABLED, got %d: %s", tc.method, tc.path, resp.StatusCode, raw)
		}
	}
}

func TestAdminPluginsUploadLifecycleAndAudit(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID := pluginhost.KeyID(pub)
	_, untrustedPriv, _ := ed25519.GenerateKey(rand.Reader)
	revPub, revPriv, _ := ed25519.GenerateKey(rand.Reader)
	revKeyID := pluginhost.KeyID(revPub)

	ts, _, st, _ := setupTestServerWithPlugins(t, true,
		map[string]ed25519.PublicKey{keyID: pub, revKeyID: revPub},
		map[string]bool{revKeyID: true},
	)
	adminTok, _ := seedAdminAndMember(t, ts, st)

	perms := []string{"message.read", "message.send", "storage.kv"}
	validPkg, _, _ := buildSignedWasmPackage(t, priv, "rushhush.demo", "1.0.0", perms, true, false)
	tamperedPkg, _, _ := buildSignedWasmPackage(t, priv, "rushhush.tampered", "1.0.0", perms, true, true)
	untrustedPkg, _, _ := buildSignedWasmPackage(t, untrustedPriv, "rushhush.untrusted", "1.0.0", perms, true, false)
	unsignedPkg, _, _ := buildSignedWasmPackage(t, priv, "rushhush.unsigned", "1.0.0", perms, false, false)
	revokedPkg, _, _ := buildSignedWasmPackage(t, revPriv, "rushhush.revoked", "1.0.0", perms, true, false)

	// Reject unsupported content-type, empty upload, invalid packages.
	resp, _ := doRaw(t, "POST", ts.URL+"/api/v1/admin/plugins/install", adminTok, "text/plain", []byte("hi"))
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415, got %d", resp.StatusCode)
	}
	resp, _ = doRaw(t, "POST", ts.URL+"/api/v1/admin/plugins/install", adminTok, "application/octet-stream", nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 empty upload, got %d", resp.StatusCode)
	}
	for _, tc := range []struct {
		name     string
		pkg      []byte
		wantCode string
	}{
		{"tampered", tamperedPkg, "PLUGIN_HASH_MISMATCH"},
		{"untrusted", untrustedPkg, "PLUGIN_SIGNATURE_UNTRUSTED_KEY"},
		{"unsigned", unsignedPkg, "PLUGIN_SIGNATURE_MISSING"},
		{"revoked", revokedPkg, "PLUGIN_SIGNATURE_KEY_REVOKED"},
	} {
		resp, raw := doRaw(t, "POST", ts.URL+"/api/v1/admin/plugins/install", adminTok, "application/octet-stream", tc.pkg)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), tc.wantCode) {
			t.Fatalf("%s: expected 400 %s, got %d: %s", tc.name, tc.wantCode, resp.StatusCode, raw)
		}
	}

	// Install valid package via application/zip
	resp, raw := doRaw(t, "POST", ts.URL+"/api/v1/admin/plugins/install", adminTok, "application/zip", validPkg)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("install valid failed: %d %s", resp.StatusCode, raw)
	}
	var info api.AdminPluginInfo
	_ = json.Unmarshal(raw, &info)
	if info.ID != "rushhush.demo" || info.Version != "1.0.0" || info.SignatureStatus != "verified" || info.KeyID != keyID || info.Enabled || info.Running {
		t.Fatalf("unexpected installed info: %+v", info)
	}

	// Enable
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/admin/plugins/rushhush.demo/enable", adminTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable failed: %d %s", resp.StatusCode, raw)
	}
	_ = json.Unmarshal(raw, &info)
	if !info.Enabled || !info.Running || info.State != "enabled" {
		t.Fatalf("expected enabled & running, got %+v", info)
	}

	// List shows running plugin
	resp, raw = doJSON(t, "GET", ts.URL+"/api/v1/admin/plugins", adminTok, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"enabled":true`) || !strings.Contains(string(raw), `"running":true`) || !strings.Contains(string(raw), keyID) {
		t.Fatalf("unexpected list response: %d %s", resp.StatusCode, raw)
	}

	// Disable
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/admin/plugins/rushhush.demo/disable", adminTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable failed: %d %s", resp.StatusCode, raw)
	}
	_ = json.Unmarshal(raw, &info)
	if info.Enabled || info.Running || info.State != "disabled" {
		t.Fatalf("expected disabled & not running, got %+v", info)
	}

	// Remove
	resp, raw = doJSON(t, "DELETE", ts.URL+"/api/v1/admin/plugins/rushhush.demo", adminTok, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("remove failed: %d %s", resp.StatusCode, raw)
	}
	resp, raw = doJSON(t, "DELETE", ts.URL+"/api/v1/admin/plugins/rushhush.demo", adminTok, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 removing missing plugin, got %d: %s", resp.StatusCode, raw)
	}

	// Audit logs recorded all 4 actions
	resp, raw = doJSON(t, "GET", ts.URL+"/api/v1/admin/audit-logs?limit=20", adminTok, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("audit logs failed: %d %s", resp.StatusCode, raw)
	}
	auditStr := string(raw)
	for _, action := range []string{"plugin.installed", "plugin.enabled", "plugin.disabled", "plugin.removed"} {
		if !strings.Contains(auditStr, action) {
			t.Fatalf("missing audit log action %q in %s", action, auditStr)
		}
	}
}

func TestAdminPluginsRegistryInstall(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keyID := pluginhost.KeyID(pub)
	untrustedPub, untrustedPriv, _ := ed25519.GenerateKey(rand.Reader)
	untrustedKeyID := pluginhost.KeyID(untrustedPub)
	revPub, revPriv, _ := ed25519.GenerateKey(rand.Reader)
	revKeyID := pluginhost.KeyID(revPub)

	perms := []string{"message.read", "message.send", "storage.kv"}
	v1Pkg, v1SHA, _ := buildSignedWasmPackage(t, priv, "rushhush.squad-toolkit", "0.1.0", perms, true, false)
	v2Pkg, v2SHA, _ := buildSignedWasmPackage(t, priv, "rushhush.squad-toolkit", "0.2.0", perms, true, false)
	tamperedPkg, _, _ := buildSignedWasmPackage(t, priv, "rushhush.tampered", "0.1.0", perms, true, true)
	untrustedPkg, untrustedSHA, _ := buildSignedWasmPackage(t, untrustedPriv, "rushhush.untrusted", "0.1.0", perms, true, false)
	revokedPkg, revokedSHA, _ := buildSignedWasmPackage(t, revPriv, "rushhush.revoked", "0.1.0", perms, true, false)
	badSHAPkg, badSHAReal, _ := buildSignedWasmPackage(t, priv, "rushhush.badsha", "0.1.0", perms, true, false)
	_ = badSHAReal

	var regSrv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /packages/v1.rhplugin", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(v1Pkg) })
	mux.HandleFunc("GET /packages/v2.rhplugin", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(v2Pkg) })
	mux.HandleFunc("GET /packages/tampered.rhplugin", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(tamperedPkg) })
	mux.HandleFunc("GET /packages/untrusted.rhplugin", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(untrustedPkg) })
	mux.HandleFunc("GET /packages/revoked.rhplugin", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(revokedPkg) })
	mux.HandleFunc("GET /packages/badsha.rhplugin", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(badSHAPkg) })
	mux.HandleFunc("GET /index.json", func(w http.ResponseWriter, _ *http.Request) {
		idx := api.PluginRegistryFullIndex{
			SchemaVersion: 1,
			RegistryName:  "Test Registry",
			UpdatedAt:     "2026-12-24T12:00:00Z",
			SigningKeys: []api.PluginRegistrySigningKey{
				// Attempting to mark an untrusted key as "active" MUST NOT auto-trust it.
				{KeyID: untrustedKeyID, PublicKey: base64.StdEncoding.EncodeToString(untrustedPub), Status: "active"},
				// Marking a key as "revoked" MUST be honored.
				{KeyID: revKeyID, PublicKey: base64.StdEncoding.EncodeToString(revPub), Status: "revoked"},
			},
			Plugins: []api.PluginRegistryFullEntry{
				{
					ID: "rushhush.squad-toolkit", Name: "Squad", Version: "0.1.0", APIVersion: 2,
					Kind: "wasm", Platforms: []string{"server"}, Permissions: perms,
					DownloadURL: "packages/v1.rhplugin", SHA256: v1SHA, Size: int64(len(v1Pkg)), KeyID: keyID,
				},
				{
					ID: "rushhush.squad-toolkit", Name: "Squad", Version: "0.2.0", APIVersion: 2,
					Kind: "wasm", Platforms: []string{"server"}, Permissions: perms,
					DownloadURL: "packages/v2.rhplugin", SHA256: v2SHA, Size: int64(len(v2Pkg)), KeyID: keyID,
				},
				{
					ID: "rushhush.squad-toolkit", Name: "Squad", Version: "0.3.0", APIVersion: 2,
					Kind: "wasm", Platforms: []string{"server"}, Permissions: perms,
					DownloadURL: "packages/v2.rhplugin", SHA256: v2SHA, Size: int64(len(v2Pkg)), KeyID: keyID, Yanked: true,
				},
				{
					ID: "rushhush.badsha", Name: "BadSHA", Version: "0.1.0", APIVersion: 2,
					Kind: "wasm", Platforms: []string{"server"}, Permissions: perms,
					DownloadURL: "packages/badsha.rhplugin", SHA256: strings.Repeat("0", 64), Size: int64(len(badSHAPkg)), KeyID: keyID,
				},
				{
					ID: "rushhush.tampered", Name: "Tampered", Version: "0.1.0", APIVersion: 2,
					Kind: "wasm", Platforms: []string{"server"}, Permissions: perms,
					DownloadURL: "packages/tampered.rhplugin",
					SHA256:      func() string { s := sha256.Sum256(tamperedPkg); return hex.EncodeToString(s[:]) }(),
					Size:        int64(len(tamperedPkg)), KeyID: keyID,
				},
				{
					ID: "rushhush.untrusted", Name: "Untrusted", Version: "0.1.0", APIVersion: 2,
					Kind: "wasm", Platforms: []string{"server"}, Permissions: perms,
					DownloadURL: "packages/untrusted.rhplugin", SHA256: untrustedSHA, Size: int64(len(untrustedPkg)), KeyID: untrustedKeyID,
				},
				{
					ID: "rushhush.revoked", Name: "Revoked", Version: "0.1.0", APIVersion: 2,
					Kind: "wasm", Platforms: []string{"server"}, Permissions: perms,
					DownloadURL: "packages/revoked.rhplugin", SHA256: revokedSHA, Size: int64(len(revokedPkg)), KeyID: revKeyID,
				},
				{
					ID: "rushhush.mismatch", Name: "Mismatch", Version: "0.1.0", APIVersion: 2,
					Kind: "wasm", Platforms: []string{"server"}, Permissions: []string{"message.read"},
					DownloadURL: "packages/v1.rhplugin", SHA256: v1SHA, Size: int64(len(v1Pkg)), KeyID: keyID,
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(idx)
	})
	mux.HandleFunc("GET /redir/1", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/redir/2", http.StatusFound) })
	mux.HandleFunc("GET /redir/2", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/redir/3", http.StatusFound) })
	mux.HandleFunc("GET /redir/3", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/redir/4", http.StatusFound) })
	mux.HandleFunc("GET /redir/4", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/index.json", http.StatusFound) })
	mux.HandleFunc("GET /huge-index.json", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("a"), (8<<20)+10))
	})
	regSrv = httptest.NewServer(mux)
	t.Cleanup(regSrv.Close)

	ts, _, st, _ := setupTestServerWithPlugins(t, true,
		map[string]ed25519.PublicKey{keyID: pub, revKeyID: revPub},
		nil,
	)
	adminTok, _ := seedAdminAndMember(t, ts, st)

	// 1. Valid latest non-yanked release (picks 0.2.0, skipping yanked 0.3.0)
	resp, raw := doJSON(t, "POST", ts.URL+"/api/v1/admin/plugins/install", adminTok, map[string]any{
		"id":          "rushhush.squad-toolkit",
		"registryUrl": regSrv.URL + "/index.json",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("registry install valid failed: %d %s", resp.StatusCode, raw)
	}
	var installed api.AdminPluginInfo
	_ = json.Unmarshal(raw, &installed)
	if installed.Version != "0.2.0" || installed.SignatureStatus != "verified" {
		t.Fatalf("expected 0.2.0 verified, got %+v", installed)
	}

	// 2. Explicit version 0.1.0 downgrades cleanly
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/admin/plugins/install", adminTok, map[string]any{
		"id":          "rushhush.squad-toolkit",
		"version":     "0.1.0",
		"registryUrl": regSrv.URL + "/index.json",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("registry install 0.1.0 failed: %d %s", resp.StatusCode, raw)
	}
	_ = json.Unmarshal(raw, &installed)
	if installed.Version != "0.1.0" {
		t.Fatalf("expected 0.1.0, got %+v", installed)
	}

	// 3. Rejection cases
	cases := []struct {
		name     string
		body     map[string]any
		wantStat int
		wantCode string
	}{
		{"yanked", map[string]any{"id": "rushhush.squad-toolkit", "version": "0.3.0", "registryUrl": regSrv.URL + "/index.json"}, http.StatusBadRequest, api.ErrCodePluginVersionYanked},
		{"bad-sha", map[string]any{"id": "rushhush.badsha", "registryUrl": regSrv.URL + "/index.json"}, http.StatusBadRequest, api.ErrCodePluginHashMismatch},
		{"tampered", map[string]any{"id": "rushhush.tampered", "registryUrl": regSrv.URL + "/index.json"}, http.StatusBadRequest, "PLUGIN_HASH_MISMATCH"},
		{"untrusted-even-if-active", map[string]any{"id": "rushhush.untrusted", "registryUrl": regSrv.URL + "/index.json"}, http.StatusBadRequest, "PLUGIN_SIGNATURE_UNTRUSTED_KEY"},
		{"revoked-in-index", map[string]any{"id": "rushhush.revoked", "registryUrl": regSrv.URL + "/index.json"}, http.StatusBadRequest, api.ErrCodePluginSignatureKeyRevoked},
		{"index-mismatch", map[string]any{"id": "rushhush.mismatch", "registryUrl": regSrv.URL + "/index.json"}, http.StatusBadRequest, "PLUGIN_INDEX_MISMATCH"},
		{"too-many-redirects", map[string]any{"id": "rushhush.squad-toolkit", "registryUrl": regSrv.URL + "/redir/1"}, http.StatusBadGateway, api.ErrCodePluginRegistryFetchFailed},
		{"huge-index", map[string]any{"id": "rushhush.squad-toolkit", "registryUrl": regSrv.URL + "/huge-index.json"}, http.StatusRequestEntityTooLarge, api.ErrCodePluginPackageTooLarge},
		{"ssrf-metadata", map[string]any{"id": "rushhush.squad-toolkit", "registryUrl": "https://169.254.169.254/index.json"}, http.StatusBadRequest, "PLUGIN_REGISTRY_URL_INVALID"},
		{"http-public", map[string]any{"id": "rushhush.squad-toolkit", "registryUrl": "http://example.com/index.json"}, http.StatusBadRequest, "PLUGIN_REGISTRY_URL_INVALID"},
		{"file-scheme", map[string]any{"id": "rushhush.squad-toolkit", "registryUrl": "file:///etc/passwd"}, http.StatusBadRequest, "PLUGIN_REGISTRY_URL_INVALID"},
	}
	for _, tc := range cases {
		resp, raw := doJSON(t, "POST", ts.URL+"/api/v1/admin/plugins/install", adminTok, tc.body)
		if resp.StatusCode != tc.wantStat || !strings.Contains(string(raw), tc.wantCode) {
			t.Fatalf("%s: expected %d %s, got %d: %s", tc.name, tc.wantStat, tc.wantCode, resp.StatusCode, raw)
		}
	}

	// Verify audit log captured registry metadata
	resp, raw = doJSON(t, "GET", ts.URL+"/api/v1/admin/audit-logs?limit=10", adminTok, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"source":"registry"`) || !strings.Contains(string(raw), v1SHA) {
		t.Fatalf("expected registry audit metadata, got %d: %s", resp.StatusCode, raw)
	}
}
