package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	"github.com/rushhush/rushhush-server/internal/store"
	"github.com/rushhush/rushhush-server/internal/supervisor"
	"github.com/rushhush/rushhush-server/internal/ws"
)

func newWiringTestServer(t *testing.T, cfg config.Config) (*api.Server, *store.Store, string) {
	t.Helper()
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
	srv = api.New(cfg, version, st, am, mm, hub, sup, nil)
	srv.SetLogBuffer(ring)

	hash, err := auth.HashPassword("secret123")
	if err != nil {
		t.Fatal(err)
	}
	u, err := st.CreateUser("owner", "Owner", hash, protocol.RoleOwner, false)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := am.SignAccessToken(u)
	if err != nil {
		t.Fatal(err)
	}
	return srv, st, tok
}

func TestInitWasmPluginHostDisabledByDefault(t *testing.T) {
	cfg := config.Default()
	cfg.Server.DataDir = t.TempDir()
	cfg.Auth.JWTSecret = "test-jwt-secret-key-0123456789abcdef"
	cfg.EasyTier.ServerID = "stest1234567"

	srv, _, _ := newWiringTestServer(t, cfg)
	host, err := initWasmPluginHost(context.Background(), cfg, srv)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if host != nil {
		_ = host.Close(context.Background())
		t.Fatal("expected nil host when wasm_plugins.enabled is false")
	}
	if _, err := os.Stat(cfg.PluginsDir()); !os.IsNotExist(err) {
		t.Fatalf("plugins dir should not be created when disabled, err=%v", err)
	}
}

func TestInitWasmPluginHostInvalidKeysRejected(t *testing.T) {
	cfg := config.Default()
	cfg.Server.DataDir = t.TempDir()
	cfg.Auth.JWTSecret = "test-jwt-secret-key-0123456789abcdef"
	cfg.EasyTier.ServerID = "stest1234567"
	cfg.WasmPlugins.Enabled = true
	cfg.WasmPlugins.TrustedPublicKeys = []string{"not-a-key"}

	srv, _, _ := newWiringTestServer(t, cfg)
	if _, err := initWasmPluginHost(context.Background(), cfg, srv); err == nil {
		t.Fatal("expected invalid trusted key error")
	}

	cfg.WasmPlugins.TrustedPublicKeys = nil
	cfg.WasmPlugins.RevokedKeyIDs = []string{"sha256:UPPER"}
	if _, err := initWasmPluginHost(context.Background(), cfg, srv); err == nil {
		t.Fatal("expected invalid revoked keyId error")
	}
}

func TestInitWasmPluginHostEndToEndHooks(t *testing.T) {
	cfg := config.Default()
	cfg.Server.DataDir = t.TempDir()
	cfg.Auth.JWTSecret = "test-jwt-secret-key-0123456789abcdef"
	cfg.EasyTier.ServerID = "stest1234567"
	cfg.WasmPlugins.Enabled = true
	cfg.WasmPlugins.DevMode = true

	srv, st, tok := newWiringTestServer(t, cfg)
	// Create a channel named with ID "general" if not already present (events.wasm replies to "general").
	chs, err := st.ListChannels()
	if err != nil {
		t.Fatal(err)
	}
	chID := ""
	for _, ch := range chs {
		if ch.ID == "general" {
			chID = ch.ID
			break
		}
	}
	if chID == "" {
		// Create default text channel via store; fallback to first channel if ID differs.
		if len(chs) > 0 {
			chID = chs[0].ID
		}
	}

	host, err := initWasmPluginHost(context.Background(), cfg, srv)
	if err != nil {
		t.Fatalf("initWasmPluginHost: %v", err)
	}
	defer host.Close(context.Background())

	// Send an HTTP message and confirm hooks run cleanly without breaking HTTP response.
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Create a new channel via API to exercise channelHook too.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/channels", strings.NewReader(`{"name":"bot-room","kind":"text"}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create channel status = %d", resp.StatusCode)
	}
	var created protocol.Channel
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	if chID == "" {
		chID = created.ID
	}

	// Verify SendPluginMessage creates a plugin-authored message and rejects unknown channels.
	if err := srv.SendPluginMessage(context.Background(), "test.bot", "Test Bot", created.ID, "hello from plugin"); err != nil {
		t.Fatalf("SendPluginMessage: %v", err)
	}
	if err := srv.SendPluginMessage(context.Background(), "test.bot", "Test Bot", "no-such-channel", "hello"); err == nil {
		t.Fatal("expected error for unknown channel")
	}
	msgs, err := st.ListMessages(created.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || msgs[0].AuthorID != "plugin:test.bot" || msgs[0].Content != "hello from plugin" {
		t.Fatalf("unexpected messages: %+v", msgs)
	}

	if _, err := os.Stat(filepath.Join(cfg.Server.DataDir, "plugins")); err != nil {
		t.Fatalf("expected plugins dir to exist: %v", err)
	}
}

func TestDefaultConfigNeverTrustsSpecTestKey(t *testing.T) {
	cfg := config.Default()
	cfg.Server.DataDir = t.TempDir()
	cfg.Auth.JWTSecret = "test-jwt-secret-key-0123456789abcdef"
	cfg.EasyTier.ServerID = "stest1234567"
	cfg.WasmPlugins.Enabled = true
	cfg.WasmPlugins.DevMode = false

	srv, _, _ := newWiringTestServer(t, cfg)
	host, err := initWasmPluginHost(context.Background(), cfg, srv)
	if err != nil {
		t.Fatalf("initWasmPluginHost: %v", err)
	}
	defer host.Close(context.Background())

	sample, err := os.ReadFile(filepath.Join("..", "..", "internal", "pluginhost", "testdata", "plugin-v2", "community.room-bot-0.1.0.rhplugin"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.Install(context.Background(), sample); pluginhost.CodeOf(err) != pluginhost.CodeSignatureUntrusted {
		t.Fatalf("default config must NOT trust spec test key; got %v", err)
	}
}
