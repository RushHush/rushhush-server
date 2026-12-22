package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rushhush/rushhush-server/internal/api"
	"github.com/rushhush/rushhush-server/internal/auth"
	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/mesh"
	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/store"
	"github.com/rushhush/rushhush-server/internal/ws"
)

func setupTestServer(t *testing.T) (*httptest.Server, *store.Store, config.Config) {
	t.Helper()
	cfg := config.Default()
	cfg.Auth.JWTSecret = "test-jwt-secret-key-0123456789abcdef"
	cfg.LiveKit.APIKey = "rh_test"
	cfg.LiveKit.APISecret = "lk-test-secret-0123456789abcdef"
	cfg.EasyTier.ServerID = "stest1234567"

	st, err := store.Open(":memory:", cfg)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	am := auth.NewManager(cfg.Auth.JWTSecret, 15*time.Minute, cfg.LiveKit.APIKey, cfg.LiveKit.APISecret)
	mm := mesh.NewManager(cfg.EasyTier.ServerID, []string{"udp://127.0.0.1:11010"})
	var srv *api.Server
	hub := ws.NewHub(st, am, func() protocol.ServerInfo { return srv.ServerInfo() })
	srv = api.New(cfg, "test", st, am, mm, hub, nil)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, cfg
}

func doJSON(t *testing.T, method, url, token string, body any) (*http.Response, []byte) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req, _ := http.NewRequest(method, url, &buf)
	req.Header.Set("Content-Type", "application/json")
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

func TestEasyTierRoomIsolationArgs(t *testing.T) {
	cfg := config.Default()
	cfg.EasyTier.ServerID = "s9k2m7abcdef"
	args := strings.Join(config.EasyTierServerArgs(cfg, nil), " ")
	if !strings.Contains(args, "--no-tun") || !strings.Contains(args, "--relay-all-peer-rpc") {
		t.Fatalf("missing required flags in %s", args)
	}
	if !strings.Contains(args, "rh-s9k2m7abcdef-* rhg-s9k2m7abcdef-*") {
		t.Fatalf("missing room isolation whitelist in %s", args)
	}
}

func TestAuthVoiceMeshAndModerationFlow(t *testing.T) {
	ts, st, _ := setupTestServer(t)

	// 1. Seed owner admin and invite.
	adminHash, err := auth.HashPassword("StrongPass123!")
	if err != nil {
		t.Fatal(err)
	}
	adminUser, err := st.CreateUser("admin", "Admin", adminHash, protocol.RoleOwner, false)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := st.CreateInvite(adminUser.ID, 2, 24)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Register without invite fails in invite mode.
	resp, _ := doJSON(t, "POST", ts.URL+"/api/v1/auth/register", "", map[string]any{
		"username": "alice", "password": "Password123!", "displayName": "Alice",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without invite, got %d", resp.StatusCode)
	}

	// 3. Register with valid invite succeeds.
	resp, raw := doJSON(t, "POST", ts.URL+"/api/v1/auth/register", "", map[string]any{
		"username": "alice", "password": "Password123!", "displayName": "Alice", "inviteCode": inv.Code, "platform": "desktop",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 register, got %d: %s", resp.StatusCode, raw)
	}
	var aliceAuth protocol.AuthResponse
	_ = json.Unmarshal(raw, &aliceAuth)

	// 4. Refresh token rotates and rejects old token.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/auth/refresh", "", map[string]any{
		"refreshToken": aliceAuth.Tokens.RefreshToken,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 refresh, got %d: %s", resp.StatusCode, raw)
	}
	resp, _ = doJSON(t, "POST", ts.URL+"/api/v1/auth/refresh", "", map[string]any{
		"refreshToken": aliceAuth.Tokens.RefreshToken,
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected reused refresh token to be rejected with 401, got %d", resp.StatusCode)
	}

	// 5. Native desktop joins ch_squad and gets EasyTier P2P ticket.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_squad/join", aliceAuth.Tokens.AccessToken, map[string]any{
		"capabilities": map[string]any{"supportsEasyTierP2p": true, "platform": "desktop"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("join failed: %d %s", resp.StatusCode, raw)
	}
	var joinResp protocol.JoinChannelResponse
	_ = json.Unmarshal(raw, &joinResp)
	if joinResp.InitialTransport != protocol.ActiveP2PDirect || joinResp.MeshTicket == nil {
		t.Fatalf("expected p2p_direct with meshTicket, got %+v", joinResp)
	}
	if !joinResp.MeshTicket.PrivateMode || !strings.HasPrefix(joinResp.MeshTicket.NetworkName, "rh-stest1234567-") {
		t.Fatalf("unexpected meshTicket: %+v", joinResp.MeshTicket)
	}

	// 6. Member can request Game LAN ticket; Guest is denied.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_squad/game-lan/join", aliceAuth.Tokens.AccessToken, map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected member game-lan 200, got %d: %s", resp.StatusCode, raw)
	}
	var gameTicket protocol.MeshTicket
	_ = json.Unmarshal(raw, &gameTicket)
	if !strings.HasPrefix(gameTicket.NetworkName, "rhg-stest1234567-") {
		t.Fatalf("expected rhg- isolated network name, got %s", gameTicket.NetworkName)
	}

	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/auth/guest", "", map[string]any{"displayName": "GuestBob", "platform": "web"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("guest login failed: %d %s", resp.StatusCode, raw)
	}
	var guestAuth protocol.AuthResponse
	_ = json.Unmarshal(raw, &guestAuth)
	resp, _ = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_squad/game-lan/join", guestAuth.Tokens.AccessToken, map[string]any{})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected guest game-lan 403, got %d", resp.StatusCode)
	}

	// 7. Web user blocked from p2p-only channel ch_duo.
	resp, _ = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_duo/join", guestAuth.Tokens.AccessToken, map[string]any{
		"capabilities": map[string]any{"supportsEasyTierP2p": false, "platform": "web"},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for web on p2p-only channel, got %d", resp.StatusCode)
	}

	// 8. Admin kicks alice -> mesh ticket keyRevision rotates & audit log written.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/auth/login", "", map[string]any{
		"username": "admin", "password": "StrongPass123!",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", resp.StatusCode, raw)
	}
	var adminAuth protocol.AuthResponse
	_ = json.Unmarshal(raw, &adminAuth)

	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/moderation/kick", adminAuth.Tokens.AccessToken, map[string]any{
		"channelId": "ch_squad", "userId": aliceAuth.User.ID, "reason": "test kick",
	})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("kick failed: %d %s", resp.StatusCode, raw)
	}

	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_squad/join", aliceAuth.Tokens.AccessToken, map[string]any{
		"capabilities": map[string]any{"supportsEasyTierP2p": true, "platform": "desktop"},
	})
	var joinAfter protocol.JoinChannelResponse
	_ = json.Unmarshal(raw, &joinAfter)
	if joinAfter.MeshTicket.KeyRevision <= joinResp.MeshTicket.KeyRevision {
		t.Fatalf("expected rotated keyRevision > %d, got %d", joinResp.MeshTicket.KeyRevision, joinAfter.MeshTicket.KeyRevision)
	}
	if joinAfter.MeshTicket.NetworkSecret == joinResp.MeshTicket.NetworkSecret {
		t.Fatalf("expected new mesh networkSecret after kick")
	}

	// 9. Admin audit logs contain kick & rotation.
	resp, raw = doJSON(t, "GET", ts.URL+"/api/v1/admin/audit-logs?limit=20", adminAuth.Tokens.AccessToken, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "mesh.ticket_rotated") {
		t.Fatalf("expected mesh.ticket_rotated audit log, got %d: %s", resp.StatusCode, raw)
	}

	// 10. Embedded web UI serves at / and /admin.
	resp, raw = doJSON(t, "GET", ts.URL+"/admin", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "RushHush") {
		t.Fatalf("expected SPA HTML at /admin, got %d", resp.StatusCode)
	}
}
