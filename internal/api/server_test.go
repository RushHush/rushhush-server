package api_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/rushhush/rushhush-server/internal/api"
	"github.com/rushhush/rushhush-server/internal/auth"
	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/logbuf"
	"github.com/rushhush/rushhush-server/internal/mesh"
	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/sfu"
	"github.com/rushhush/rushhush-server/internal/store"
	"github.com/rushhush/rushhush-server/internal/supervisor"
	"github.com/rushhush/rushhush-server/internal/ws"
)

func setupTestServerFull(t *testing.T) (*httptest.Server, *store.Store, config.Config, *logbuf.Ring, *supervisor.Supervisor) {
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
	sup := supervisor.New(supervisor.ProcessSpec{Name: "easytier", Binary: filepath.Join(cfg.Server.DataDir, "nonexistent")})
	sup.SetLogSink(ring.Add)
	var srv *api.Server
	hub := ws.NewHub(st, am, func() protocol.ServerInfo { return srv.ServerInfo() })
	engine, err := sfu.New(sfu.Config{UDPPort: 0}, hub.SendToUser, hub.BroadcastToRoom)
	if err != nil {
		t.Fatalf("new sfu: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	hub.AttachSFU(engine)
	srv = api.New(cfg, "test", st, am, mm, hub, sup, engine)
	srv.SetLogBuffer(ring)
	srv.SetConfigPath(filepath.Join(cfg.Server.DataDir, "config.yaml"))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, cfg, ring, sup
}

func setupTestServer(t *testing.T) (*httptest.Server, *store.Store, config.Config) {
	ts, st, cfg, _, _ := setupTestServerFull(t)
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
	// 5. Native desktop joins ch_squad without Game LAN -> starts on SFU (no separate voice meshTicket).
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_squad/join", aliceAuth.Tokens.AccessToken, map[string]any{
		"capabilities": map[string]any{"supportsEasyTierP2p": true, "platform": "desktop"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("join failed: %d %s", resp.StatusCode, raw)
	}
	var joinResp protocol.JoinChannelResponse
	_ = json.Unmarshal(raw, &joinResp)
	if joinResp.InitialTransport != protocol.ActiveSFU || joinResp.MeshTicket != nil {
		t.Fatalf("expected sfu without separate voice meshTicket before Game LAN, got %+v", joinResp)
	}

	// 6. Member can request Game LAN ticket; Guest is denied.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_squad/game-lan/join", aliceAuth.Tokens.AccessToken, map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected member game-lan 200, got %d: %s", resp.StatusCode, raw)
	}
	var gameTicket protocol.MeshTicket
	_ = json.Unmarshal(raw, &gameTicket)
	if !strings.HasPrefix(gameTicket.NetworkName, "rhg-stest1234567-") || gameTicket.AudioPort != 19100 {
		t.Fatalf("expected rhg- isolated network name with audioPort=19100, got %+v", gameTicket)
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
	if joinAfter.InitialTransport != protocol.ActiveSFU || joinAfter.MeshTicket != nil {
		t.Fatalf("expected sfu without separate voice ticket after kick, got %+v", joinAfter)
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

	// 11. Password-protected channel preserves P2P capabilities (no double body read).
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels", adminAuth.Tokens.AccessToken, map[string]any{
		"name": "Secret P2P", "kind": "voice", "transportMode": "p2p", "p2pMaxPeers": 4, "audioProfile": "music", "password": "room-password",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create password channel failed: %d %s", resp.StatusCode, raw)
	}
	var secretCh protocol.Channel
	_ = json.Unmarshal(raw, &secretCh)
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/"+secretCh.ID+"/join", aliceAuth.Tokens.AccessToken, map[string]any{
		"password":     "room-password",
		"capabilities": map[string]any{"supportsEasyTierP2p": true, "platform": "desktop"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("join password p2p channel failed: %d %s", resp.StatusCode, raw)
	}
	var secJoin protocol.JoinChannelResponse
	_ = json.Unmarshal(raw, &secJoin)
	if secJoin.RTC.URL != "builtin://pion" {
		t.Fatalf("expected builtin://pion rtc.url, got %q", secJoin.RTC.URL)
	}
	if secJoin.InitialTransport != protocol.ActiveSFU {
		t.Fatalf("expected sfu on password channel before Game LAN, got %s", secJoin.InitialTransport)
	}

	// 12. Readyz reports embedded sfu up.
	resp, raw = doJSON(t, "GET", ts.URL+"/api/v1/readyz", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"sfu":"up"`) {
		t.Fatalf("expected readyz sfu=up, got %d: %s", resp.StatusCode, raw)
	}
}

func wsConnectAndAuth(t *testing.T, baseURL, token string, supportsP2P bool) *websocket.Conn {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(baseURL, "http") + "/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(websocket.StatusNormalClosure, "") })

	hello, _ := json.Marshal(map[string]any{
		"id":   "h1",
		"type": "auth.hello",
		"payload": map[string]any{
			"accessToken":         token,
			"platform":            "desktop",
			"supportsEasyTierP2p": supportsP2P,
			"privacyRelayOnly":    false,
		},
	})
	if err := conn.Write(ctx, websocket.MessageText, hello); err != nil {
		t.Fatalf("ws write hello: %v", err)
	}
	// Expect session.snapshot
	env := waitForWSEvent(t, conn, "session.snapshot")
	if env.Type != "session.snapshot" {
		t.Fatalf("expected session.snapshot, got %s", env.Type)
	}
	return conn
}

type wsEnv struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

func waitForWSEvent(t *testing.T, conn *websocket.Conn, wantType string) wsEnv {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("timeout waiting for ws event %q: %v", wantType, err)
		}
		var env wsEnv
		if err := json.Unmarshal(data, &env); err == nil && env.Type == wantType {
			return env
		}
	}
}

func uploadMultipart(t *testing.T, url, token, fieldName, filename string, content []byte) (*http.Response, []byte) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile(fieldName, filename)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(content)
	_ = mw.Close()

	req, _ := http.NewRequest("POST", url, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp, raw
}

func TestMoveAndRequestTransportWS(t *testing.T) {
	ts, st, _ := setupTestServer(t)

	ownerHash, _ := auth.HashPassword("OwnerPass123!")
	_, err := st.CreateUser("owner", "Owner", ownerHash, protocol.RoleOwner, false)
	if err != nil {
		t.Fatal(err)
	}
	memberHash, _ := auth.HashPassword("MemberPass123!")
	_, err = st.CreateUser("bob", "Bob", memberHash, protocol.RoleMember, false)
	if err != nil {
		t.Fatal(err)
	}

	_, ownerRaw := doJSON(t, "POST", ts.URL+"/api/v1/auth/login", "", map[string]any{"username": "owner", "password": "OwnerPass123!"})
	var ownerAuth protocol.AuthResponse
	_ = json.Unmarshal(ownerRaw, &ownerAuth)

	_, bobRaw := doJSON(t, "POST", ts.URL+"/api/v1/auth/login", "", map[string]any{"username": "bob", "password": "MemberPass123!"})
	var bobAuth protocol.AuthResponse
	_ = json.Unmarshal(bobRaw, &bobAuth)

	bobWS := wsConnectAndAuth(t, ts.URL, bobAuth.Tokens.AccessToken, true)

	// Bob joins ch_lobby as desktop P2P capable.
	resp, raw := doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_lobby/join", bobAuth.Tokens.AccessToken, map[string]any{
		"capabilities": map[string]any{"supportsEasyTierP2p": true, "platform": "desktop"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bob join failed: %d %s", resp.StatusCode, raw)
	}
	_ = waitForWSEvent(t, bobWS, "voice.member_joined")

	// Member cannot move users.
	resp, _ = doJSON(t, "POST", ts.URL+"/api/v1/moderation/move", bobAuth.Tokens.AccessToken, map[string]any{
		"channelId": "ch_lobby", "targetChannelId": "ch_squad", "userId": bobAuth.User.ID,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for member move, got %d", resp.StatusCode)
	}

	// Owner moves Bob to ch_squad.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/moderation/move", ownerAuth.Tokens.AccessToken, map[string]any{
		"channelId": "ch_lobby", "targetChannelId": "ch_squad", "userId": bobAuth.User.ID,
	})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 move, got %d: %s", resp.StatusCode, raw)
	}
	_ = waitForWSEvent(t, bobWS, "voice.member_left")
	_ = waitForWSEvent(t, bobWS, "voice.member_joined")
	moved := waitForWSEvent(t, bobWS, "moderation.moved")
	if !strings.Contains(string(moved.Payload), `"toChannelId":"ch_squad"`) {
		t.Fatalf("unexpected moderation.moved payload: %s", moved.Payload)
	}

	// Audit log contains moderation.move.
	_, auditRaw := doJSON(t, "GET", ts.URL+"/api/v1/admin/audit-logs?limit=10", ownerAuth.Tokens.AccessToken, nil)
	if !strings.Contains(string(auditRaw), "moderation.move") {
		t.Fatalf("expected moderation.move in audit logs: %s", auditRaw)
	}

	// Bob reports active Game LAN on ch_squad -> upgrades to p2p_direct.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	lanOn, _ := json.Marshal(map[string]any{
		"id":   "lan1",
		"type": "game_lan.status",
		"payload": map[string]any{
			"active":      true,
			"channelId":   "ch_squad",
			"networkName": "rhg-test-ch_squad",
			"virtualIpv4": "10.144.20.2/24",
			"audioPort":   19100,
		},
	})
	if err := bobWS.Write(ctx, websocket.MessageText, lanOn); err != nil {
		t.Fatalf("ws write game_lan.status: %v", err)
	}
	swLan := waitForWSEvent(t, bobWS, "transport.switch")
	if !strings.Contains(string(swLan.Payload), `"targetTransport":"p2p_direct"`) {
		t.Fatalf("expected p2p_direct after Game LAN active, got %s", swLan.Payload)
	}

	// Bob toggles privacyRelayOnly via voice.request_transport -> falls back to sfu (no P2P IP exposure).
	reqRelay, _ := json.Marshal(map[string]any{
		"id":   "rt1",
		"type": "voice.request_transport",
		"payload": map[string]any{
			"channelId":        "ch_squad",
			"privacyRelayOnly": true,
		},
	})
	if err := bobWS.Write(ctx, websocket.MessageText, reqRelay); err != nil {
		t.Fatalf("ws write request_transport: %v", err)
	}
	sw1 := waitForWSEvent(t, bobWS, "transport.switch")
	if !strings.Contains(string(sw1.Payload), `"targetTransport":"sfu"`) {
		t.Fatalf("expected sfu switch on privacyRelayOnly, got %s", sw1.Payload)
	}

	// Bob switches to server/SFU explicitly.
	reqSFU, _ := json.Marshal(map[string]any{
		"id":   "rt2",
		"type": "voice.request_transport",
		"payload": map[string]any{
			"channelId":     "ch_squad",
			"preferredMode": "server",
		},
	})
	if err := bobWS.Write(ctx, websocket.MessageText, reqSFU); err != nil {
		t.Fatalf("ws write request_transport sfu: %v", err)
	}
	sw2 := waitForWSEvent(t, bobWS, "transport.switch")
	if !strings.Contains(string(sw2.Payload), `"targetTransport":"sfu"`) {
		t.Fatalf("expected sfu switch, got %s", sw2.Payload)
	}
}

func TestAttachmentsAndMessagePin(t *testing.T) {
	ts, st, cfg := setupTestServer(t)

	pwHash, _ := auth.HashPassword("UserPass123!")
	_, err := st.CreateUser("charlie", "Charlie", pwHash, protocol.RoleMember, false)
	if err != nil {
		t.Fatal(err)
	}
	_, loginRaw := doJSON(t, "POST", ts.URL+"/api/v1/auth/login", "", map[string]any{"username": "charlie", "password": "UserPass123!"})
	var authResp protocol.AuthResponse
	_ = json.Unmarshal(loginRaw, &authResp)

	wsConn := wsConnectAndAuth(t, ts.URL, authResp.Tokens.AccessToken, false)

	// 1. Valid 1x1 PNG upload.
	pngBytes, _ := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
	resp, raw := uploadMultipart(t, ts.URL+"/api/v1/channels/ch_announce/attachments", authResp.Tokens.AccessToken, "file", "../../evil shot.png", pngBytes)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 png upload, got %d: %s", resp.StatusCode, raw)
	}
	var imgAtt protocol.Attachment
	_ = json.Unmarshal(raw, &imgAtt)
	if !imgAtt.IsImage || imgAtt.ContentType != "image/png" || !strings.HasPrefix(imgAtt.ID, "att_") {
		t.Fatalf("unexpected attachment response: %+v", imgAtt)
	}
	// Stored file uses layered key with random att_* ID, never user filename.
	var storedFiles []string
	_ = filepath.WalkDir(filepath.Join(cfg.Server.DataDir, "uploads"), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			storedFiles = append(storedFiles, d.Name())
		}
		return nil
	})
	if len(storedFiles) != 1 || !strings.HasPrefix(storedFiles[0], "att_") || strings.Contains(storedFiles[0], "evil") {
		t.Fatalf("unexpected stored upload files: %+v", storedFiles)
	}

	// 2. Reject disallowed extension & spoofed content.
	resp, _ = uploadMultipart(t, ts.URL+"/api/v1/channels/ch_announce/attachments", authResp.Tokens.AccessToken, "file", "malware.exe", []byte("MZ..."))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for .exe, got %d", resp.StatusCode)
	}
	resp, _ = uploadMultipart(t, ts.URL+"/api/v1/channels/ch_announce/attachments", authResp.Tokens.AccessToken, "file", "fake.png", []byte("<html>not a png</html>"))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for spoofed png, got %d", resp.StatusCode)
	}

	// 3. Require auth by default; download image inline with ?token= (for native <img>).
	unauthResp, err := http.Get(ts.URL + imgAtt.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth when requireAuthDownload=true, got %d", unauthResp.StatusCode)
	}
	getResp, err := http.Get(ts.URL + imgAtt.URL + "?token=" + authResp.Tokens.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	defer getResp.Body.Close()
	gotBytes, _ := io.ReadAll(getResp.Body)
	if getResp.StatusCode != http.StatusOK || !bytes.Equal(gotBytes, pngBytes) {
		t.Fatalf("unexpected image GET: status=%d len=%d", getResp.StatusCode, len(gotBytes))
	}
	if !strings.HasPrefix(getResp.Header.Get("Content-Disposition"), "inline") {
		t.Fatalf("expected inline disposition for image, got %q", getResp.Header.Get("Content-Disposition"))
	}

	// 4. Upload .txt -> served as attachment.
	resp, raw = uploadMultipart(t, ts.URL+"/api/v1/channels/ch_announce/attachments", authResp.Tokens.AccessToken, "file", "notes.txt", []byte("hello rushhush"))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 txt upload, got %d: %s", resp.StatusCode, raw)
	}
	var txtAtt protocol.Attachment
	_ = json.Unmarshal(raw, &txtAtt)
	txtReq, _ := http.NewRequest("GET", ts.URL+txtAtt.URL, nil)
	txtReq.Header.Set("Authorization", "Bearer "+authResp.Tokens.AccessToken)
	txtResp, err := http.DefaultClient.Do(txtReq)
	if err != nil {
		t.Fatal(err)
	}
	defer txtResp.Body.Close()
	if !strings.HasPrefix(txtResp.Header.Get("Content-Disposition"), "attachment") {
		t.Fatalf("expected attachment disposition for txt, got %q", txtResp.Header.Get("Content-Disposition"))
	}

	// 5. Empty message rejected; message with attachmentIds succeeds.
	resp, _ = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_announce/messages", authResp.Tokens.AccessToken, map[string]any{"content": "   "})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty message, got %d", resp.StatusCode)
	}

	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_announce/messages", authResp.Tokens.AccessToken, map[string]any{
		"content":       "Look at this screenshot",
		"attachmentIds": []string{imgAtt.ID, txtAtt.ID},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 message with attachments, got %d: %s", resp.StatusCode, raw)
	}
	var msg protocol.Message
	_ = json.Unmarshal(raw, &msg)
	if len(msg.Attachments) != 2 || msg.Pinned {
		t.Fatalf("unexpected created message: %+v", msg)
	}
	_ = waitForWSEvent(t, wsConn, "message.created")

	// 6. List messages includes attachments and pinned.
	resp, raw = doJSON(t, "GET", ts.URL+"/api/v1/channels/ch_announce/messages", authResp.Tokens.AccessToken, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), imgAtt.ID) || !strings.Contains(string(raw), `"pinned":false`) {
		t.Fatalf("unexpected listMessages: %d %s", resp.StatusCode, raw)
	}

	// 7. Pin toggle & explicit unpin emit message.updated.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_announce/messages/"+msg.ID+"/pin", authResp.Tokens.AccessToken, map[string]any{})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 pin toggle, got %d: %s", resp.StatusCode, raw)
	}
	var pinnedMsg protocol.Message
	_ = json.Unmarshal(raw, &pinnedMsg)
	if !pinnedMsg.Pinned {
		t.Fatalf("expected pinned=true after toggle")
	}
	upd := waitForWSEvent(t, wsConn, "message.updated")
	if !strings.Contains(string(upd.Payload), `"pinned":true`) {
		t.Fatalf("expected message.updated pinned=true, got %s", upd.Payload)
	}

	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_announce/messages/"+msg.ID+"/pin", authResp.Tokens.AccessToken, map[string]any{"pinned": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 unpin, got %d: %s", resp.StatusCode, raw)
	}
	_ = json.Unmarshal(raw, &pinnedMsg)
	if pinnedMsg.Pinned {
		t.Fatalf("expected pinned=false after explicit unpin")
	}
}

func TestAdminUsersLogsRestartAndBackup(t *testing.T) {
	ts, st, cfg, ring, _ := setupTestServerFull(t)

	ownerHash, _ := auth.HashPassword("OwnerPass123!")
	ownerUser, err := st.CreateUser("admin", "Admin", ownerHash, protocol.RoleOwner, false)
	if err != nil {
		t.Fatal(err)
	}
	_, loginRaw := doJSON(t, "POST", ts.URL+"/api/v1/auth/login", "", map[string]any{"username": "admin", "password": "OwnerPass123!"})
	var ownerAuth protocol.AuthResponse
	_ = json.Unmarshal(loginRaw, &ownerAuth)

	// 1. Protect last owner from demotion and ban.
	resp, raw := doJSON(t, "PATCH", ts.URL+"/api/v1/admin/users/"+ownerUser.ID, ownerAuth.Tokens.AccessToken, map[string]any{"role": "admin"})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "LAST_OWNER") {
		t.Fatalf("expected 409 LAST_OWNER on demote, got %d: %s", resp.StatusCode, raw)
	}
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/users/"+ownerUser.ID, ownerAuth.Tokens.AccessToken, map[string]any{"banned": true})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "LAST_OWNER") {
		t.Fatalf("expected 409 LAST_OWNER on ban, got %d: %s", resp.StatusCode, raw)
	}

	// 2. Create user & patch role/displayName.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/admin/users", ownerAuth.Tokens.AccessToken, map[string]any{
		"username": "mod1", "displayName": "Mod One", "password": "ModPassword1!", "role": "moderator",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 create user, got %d: %s", resp.StatusCode, raw)
	}
	var modUser protocol.User
	_ = json.Unmarshal(raw, &modUser)
	if modUser.Role != protocol.RoleModerator || modUser.DisplayName != "Mod One" {
		t.Fatalf("unexpected created user: %+v", modUser)
	}

	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/users/"+modUser.ID, ownerAuth.Tokens.AccessToken, map[string]any{
		"role": "admin", "displayName": "Admin Two",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 patch user, got %d: %s", resp.StatusCode, raw)
	}
	var updatedMod protocol.User
	_ = json.Unmarshal(raw, &updatedMod)
	if updatedMod.Role != protocol.RoleAdmin || updatedMod.DisplayName != "Admin Two" {
		t.Fatalf("unexpected updated user: %+v", updatedMod)
	}

	// 3. Admin logs filtering.
	ring.Add("server", "info", "server booted")
	ring.Add("easytier", "warn", "easytier peer timeout")
	ring.Add("sfu", "info", "sfu ready")
	resp, raw = doJSON(t, "GET", ts.URL+"/api/v1/admin/logs?source=easytier&limit=10", ownerAuth.Tokens.AccessToken, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "easytier peer timeout") || strings.Contains(string(raw), "sfu ready") {
		t.Fatalf("unexpected filtered logs: %d %s", resp.StatusCode, raw)
	}

	// 4. Restart managed process.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/admin/processes/unknown/restart", ownerAuth.Tokens.AccessToken, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 unknown process, got %d: %s", resp.StatusCode, raw)
	}
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/admin/processes/easytier/restart", ownerAuth.Tokens.AccessToken, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"status":"restarting"`) {
		t.Fatalf("expected 200 restarting easytier, got %d: %s", resp.StatusCode, raw)
	}
	_, auditRaw := doJSON(t, "GET", ts.URL+"/api/v1/admin/audit-logs?limit=20", ownerAuth.Tokens.AccessToken, nil)
	if !strings.Contains(string(auditRaw), "process.restarted") {
		t.Fatalf("expected process.restarted audit log: %s", auditRaw)
	}

	// 5. Admin backup returns valid .tar.gz with rushhush.db + config.yaml.
	_ = os.WriteFile(filepath.Join(cfg.Server.DataDir, "config.yaml"), []byte("server:\n  name: TestBackup\n"), 0o600)
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/admin/backup", nil)
	req.Header.Set("Authorization", "Bearer "+ownerAuth.Tokens.AccessToken)
	bResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer bResp.Body.Close()
	if bResp.StatusCode != http.StatusOK || bResp.Header.Get("Content-Type") != "application/gzip" {
		t.Fatalf("unexpected backup response: status=%d ct=%q", bResp.StatusCode, bResp.Header.Get("Content-Type"))
	}
	gzr, err := gzip.NewReader(bResp.Body)
	if err != nil {
		t.Fatalf("invalid gzip stream: %v", err)
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	found := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar read error: %v", err)
		}
		data, _ := io.ReadAll(tr)
		found[hdr.Name] = data
	}
	if !bytes.HasPrefix(found["rushhush.db"], []byte("SQLite format 3")) {
		t.Fatalf("backup missing valid SQLite rushhush.db (len=%d)", len(found["rushhush.db"]))
	}
	if !strings.Contains(string(found["config.yaml"]), "TestBackup") {
		t.Fatalf("backup missing config.yaml: %q", string(found["config.yaml"]))
	}
}

func TestAdminChannelConfigUpdateAndDelete(t *testing.T) {
	ts, st, _, _, _ := setupTestServerFull(t)

	ownerHash, _ := auth.HashPassword("OwnerPass123!")
	if _, err := st.CreateUser("owner_cfg", "Owner", ownerHash, protocol.RoleOwner, false); err != nil {
		t.Fatal(err)
	}
	_, ownerRaw := doJSON(t, "POST", ts.URL+"/api/v1/auth/login", "", map[string]any{"username": "owner_cfg", "password": "OwnerPass123!"})
	var ownerAuth protocol.AuthResponse
	_ = json.Unmarshal(ownerRaw, &ownerAuth)

	_, guestRaw := doJSON(t, "POST", ts.URL+"/api/v1/auth/guest", "", map[string]any{"displayName": "Member", "platform": "desktop"})
	var guestAuth protocol.AuthResponse
	_ = json.Unmarshal(guestRaw, &guestAuth)

	// Create voice channel as owner.
	resp, raw := doJSON(t, "POST", ts.URL+"/api/v1/channels", ownerAuth.Tokens.AccessToken, map[string]any{
		"name": "Squad Room", "kind": "voice", "transportMode": "auto", "p2pMaxPeers": 6, "audioProfile": "voice",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 create channel, got %d: %s", resp.StatusCode, raw)
	}
	var ch protocol.Channel
	_ = json.Unmarshal(raw, &ch)

	// Non-admin rejected with 403.
	resp, _ = doJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+ch.ID, guestAuth.Tokens.AccessToken, map[string]any{"name": "Hack"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for guest PATCH, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, "DELETE", ts.URL+"/api/v1/channels/"+ch.ID, guestAuth.Tokens.AccessToken, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for guest DELETE, got %d", resp.StatusCode)
	}

	// Validation errors return 400.
	resp, _ = doJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+ch.ID, ownerAuth.Tokens.AccessToken, map[string]any{"transportMode": "bogus"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid transportMode, got %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+ch.ID, ownerAuth.Tokens.AccessToken, map[string]any{"p2pMaxPeers": 20})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid p2pMaxPeers, got %d", resp.StatusCode)
	}

	// Set password, verify omitted keeps it, empty string clears it, null clears it.
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+ch.ID, ownerAuth.Tokens.AccessToken, map[string]any{
		"name": "Squad Alpha", "position": 42, "password": "secret-pass",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 set password, got %d: %s", resp.StatusCode, raw)
	}
	_ = json.Unmarshal(raw, &ch)
	if ch.Name != "Squad Alpha" || ch.Position != 42 || !ch.HasPassword {
		t.Fatalf("unexpected updated channel: %+v", ch)
	}
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+ch.ID, ownerAuth.Tokens.AccessToken, map[string]any{"userLimit": 8})
	_ = json.Unmarshal(raw, &ch)
	if resp.StatusCode != http.StatusOK || !ch.HasPassword || ch.UserLimit != 8 {
		t.Fatalf("omitted password should stay set: status=%d %+v", resp.StatusCode, ch)
	}
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+ch.ID, ownerAuth.Tokens.AccessToken, map[string]any{"password": ""})
	_ = json.Unmarshal(raw, &ch)
	if resp.StatusCode != http.StatusOK || ch.HasPassword {
		t.Fatalf("empty string should clear password: status=%d %+v", resp.StatusCode, ch)
	}
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+ch.ID, ownerAuth.Tokens.AccessToken, map[string]any{"password": "pw2"})
	_ = json.Unmarshal(raw, &ch)
	if !ch.HasPassword {
		t.Fatalf("expected password set again")
	}
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+ch.ID, ownerAuth.Tokens.AccessToken, map[string]any{"password": nil})
	_ = json.Unmarshal(raw, &ch)
	if resp.StatusCode != http.StatusOK || ch.HasPassword {
		t.Fatalf("null should clear password: status=%d %+v", resp.StatusCode, ch)
	}

	// Connect guest via WS, join voice channel, and report Game LAN active (upgrades to p2p_direct).
	guestWS := wsConnectAndAuth(t, ts.URL, guestAuth.Tokens.AccessToken, true)
	defer guestWS.Close(websocket.StatusNormalClosure, "")
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/"+ch.ID+"/join", guestAuth.Tokens.AccessToken, map[string]any{
		"capabilities": map[string]any{"supportsEasyTierP2p": true, "platform": "desktop"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 join channel, got %d: %s", resp.StatusCode, raw)
	}
	_ = waitForWSEvent(t, guestWS, "voice.member_joined")
	lanCtx, lanCancel := context.WithTimeout(context.Background(), 3*time.Second)
	lanMsg, _ := json.Marshal(map[string]any{
		"id":   "lan-cfg",
		"type": "game_lan.status",
		"payload": map[string]any{
			"active":      true,
			"channelId":   ch.ID,
			"networkName": "rhg-test-" + ch.ID,
			"virtualIpv4": "10.144.20.9/24",
			"audioPort":   19100,
		},
	})
	if err := guestWS.Write(lanCtx, websocket.MessageText, lanMsg); err != nil {
		lanCancel()
		t.Fatalf("ws write game_lan.status: %v", err)
	}
	lanCancel()
	_ = waitForWSEvent(t, guestWS, "transport.switch")

	// Switching transportMode to server broadcasts channel.updated AND transport.switch to SFU.
	resp, _ = doJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+ch.ID, ownerAuth.Tokens.AccessToken, map[string]any{"transportMode": "server"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 switch mode, got %d", resp.StatusCode)
	}
	sw := waitForWSEvent(t, guestWS, "transport.switch")
	if !strings.Contains(string(sw.Payload), `"targetTransport":"sfu"`) {
		t.Fatalf("expected transport.switch to sfu, got %s", sw.Payload)
	}

	// Deleting active voice channel emits voice.member_left (channel_deleted) and channel.deleted.
	resp, _ = doJSON(t, "DELETE", ts.URL+"/api/v1/channels/"+ch.ID, ownerAuth.Tokens.AccessToken, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 delete channel, got %d", resp.StatusCode)
	}
	left := waitForWSEvent(t, guestWS, "voice.member_left")
	if !strings.Contains(string(left.Payload), `"reason":"channel_deleted"`) {
		t.Fatalf("expected channel_deleted reason, got %s", left.Payload)
	}
	del := waitForWSEvent(t, guestWS, "channel.deleted")
	if !strings.Contains(string(del.Payload), ch.ID) {
		t.Fatalf("expected channel.deleted for %s, got %s", ch.ID, del.Payload)
	}
}

func TestAdminUserRightClickActionsSync(t *testing.T) {
	ts, st, _, _, _ := setupTestServerFull(t)

	ownerHash, _ := auth.HashPassword("OwnerPass123!")
	if _, err := st.CreateUser("owner_u", "Owner", ownerHash, protocol.RoleOwner, false); err != nil {
		t.Fatal(err)
	}
	_, ownerRaw := doJSON(t, "POST", ts.URL+"/api/v1/auth/login", "", map[string]any{"username": "owner_u", "password": "OwnerPass123!"})
	var ownerAuth protocol.AuthResponse
	_ = json.Unmarshal(ownerRaw, &ownerAuth)

	_, guestRaw := doJSON(t, "POST", ts.URL+"/api/v1/auth/guest", "", map[string]any{"displayName": "NoxOld", "platform": "desktop"})
	var guestAuth protocol.AuthResponse
	_ = json.Unmarshal(guestRaw, &guestAuth)

	resp, raw := doJSON(t, "POST", ts.URL+"/api/v1/channels", ownerAuth.Tokens.AccessToken, map[string]any{
		"name": "Mod Test Room", "kind": "voice", "transportMode": "auto",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 create channel, got %d: %s", resp.StatusCode, raw)
	}
	var ch protocol.Channel
	_ = json.Unmarshal(raw, &ch)

	guestWS := wsConnectAndAuth(t, ts.URL, guestAuth.Tokens.AccessToken, true)
	defer guestWS.Close(websocket.StatusNormalClosure, "")
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/"+ch.ID+"/join", guestAuth.Tokens.AccessToken, map[string]any{
		"capabilities": map[string]any{"supportsEasyTierP2p": true, "platform": "desktop"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 join channel, got %d: %s", resp.StatusCode, raw)
	}
	_ = waitForWSEvent(t, guestWS, "voice.member_joined")

	// Rename online voice member -> voice.state_updated + presence.updated broadcast.
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/users/"+guestAuth.User.ID, ownerAuth.Tokens.AccessToken, map[string]any{
		"displayName": "NoxNew",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 rename, got %d: %s", resp.StatusCode, raw)
	}
	vs := waitForWSEvent(t, guestWS, "voice.state_updated")
	if !strings.Contains(string(vs.Payload), `"displayName":"NoxNew"`) {
		t.Fatalf("expected renamed voice.state_updated, got %s", vs.Payload)
	}
	pr := waitForWSEvent(t, guestWS, "presence.updated")
	if !strings.Contains(string(pr.Payload), `"displayName":"NoxNew"`) {
		t.Fatalf("expected renamed presence.updated, got %s", pr.Payload)
	}

	// Ban online voice member -> voice.member_left (banned) + moderation.kicked (banned).
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/users/"+guestAuth.User.ID, ownerAuth.Tokens.AccessToken, map[string]any{
		"banned": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 ban, got %d: %s", resp.StatusCode, raw)
	}
	left := waitForWSEvent(t, guestWS, "voice.member_left")
	if !strings.Contains(string(left.Payload), `"reason":"banned"`) {
		t.Fatalf("expected banned leave reason, got %s", left.Payload)
	}
	kicked := waitForWSEvent(t, guestWS, "moderation.kicked")
	if !strings.Contains(string(kicked.Payload), `"reason":"banned"`) {
		t.Fatalf("expected banned kicked reason, got %s", kicked.Payload)
	}
}

func TestFourTierAudioProfileAndMultiBitrateCoexistence(t *testing.T) {
	ts, st, _, _, _ := setupTestServerFull(t)

	ownerHash, _ := auth.HashPassword("OwnerPass123!")
	if _, err := st.CreateUser("owner_b", "Owner", ownerHash, protocol.RoleOwner, false); err != nil {
		t.Fatal(err)
	}
	_, ownerRaw := doJSON(t, "POST", ts.URL+"/api/v1/auth/login", "", map[string]any{"username": "owner_b", "password": "OwnerPass123!"})
	var ownerAuth protocol.AuthResponse
	_ = json.Unmarshal(ownerRaw, &ownerAuth)

	_, aRaw := doJSON(t, "POST", ts.URL+"/api/v1/auth/guest", "", map[string]any{"displayName": "HiFiAlice", "platform": "desktop"})
	var aAuth protocol.AuthResponse
	_ = json.Unmarshal(aRaw, &aAuth)

	bobHash, _ := auth.HashPassword("BobPass123!")
	if _, err := st.CreateUser("bob_mb", "LowBob", bobHash, protocol.RoleMember, false); err != nil {
		t.Fatal(err)
	}
	bResp, bRaw := doJSON(t, "POST", ts.URL+"/api/v1/auth/login", "", map[string]any{"username": "bob_mb", "password": "BobPass123!"})
	if bResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 login bob, got %d: %s", bResp.StatusCode, bRaw)
	}
	var bAuth protocol.AuthResponse
	_ = json.Unmarshal(bRaw, &bAuth)

	// Invalid tier rejected on create.
	resp, _ := doJSON(t, "POST", ts.URL+"/api/v1/channels", ownerAuth.Tokens.AccessToken, map[string]any{
		"name": "Bad Tier", "kind": "voice", "audioProfile": "lossless999",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid audioProfile, got %d", resp.StatusCode)
	}

	// Alias "standard" normalizes to "voice".
	resp, raw := doJSON(t, "POST", ts.URL+"/api/v1/channels", ownerAuth.Tokens.AccessToken, map[string]any{
		"name": "MultiBitrate Room", "kind": "voice", "transportMode": "auto", "audioProfile": "standard",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 create channel, got %d: %s", resp.StatusCode, raw)
	}
	var ch protocol.Channel
	_ = json.Unmarshal(raw, &ch)
	if ch.AudioProfile != "voice" {
		t.Fatalf("expected standard normalized to voice, got %q", ch.AudioProfile)
	}

	// Cycle all 4 tiers via PATCH and reject invalid.
	for _, tier := range []string{"low", "voice", "high", "music"} {
		resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+ch.ID, ownerAuth.Tokens.AccessToken, map[string]any{
			"audioProfile": tier,
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 patch audioProfile=%s, got %d: %s", tier, resp.StatusCode, raw)
		}
		_ = json.Unmarshal(raw, &ch)
		if ch.AudioProfile != tier {
			t.Fatalf("expected audioProfile=%s, got %q", tier, ch.AudioProfile)
		}
	}
	resp, _ = doJSON(t, "PATCH", ts.URL+"/api/v1/channels/"+ch.ID, ownerAuth.Tokens.AccessToken, map[string]any{
		"audioProfile": "ultra",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid patched audioProfile, got %d", resp.StatusCode)
	}

	// Two users join the same music (128k) channel and coexist at different bitrates.
	wsA := wsConnectAndAuth(t, ts.URL, aAuth.Tokens.AccessToken, true)
	defer wsA.Close(websocket.StatusNormalClosure, "")
	wsB := wsConnectAndAuth(t, ts.URL, bAuth.Tokens.AccessToken, true)
	defer wsB.Close(websocket.StatusNormalClosure, "")

	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/"+ch.ID+"/join", aAuth.Tokens.AccessToken, map[string]any{
		"capabilities": map[string]any{"supportsEasyTierP2p": true, "platform": "desktop"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 join A, got %d: %s", resp.StatusCode, raw)
	}
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/"+ch.ID+"/join", bAuth.Tokens.AccessToken, map[string]any{
		"capabilities": map[string]any{"supportsEasyTierP2p": true, "platform": "desktop"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 join B, got %d: %s", resp.StatusCode, raw)
	}

	// User B drops only their own outbound bitrate to low (32k) while User A stays at music (128k).
	sendMsg := func(conn *websocket.Conn, payload map[string]any) {
		b, _ := json.Marshal(payload)
		if err := conn.Write(t.Context(), websocket.MessageText, b); err != nil {
			t.Fatalf("ws write failed: %v", err)
		}
	}
	sendMsg(wsB, map[string]any{
		"id": "b1", "type": "voice.update_state", "ts": 0,
		"payload": map[string]any{
			"channelId": ch.ID, "audioTier": "low", "audioBitrateKbps": 32,
		},
	})

	ev := waitForWSEvent(t, wsA, "voice.state_updated")
	var vs protocol.VoiceMemberState
	if err := json.Unmarshal(ev.Payload, &vs); err != nil {
		t.Fatalf("unmarshal voice.state_updated: %v", err)
	}
	if vs.UserID != bAuth.User.ID || vs.AudioTier != "low" || vs.AudioBitrateKbps != 32 {
		t.Fatalf("expected Bob updated to low/32, got %+v", vs)
	}

	// Fresh snapshot should show Alice at music/128 and Bob at low/32 simultaneously.
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	obsConn, _, err := websocket.Dial(t.Context(), wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial observer: %v", err)
	}
	defer obsConn.Close(websocket.StatusNormalClosure, "")
	sendMsg(obsConn, map[string]any{
		"id": "obs_h", "type": "auth.hello",
		"payload": map[string]any{"accessToken": ownerAuth.Tokens.AccessToken, "platform": "web", "supportsEasyTierP2p": false},
	})
	snapEv := waitForWSEvent(t, obsConn, "session.snapshot")
	var snap struct {
		VoiceStates map[string][]protocol.VoiceMemberState `json:"voiceStates"`
	}
	if err := json.Unmarshal(snapEv.Payload, &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	foundA, foundB := false, false
	for _, m := range snap.VoiceStates[ch.ID] {
		if m.UserID == aAuth.User.ID && m.AudioTier == "music" && m.AudioBitrateKbps == 128 {
			foundA = true
		}
		if m.UserID == bAuth.User.ID && m.AudioTier == "low" && m.AudioBitrateKbps == 32 {
			foundB = true
		}
	}
	if !foundA || !foundB {
		t.Fatalf("expected Alice(music/128) and Bob(low/32) coexisting in room, got %+v", snap.VoiceStates[ch.ID])
	}
}

func TestCapabilityNegotiationAndHotToggle(t *testing.T) {
	// a) GET /api/v1/server/info reports capabilities based on EasyTier and Game LAN settings.
	ts, st, _, _, _ := setupTestServerFull(t)

	resp, raw := doJSON(t, "GET", ts.URL+"/api/v1/server/info", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 server/info, got %d: %s", resp.StatusCode, raw)
	}
	var info protocol.ServerInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatalf("unmarshal server/info: %v", err)
	}
	for _, want := range []string{"voice.opus", "storage.presign", "mesh.easytier", "game.lan"} {
		if !protocol.HasCapability(info.Capabilities, want) {
			t.Fatalf("expected server/info capabilities to include %q, got %v", want, info.Capabilities)
		}
	}

	// Disable Game LAN -> game.lan removed while mesh.easytier stays.
	gl, err := st.GetGameLanSettings()
	if err != nil {
		t.Fatal(err)
	}
	gl.Enabled = false
	if err := st.UpdateGameLanSettings(gl); err != nil {
		t.Fatal(err)
	}
	resp, raw = doJSON(t, "GET", ts.URL+"/api/v1/server/info", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 server/info after disabling game lan, got %d: %s", resp.StatusCode, raw)
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatalf("unmarshal server/info: %v", err)
	}
	if !protocol.HasCapability(info.Capabilities, "mesh.easytier") || protocol.HasCapability(info.Capabilities, "game.lan") {
		t.Fatalf("expected mesh.easytier without game.lan, got %v", info.Capabilities)
	}

	// EasyTier disabled -> neither mesh.easytier nor game.lan advertised.
	noETCfg := config.Default()
	noETCfg.Server.DataDir = t.TempDir()
	noETCfg.Auth.JWTSecret = "test-jwt-secret-key-no-easytier-0123"
	noETCfg.EasyTier.Enabled = false
	noETStore, err := store.Open(":memory:", noETCfg)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = noETStore.Close() })
	noETAuth := auth.NewManager(noETCfg.Auth.JWTSecret, 15*time.Minute)
	var noETSrv *api.Server
	noETHub := ws.NewHub(noETStore, noETAuth, func() protocol.ServerInfo { return noETSrv.ServerInfo() })
	noETSrv = api.New(noETCfg, "test", noETStore, noETAuth, nil, noETHub, nil, nil)
	noETTS := httptest.NewServer(noETSrv.Handler())
	t.Cleanup(noETTS.Close)

	resp, raw = doJSON(t, "GET", noETTS.URL+"/api/v1/server/info", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 server/info (no easytier), got %d: %s", resp.StatusCode, raw)
	}
	info = protocol.ServerInfo{}
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatalf("unmarshal server/info (no easytier): %v", err)
	}
	if !protocol.HasCapability(info.Capabilities, "voice.opus") || !protocol.HasCapability(info.Capabilities, "storage.presign") {
		t.Fatalf("expected base capabilities when easytier disabled, got %v", info.Capabilities)
	}
	if protocol.HasCapability(info.Capabilities, "mesh.easytier") || protocol.HasCapability(info.Capabilities, "game.lan") {
		t.Fatalf("did not expect mesh.easytier/game.lan when easytier disabled, got %v", info.Capabilities)
	}

	// b) POST /api/v1/channels/{id}/join using capabilities.features without legacy boolean.
	aliceHash, err := auth.HashPassword("AlicePass123!")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser("cap_alice", "CapAlice", aliceHash, protocol.RoleMember, false); err != nil {
		t.Fatal(err)
	}
	bobHash, err := auth.HashPassword("BobPass123!")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser("cap_bob", "CapBob", bobHash, protocol.RoleMember, false); err != nil {
		t.Fatal(err)
	}
	resp, aliceRaw := doJSON(t, "POST", ts.URL+"/api/v1/auth/login", "", map[string]any{"username": "cap_alice", "password": "AlicePass123!", "platform": "desktop"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("alice login failed: %d %s", resp.StatusCode, aliceRaw)
	}
	var aliceAuth protocol.AuthResponse
	_ = json.Unmarshal(aliceRaw, &aliceAuth)

	resp, bobRaw := doJSON(t, "POST", ts.URL+"/api/v1/auth/login", "", map[string]any{"username": "cap_bob", "password": "BobPass123!", "platform": "desktop"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bob login failed: %d %s", resp.StatusCode, bobRaw)
	}
	var bobAuth protocol.AuthResponse
	_ = json.Unmarshal(bobRaw, &bobAuth)

	// Authenticate Alice via WS using new capabilities field (supportsEasyTierP2p omitted).
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	aliceWS, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("ws dial alice: %v", err)
	}
	defer aliceWS.Close(websocket.StatusNormalClosure, "")
	writeWS := func(conn *websocket.Conn, msg map[string]any) {
		t.Helper()
		b, _ := json.Marshal(msg)
		if err := conn.Write(ctx, websocket.MessageText, b); err != nil {
			t.Fatalf("ws write: %v", err)
		}
	}
	writeWS(aliceWS, map[string]any{
		"id":   "h-cap-a",
		"type": "auth.hello",
		"payload": map[string]any{
			"accessToken":  aliceAuth.Tokens.AccessToken,
			"platform":     "desktop",
			"capabilities": []string{"mesh.easytier", " MESH.EASYTIER ", "custom.cap"},
		},
	})
	_ = waitForWSEvent(t, aliceWS, "session.snapshot")

	// Alice joins ch_squad with features: ["mesh.easytier"] (no Game LAN yet) -> starts on SFU.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_squad/join", aliceAuth.Tokens.AccessToken, map[string]any{
		"capabilities": map[string]any{
			"platform": "desktop",
			"features": []string{"mesh.easytier", "mesh.easytier", "voice.opus"},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("alice join failed: %d %s", resp.StatusCode, raw)
	}
	var aliceJoin protocol.JoinChannelResponse
	_ = json.Unmarshal(raw, &aliceJoin)
	if aliceJoin.InitialTransport != protocol.ActiveSFU || aliceJoin.MeshTicket != nil {
		t.Fatalf("expected alice sfu before Game LAN, got %+v", aliceJoin)
	}
	joinedEv := waitForWSEvent(t, aliceWS, "voice.member_joined")
	var joinedPayload struct {
		Member protocol.VoiceMemberState `json:"member"`
	}
	if err := json.Unmarshal(joinedEv.Payload, &joinedPayload); err != nil {
		t.Fatalf("unmarshal voice.member_joined: %v", err)
	}
	if !joinedPayload.Member.SupportsP2P || len(joinedPayload.Member.Capabilities) != 2 || !protocol.HasCapability(joinedPayload.Member.Capabilities, "mesh.easytier") {
		t.Fatalf("expected deduplicated member capabilities with supportsP2p=true, got %+v", joinedPayload.Member)
	}

	// Alice reports Game LAN active on ch_squad -> upgrades to p2p_direct.
	writeWS(aliceWS, map[string]any{
		"id":   "lan-on",
		"type": "game_lan.status",
		"payload": map[string]any{
			"active":      true,
			"channelId":   "ch_squad",
			"networkName": "rhg-test-ch_squad",
			"virtualIpv4": "10.144.20.2/24",
			"audioPort":   19100,
		},
	})
	swLanOn := waitForWSEvent(t, aliceWS, "transport.switch")
	if !strings.Contains(string(swLanOn.Payload), `"targetTransport":"p2p_direct"`) {
		t.Fatalf("expected transport.switch to p2p_direct after Game LAN active, got %s", swLanOn.Payload)
	}
	_ = waitForWSEvent(t, aliceWS, "voice.state_updated")

	// Bob joins ch_lobby with features: [] -> sfu fallback.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_lobby/join", bobAuth.Tokens.AccessToken, map[string]any{
		"capabilities": map[string]any{
			"platform": "desktop",
			"features": []string{},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bob join failed: %d %s", resp.StatusCode, raw)
	}
	var bobJoin protocol.JoinChannelResponse
	_ = json.Unmarshal(raw, &bobJoin)
	if bobJoin.InitialTransport != protocol.ActiveSFU || bobJoin.MeshTicket != nil {
		t.Fatalf("expected bob sfu fallback with empty features, got %+v", bobJoin)
	}

	// c) Mid-call session.capabilities_update disables EasyTier -> updates VoiceMemberState & switches to sfu.
	writeWS(aliceWS, map[string]any{
		"id":   "cap-off",
		"type": "session.capabilities_update",
		"payload": map[string]any{
			"capabilities": []string{},
		},
	})
	updOff := waitForWSEvent(t, aliceWS, "voice.state_updated")
	var stateOff protocol.VoiceMemberState
	if err := json.Unmarshal(updOff.Payload, &stateOff); err != nil {
		t.Fatalf("unmarshal voice.state_updated (off): %v", err)
	}
	if stateOff.UserID != aliceAuth.User.ID || stateOff.SupportsP2P || len(stateOff.Capabilities) != 0 {
		t.Fatalf("expected alice supportsP2p=false and empty capabilities, got %+v", stateOff)
	}
	swOff := waitForWSEvent(t, aliceWS, "transport.switch")
	if !strings.Contains(string(swOff.Payload), `"targetTransport":"sfu"`) {
		t.Fatalf("expected transport.switch to sfu on capability disable, got %s", swOff.Payload)
	}
	// ApplyTransportDecisions also broadcasts voice.state_updated with activeTransport=sfu.
	updOffApplied := waitForWSEvent(t, aliceWS, "voice.state_updated")
	var stateOffApplied protocol.VoiceMemberState
	if err := json.Unmarshal(updOffApplied.Payload, &stateOffApplied); err != nil {
		t.Fatalf("unmarshal voice.state_updated (off applied): %v", err)
	}
	if stateOffApplied.ActiveTransport != protocol.ActiveSFU || stateOffApplied.SupportsP2P {
		t.Fatalf("expected activeTransport=sfu and supportsP2p=false after switch, got %+v", stateOffApplied)
	}

	// Re-enabling mesh.easytier mid-call (Game LAN still active on ch_squad) restores p2p_direct.
	writeWS(aliceWS, map[string]any{
		"id":   "cap-on",
		"type": "session.capabilities_update",
		"payload": map[string]any{
			"capabilities": []string{"mesh.easytier"},
		},
	})
	updOn := waitForWSEvent(t, aliceWS, "voice.state_updated")
	var stateOn protocol.VoiceMemberState
	if err := json.Unmarshal(updOn.Payload, &stateOn); err != nil {
		t.Fatalf("unmarshal voice.state_updated (on): %v", err)
	}
	if stateOn.UserID != aliceAuth.User.ID || !stateOn.SupportsP2P || !protocol.HasCapability(stateOn.Capabilities, "mesh.easytier") {
		t.Fatalf("expected alice supportsP2p=true with mesh.easytier on re-enable, got %+v", stateOn)
	}
	swOn := waitForWSEvent(t, aliceWS, "transport.switch")
	if !strings.Contains(string(swOn.Payload), `"targetTransport":"p2p_direct"`) {
		t.Fatalf("expected transport.switch to p2p_direct on capability re-enable, got %s", swOn.Payload)
	}

	// Leaving voice does NOT clear Alice's Game LAN session; re-joining ch_squad immediately restores p2p_direct.
	resp, _ = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_squad/leave", aliceAuth.Tokens.AccessToken, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 leave, got %d", resp.StatusCode)
	}
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_squad/join", aliceAuth.Tokens.AccessToken, map[string]any{
		"capabilities": map[string]any{"supportsEasyTierP2p": true, "platform": "desktop"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("re-join failed: %d %s", resp.StatusCode, raw)
	}
	var rejoin protocol.JoinChannelResponse
	_ = json.Unmarshal(raw, &rejoin)
	if rejoin.InitialTransport != protocol.ActiveP2PDirect {
		t.Fatalf("expected immediate p2p_direct on re-join while Game LAN active, got %+v", rejoin)
	}
	// Drain re-join's transport.switch to p2p_direct before asserting lan-off switches back to sfu.
	_ = waitForWSEvent(t, aliceWS, "transport.switch")

	// Stopping Game LAN switches Alice back to SFU.
	writeWS(aliceWS, map[string]any{
		"id":   "lan-off",
		"type": "game_lan.status",
		"payload": map[string]any{
			"active": false,
		},
	})
	swLanOff := waitForWSEvent(t, aliceWS, "transport.switch")
	if !strings.Contains(string(swLanOff.Payload), `"targetTransport":"sfu"`) {
		t.Fatalf("expected transport.switch to sfu after Game LAN stopped, got %s", swLanOff.Payload)
	}
}
