package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rushhush/rushhush-server/internal/auth"
	"github.com/rushhush/rushhush-server/internal/blobstore"
	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/logbuf"
	"github.com/rushhush/rushhush-server/internal/mesh"
	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/sfu"
	"github.com/rushhush/rushhush-server/internal/store"
	"github.com/rushhush/rushhush-server/internal/supervisor"
	"github.com/rushhush/rushhush-server/internal/updater"
	"github.com/rushhush/rushhush-server/internal/webui"
	"github.com/rushhush/rushhush-server/internal/ws"
	"gopkg.in/yaml.v3"
)

const refreshCookieName = "rh_refresh"

type Server struct {
	cfg           config.Config
	cfgPath       string
	version       string
	store         *store.Store
	auth          *auth.Manager
	mesh          *mesh.Manager
	hub           *ws.Hub
	sup           *supervisor.Supervisor
	sfu           *sfu.SFU
	logs          *logbuf.Ring
	limiter       *rateLimiter
	uploadLimiter *rateLimiter
	storage       *blobstore.Registry
	storageSecret string
	// messageHook / messageHooks and channelHook observe created messages and
	// channel lifecycle changes for optional plugin runtimes; empty when disabled.
	hookMu              sync.RWMutex
	messageHook         func(protocol.Message)
	messageHooks        []func(protocol.Message)
	channelHook         func(action, channelID string, data map[string]any)
	pluginRegistryMu    sync.RWMutex
	pluginRegistryIndex *RoomPluginRegistryIndex
	pluginAdmin         PluginAdmin
}

type ctxKeyUser struct{}

func New(cfg config.Config, version string, st *store.Store, am *auth.Manager, mm *mesh.Manager, hub *ws.Hub, sup *supervisor.Supervisor, sfuEngine *sfu.SFU) *Server {
	s := &Server{
		cfg:           cfg,
		cfgPath:       "config.yaml",
		version:       version,
		store:         st,
		auth:          am,
		mesh:          mm,
		hub:           hub,
		sup:           sup,
		sfu:           sfuEngine,
		logs:          logbuf.New(1000),
		limiter:       newRateLimiter(30, time.Minute),
		uploadLimiter: newRateLimiter(20, time.Minute),
	}
	s.initStorageRegistry()
	if hub != nil {
		hub.SetTransportEvaluator(s.evaluateTransport)
	}
	return s
}

func (s *Server) StorageRegistry() *blobstore.Registry {
	return s.storage
}

func (s *Server) SetConfigPath(path string) {
	if path != "" {
		s.cfgPath = path
	}
}

func (s *Server) SetLogBuffer(ring *logbuf.Ring) {
	if ring != nil {
		s.logs = ring
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /api/v1/readyz", s.handleReadyz)
	mux.HandleFunc("GET /api/v1/server/info", s.handleServerInfo)

	mux.HandleFunc("POST /api/v1/auth/register", s.withRateLimit(s.handleRegister))
	mux.HandleFunc("POST /api/v1/auth/login", s.withRateLimit(s.handleLogin))
	mux.HandleFunc("POST /api/v1/auth/guest", s.withRateLimit(s.handleGuest))
	mux.HandleFunc("POST /api/v1/auth/refresh", s.withRateLimit(s.handleRefresh))
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)

	mux.HandleFunc("GET /api/v1/me", s.requireAuth(s.handleMe))

	mux.HandleFunc("GET /api/v1/channels", s.requireAuth(s.handleListChannels))
	mux.HandleFunc("POST /api/v1/channels", s.requireAuth(s.handleCreateChannel))
	mux.HandleFunc("PATCH /api/v1/channels/{channelId}", s.requireAuth(s.handleUpdateChannel))
	mux.HandleFunc("DELETE /api/v1/channels/{channelId}", s.requireAuth(s.handleDeleteChannel))
	mux.HandleFunc("POST /api/v1/channels/{channelId}/join", s.requireAuth(s.handleJoinChannel))
	mux.HandleFunc("POST /api/v1/channels/{channelId}/leave", s.requireAuth(s.handleLeaveChannel))
	mux.HandleFunc("POST /api/v1/channels/{channelId}/game-lan/join", s.requireAuth(s.handleJoinGameLan))

	mux.HandleFunc("GET /api/v1/channels/{channelId}/messages", s.requireAuth(s.handleListMessages))
	mux.HandleFunc("POST /api/v1/channels/{channelId}/messages", s.requireAuth(s.handleSendMessage))
	mux.HandleFunc("POST /api/v1/channels/{channelId}/messages/{messageId}/pin", s.requireAuth(s.handlePinMessage))

	mux.HandleFunc("POST /api/v1/channels/{channelId}/attachments/presign", s.requireAuth(s.withUploadRateLimit(s.handlePresignAttachment)))
	mux.HandleFunc("POST /api/v1/channels/{channelId}/attachments/{attachmentId}/complete", s.requireAuth(s.handleCompleteAttachment))
	mux.HandleFunc("POST /api/v1/channels/{channelId}/attachments", s.requireAuth(s.withUploadRateLimit(s.handleUploadAttachment)))
	mux.HandleFunc("GET /api/v1/attachments/{attachmentId}", s.handleGetAttachment)

	mux.HandleFunc("POST /api/v1/moderation/kick", s.requireAuth(s.handleKick))
	mux.HandleFunc("POST /api/v1/moderation/mute", s.requireAuth(s.handleServerMute))
	mux.HandleFunc("POST /api/v1/moderation/move", s.requireAuth(s.handleMove))

	mux.HandleFunc("GET /api/v1/admin/overview", s.requireAdmin(s.handleAdminOverview))
	mux.HandleFunc("GET /api/v1/admin/settings", s.requireAdmin(s.handleGetSettings))
	mux.HandleFunc("PATCH /api/v1/admin/settings", s.requireAdmin(s.handleUpdateSettings))
	mux.HandleFunc("GET /api/v1/admin/game-lan", s.requireAdmin(s.handleGetGameLan))
	mux.HandleFunc("PATCH /api/v1/admin/game-lan", s.requireAdmin(s.handleUpdateGameLan))
	mux.HandleFunc("GET /api/v1/admin/storage", s.requireAdmin(s.handleAdminGetStorage))
	mux.HandleFunc("PATCH /api/v1/admin/storage", s.requireAdmin(s.handleAdminUpdateStorage))
	mux.HandleFunc("POST /api/v1/admin/storage/test", s.requireAdmin(s.handleAdminTestStorage))
	mux.HandleFunc("POST /api/v1/admin/storage/cleanup", s.requireAdmin(s.handleAdminCleanupStorage))
	mux.HandleFunc("GET /api/v1/admin/users", s.requireAdmin(s.handleAdminUsers))
	mux.HandleFunc("POST /api/v1/admin/users", s.requireAdmin(s.handleAdminCreateUser))
	mux.HandleFunc("PATCH /api/v1/admin/users/{userId}", s.requireAdmin(s.handleAdminUpdateUser))
	mux.HandleFunc("GET /api/v1/admin/invites", s.requireAdmin(s.handleListInvites))
	mux.HandleFunc("POST /api/v1/admin/invites", s.requireAdmin(s.handleCreateInvite))
	mux.HandleFunc("GET /api/v1/admin/audit-logs", s.requireAdmin(s.handleAuditLogs))
	mux.HandleFunc("GET /api/v1/admin/logs", s.requireAdmin(s.handleAdminLogs))
	mux.HandleFunc("POST /api/v1/admin/processes/{name}/restart", s.requireAdmin(s.handleRestartProcess))
	mux.HandleFunc("GET /api/v1/admin/backup", s.requireAdmin(s.handleAdminBackup))
	mux.HandleFunc("GET /api/v1/admin/upstream", s.requireAdmin(s.handleCheckUpstreams))
	mux.HandleFunc("POST /api/v1/admin/upstream/update", s.requireAdmin(s.handleUpdateUpstreams))
	mux.HandleFunc("GET /api/v1/admin/plugins", s.requireAdmin(s.handleAdminListPlugins))
	mux.HandleFunc("POST /api/v1/admin/plugins/install", s.requireAdmin(s.handleAdminInstallPlugin))
	mux.HandleFunc("POST /api/v1/admin/plugins/{id}/enable", s.requireAdmin(s.handleAdminEnablePlugin))
	mux.HandleFunc("POST /api/v1/admin/plugins/{id}/disable", s.requireAdmin(s.handleAdminDisablePlugin))
	mux.HandleFunc("DELETE /api/v1/admin/plugins/{id}", s.requireAdmin(s.handleAdminRemovePlugin))

	mux.HandleFunc("GET /ws", s.hub.HandleWS)
	mux.Handle("/", webui.Handler())

	return securityHeaders(mux)
}

func (s *Server) ServerInfo() protocol.ServerInfo {
	st, err := s.store.GetSettings()
	name := s.cfg.Server.Name
	regMode := s.cfg.Auth.RegistrationMode
	allowGuest := s.cfg.Auth.AllowGuest
	defMode := protocol.TransportMode(s.cfg.Voice.DefaultTransportMode)
	if err == nil {
		name = st.Name
		regMode = st.RegistrationMode
		allowGuest = st.AllowGuest
		defMode = st.DefaultTransportMode
	}
	gl, _ := s.store.GetGameLanSettings()
	plugins := s.PluginSettings()
	caps := []string{"voice.opus", "storage.presign"}
	if s.cfg.SFU.Enabled && s.sfu != nil {
		// Embedded SFU forwards (sourceUserID, streamKind) screen_video/screen_audio tracks.
		caps = append(caps, protocol.CapabilityMediaScreen)
	}
	if s.cfg.EasyTier.Enabled {
		caps = append(caps, "mesh.easytier")
		if gl.Enabled {
			caps = append(caps, "game.lan")
		}
	}
	return protocol.ServerInfo{
		Name:                 name,
		Version:              s.version,
		RegistrationMode:     regMode,
		AllowGuest:           allowGuest,
		DefaultTransportMode: defMode,
		P2PEnabled:           s.cfg.EasyTier.Enabled,
		SFUEnabled:           s.cfg.SFU.Enabled && s.sfu != nil,
		GameLanEnabled:       gl.Enabled && s.cfg.EasyTier.Enabled,
		Capabilities:         caps,
		PluginRegistryURL:    plugins.RegistryURL,
		PluginTrustedKeys:    plugins.TrustedPublicKeys,
	}
}

// PluginSettings returns the effective plugin registry configuration:
// runtime overrides (SQLite server_settings.plugins_json) > config.yaml
// `plugins:` > built-in official default. Read per call, so admin changes
// apply to new requests without restart.
func (s *Server) PluginSettings() config.PluginsConfig {
	var ov config.PluginOverrides
	if s.store != nil {
		ov, _ = s.store.GetPluginOverrides()
	}
	return config.ResolvePlugins(s.cfg.Plugins, ov)
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	dbState := "up"
	if err := s.store.Ping(ctx); err != nil {
		dbState = "down"
	}
	sfuState := "disabled"
	if s.cfg.SFU.Enabled {
		if s.sfu != nil {
			sfuState = "up"
		} else {
			sfuState = "down"
		}
	}
	etState := "disabled"
	if s.cfg.EasyTier.Enabled {
		etState = "down"
	}
	if s.sup != nil {
		for _, st := range s.sup.Statuses() {
			if st.Name == "easytier" && st.Running {
				etState = "up"
			}
		}
	}
	ready := dbState == "up"
	status := "ready"
	code := http.StatusOK
	if !ready {
		status = "degraded"
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, protocol.ReadinessResponse{
		Status: status,
		Components: map[string]string{
			"database": dbState,
			"sfu":      sfuState,
			"easytier": etState,
		},
	})
}

func (s *Server) handleServerInfo(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.ServerInfo())
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		DisplayName string `json:"displayName"`
		InviteCode  string `json:"inviteCode"`
		DeviceName  string `json:"deviceName"`
		Platform    string `json:"platform"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	if len(req.Username) < 2 || len(req.Username) > 32 || len(req.Password) < 8 || req.DisplayName == "" {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid username, display name, or password (min 8 chars).")
		return
	}
	st, err := s.store.GetSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	switch st.RegistrationMode {
	case "closed":
		writeErr(w, http.StatusForbidden, "REGISTRATION_CLOSED", "Registration is closed.")
		return
	case "invite":
		if req.InviteCode == "" {
			writeErr(w, http.StatusForbidden, "INVITE_REQUIRED", "Invite code is required.")
			return
		}
		if err := s.store.ConsumeInvite(strings.TrimSpace(req.InviteCode)); err != nil {
			writeErr(w, http.StatusForbidden, "INVITE_INVALID", "Invite code is invalid or expired.")
			return
		}
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	u, err := s.store.CreateUser(req.Username, req.DisplayName, hash, protocol.RoleMember, false)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "USERNAME_TAKEN", "Username already exists.")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	s.store.AddAuditLog(u.ID, "auth.registered", "user", u.ID, map[string]any{"username": u.Username})
	s.issueAuthResponse(w, http.StatusCreated, u, req.DeviceName, req.Platform)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		DeviceName string `json:"deviceName"`
		Platform   string `json:"platform"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	rec, err := s.store.GetUserByUsername(strings.TrimSpace(req.Username))
	if err != nil || rec.Banned || !auth.VerifyPassword(req.Password, rec.PasswordHash) {
		s.store.AddAuditLog("system", "auth.login_failed", "user", req.Username, map[string]any{"ip": clientIP(r)})
		writeErr(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid username or password.")
		return
	}
	s.issueAuthResponse(w, http.StatusOK, rec.User, req.DeviceName, req.Platform)
}

func (s *Server) handleGuest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DisplayName string `json:"displayName"`
		InviteCode  string `json:"inviteCode"`
		Platform    string `json:"platform"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	if req.DisplayName == "" || len(req.DisplayName) > 48 {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Display name is required (1-48 chars).")
		return
	}
	st, err := s.store.GetSettings()
	if err != nil || !st.AllowGuest {
		writeErr(w, http.StatusForbidden, "GUEST_DISABLED", "Guest access is disabled.")
		return
	}
	if req.InviteCode != "" {
		if err := s.store.ConsumeInvite(strings.TrimSpace(req.InviteCode)); err != nil {
			writeErr(w, http.StatusForbidden, "INVITE_INVALID", "Invite code is invalid or expired.")
			return
		}
	}
	guestName := "guest_" + strconv.FormatInt(time.Now().UnixNano()%1000000, 36)
	u, err := s.store.CreateUser(guestName, req.DisplayName, "", protocol.RoleGuest, true)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	s.issueAuthResponse(w, http.StatusOK, u, "guest", req.Platform)
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refreshToken"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	plain := req.RefreshToken
	if plain == "" {
		if ck, err := r.Cookie(refreshCookieName); err == nil {
			plain = ck.Value
		}
	}
	if plain == "" {
		writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "Missing refresh token.")
		return
	}
	sess, err := s.store.GetSessionByHash(auth.HashRefreshToken(plain))
	if err != nil || sess.RevokedAt != nil || time.Now().UTC().After(sess.ExpiresAt) {
		writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "Refresh token is invalid or expired.")
		return
	}
	rec, err := s.store.GetUserByID(sess.UserID)
	if err != nil || rec.Banned {
		writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "User is unavailable.")
		return
	}
	newPlain, newHash, err := auth.NewRefreshToken()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if err := s.store.RotateSession(sess.ID, newHash, s.cfg.RefreshTTL()); err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	access, err := s.auth.SignAccessToken(rec.User)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	s.setRefreshCookie(w, r, newPlain)
	writeJSON(w, http.StatusOK, protocol.TokenPair{
		AccessToken:  access,
		RefreshToken: newPlain,
		ExpiresInSec: int(s.auth.AccessTTL().Seconds()),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(refreshCookieName); err == nil && ck.Value != "" {
		_ = s.store.RevokeSessionByHash(auth.HashRefreshToken(ck.Value))
	}
	http.SetCookie(w, &http.Cookie{
		Name:     refreshCookieName,
		Value:    "",
		Path:     "/api/v1/auth",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, currentUser(r))
}

func (s *Server) handleListChannels(w http.ResponseWriter, _ *http.Request) {
	channels, err := s.store.ListChannels()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": channels})
}

func (s *Server) handleCreateChannel(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if !auth.IsAdmin(u.Role) {
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "Admin role required.")
		return
	}
	var req struct {
		ParentID      *string                `json:"parentId"`
		Name          string                 `json:"name"`
		Kind          string                 `json:"kind"`
		UserLimit     int                    `json:"userLimit"`
		Password      string                 `json:"password"`
		TransportMode protocol.TransportMode `json:"transportMode"`
		P2PMaxPeers   int                    `json:"p2pMaxPeers"`
		AudioProfile  string                 `json:"audioProfile"`
		RoomPlugins   json.RawMessage        `json:"roomPlugins"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" || (req.Kind != "voice" && req.Kind != "text" && req.Kind != "category") {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid channel name or kind.")
		return
	}
	normAudio, ok := protocol.NormalizeAudioProfile(req.AudioProfile)
	if !ok {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid audioProfile (allowed: low, voice, high, music).")
		return
	}
	roomPlugins := []protocol.RoomPlugin{}
	if len(req.RoomPlugins) > 0 {
		validated, rpErr := s.validateRoomPlugins(req.RoomPlugins, req.Kind)
		if rpErr != nil {
			writeErrWithDetails(w, http.StatusBadRequest, rpErr.Code, rpErr.Message, rpErr.Details)
			return
		}
		roomPlugins = validated
	}
	pwHash := ""
	if req.Password != "" {
		pwHash, _ = auth.HashPassword(req.Password)
	}
	ch, err := s.store.CreateChannel(store.ChannelRecord{
		Channel: protocol.Channel{
			ParentID:      req.ParentID,
			Name:          strings.TrimSpace(req.Name),
			Kind:          req.Kind,
			UserLimit:     req.UserLimit,
			TransportMode: req.TransportMode,
			P2PMaxPeers:   req.P2PMaxPeers,
			AudioProfile:  normAudio,
			RoomPlugins:   roomPlugins,
		},
		PasswordHash: pwHash,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	auditMeta := map[string]any{"name": ch.Name, "mode": ch.TransportMode}
	if len(ch.RoomPlugins) > 0 {
		auditMeta["roomPlugins"] = map[string]any{
			"before": []string{},
			"after":  roomPluginRefs(ch.RoomPlugins),
		}
	}
	s.store.AddAuditLog(u.ID, "channel.created", "channel", ch.ID, auditMeta)
	s.hub.Broadcast("channel.created", map[string]any{"channel": ch})
	if s.channelHook != nil {
		s.channelHook("created", ch.ID, map[string]any{"channel": ch})
	}
	writeJSON(w, http.StatusCreated, ch)
}

func (s *Server) handleUpdateChannel(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if !auth.IsAdmin(u.Role) {
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "Admin role required.")
		return
	}
	chID := r.PathValue("channelId")
	cur, err := s.store.GetChannel(chID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "CHANNEL_NOT_FOUND", "Channel not found.")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	var req struct {
		ParentID      json.RawMessage         `json:"parentId"`
		Name          *string                 `json:"name"`
		UserLimit     *int                    `json:"userLimit"`
		Password      json.RawMessage         `json:"password"`
		Position      *int                    `json:"position"`
		TransportMode *protocol.TransportMode `json:"transportMode"`
		P2PMaxPeers   *int                    `json:"p2pMaxPeers"`
		AudioProfile  *string                 `json:"audioProfile"`
		RoomPlugins   json.RawMessage         `json:"roomPlugins"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	prevMode := cur.TransportMode
	prevMaxPeers := cur.P2PMaxPeers
	prevRoomPlugins := cur.RoomPlugins
	roomPluginsUpdated := false

	if len(req.ParentID) > 0 {
		raw := strings.TrimSpace(string(req.ParentID))
		if raw == "null" {
			cur.ParentID = nil
		} else {
			var pid string
			if err := json.Unmarshal(req.ParentID, &pid); err != nil {
				writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid parentId.")
				return
			}
			pid = strings.TrimSpace(pid)
			if pid == "" {
				cur.ParentID = nil
			} else {
				cur.ParentID = &pid
			}
		}
	}
	if req.Name != nil {
		trimmed := strings.TrimSpace(*req.Name)
		n := len([]rune(trimmed))
		if n < 1 || n > 64 {
			writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Channel name must be 1-64 characters.")
			return
		}
		cur.Name = trimmed
	}
	if req.UserLimit != nil {
		if *req.UserLimit < 0 {
			writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "userLimit must be >= 0.")
			return
		}
		cur.UserLimit = *req.UserLimit
	}
	if req.Position != nil {
		cur.Position = *req.Position
	}
	if req.TransportMode != nil {
		switch *req.TransportMode {
		case protocol.TransportAuto, protocol.TransportServer, protocol.TransportP2P:
			cur.TransportMode = *req.TransportMode
		default:
			writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid transportMode.")
			return
		}
	}
	if req.P2PMaxPeers != nil {
		if *req.P2PMaxPeers < 2 || *req.P2PMaxPeers > 16 {
			writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "p2pMaxPeers must be between 2 and 16.")
			return
		}
		cur.P2PMaxPeers = *req.P2PMaxPeers
	}
	if req.AudioProfile != nil {
		norm, ok := protocol.NormalizeAudioProfile(*req.AudioProfile)
		if !ok {
			writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid audioProfile (allowed: low, voice, high, music).")
			return
		}
		cur.AudioProfile = norm
	}
	if len(req.RoomPlugins) > 0 {
		validated, rpErr := s.validateRoomPlugins(req.RoomPlugins, cur.Kind)
		if rpErr != nil {
			writeErrWithDetails(w, http.StatusBadRequest, rpErr.Code, rpErr.Message, rpErr.Details)
			return
		}
		cur.RoomPlugins = validated
		roomPluginsUpdated = true
	}
	if len(req.Password) > 0 {
		raw := strings.TrimSpace(string(req.Password))
		if raw == "null" {
			cur.PasswordHash = ""
		} else {
			var pw string
			if err := json.Unmarshal(req.Password, &pw); err != nil {
				writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid password.")
				return
			}
			if pw == "" {
				cur.PasswordHash = ""
			} else {
				pwHash, err := auth.HashPassword(pw)
				if err != nil {
					writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
					return
				}
				cur.PasswordHash = pwHash
			}
		}
	}

	updated, err := s.store.UpdateChannel(cur)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	auditMeta := map[string]any{
		"name":         updated.Name,
		"mode":         updated.TransportMode,
		"audioProfile": updated.AudioProfile,
		"hasPassword":  updated.HasPassword,
	}
	if roomPluginsUpdated {
		auditMeta["roomPlugins"] = map[string]any{
			"before": roomPluginRefs(prevRoomPlugins),
			"after":  roomPluginRefs(updated.RoomPlugins),
		}
	}
	s.store.AddAuditLog(u.ID, "channel.updated", "channel", updated.ID, auditMeta)
	s.hub.Broadcast("channel.updated", map[string]any{"channel": updated})
	if s.channelHook != nil {
		s.channelHook("updated", updated.ID, map[string]any{"channel": updated})
	}

	if updated.Kind == "voice" && (updated.TransportMode != prevMode || updated.P2PMaxPeers != prevMaxPeers) && s.hub.RoomCount(updated.ID) > 0 {
		s.hub.ApplyTransportDecisions(updated.ID, s.evaluateTransport(updated.ID, "", ""))
	}

	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteChannel(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if !auth.IsAdmin(u.Role) {
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "Admin role required.")
		return
	}
	chID := r.PathValue("channelId")
	members := s.hub.RoomMembers(chID)
	if err := s.store.DeleteChannel(chID); err != nil {
		writeErr(w, http.StatusNotFound, "CHANNEL_NOT_FOUND", "Channel not found.")
		return
	}
	for _, m := range members {
		s.hub.LeaveVoice(chID, m.UserID, "channel_deleted")
	}
	if len(members) > 0 && s.mesh != nil {
		_, _ = s.mesh.RotateVoice(chID)
	}
	s.store.AddAuditLog(u.ID, "channel.deleted", "channel", chID, nil)
	s.hub.Broadcast("channel.deleted", map[string]any{"channelId": chID})
	if s.channelHook != nil {
		s.channelHook("deleted", chID, nil)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleJoinChannel(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	chID := r.PathValue("channelId")
	ch, err := s.store.GetChannel(chID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "CHANNEL_NOT_FOUND", "Channel not found.")
		return
	}
	var req struct {
		Password         string `json:"password"`
		PrivacyRelayOnly bool   `json:"privacyRelayOnly"`
		Capabilities     struct {
			SupportsP2P bool     `json:"supportsEasyTierP2p"`
			Platform    string   `json:"platform"`
			Features    []string `json:"features"`
		} `json:"capabilities"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if ch.PasswordHash != "" {
		if req.Password == "" {
			writeErr(w, http.StatusForbidden, "CHANNEL_PASSWORD_REQUIRED", "Channel password required.")
			return
		}
		if !auth.VerifyPassword(req.Password, ch.PasswordHash) {
			writeErr(w, http.StatusForbidden, "CHANNEL_PASSWORD_INVALID", "Invalid channel password.")
			return
		}
	}
	if req.Capabilities.Platform == "" {
		req.Capabilities.Platform = "web"
	}
	supportsP2P := req.Capabilities.SupportsP2P || protocol.HasCapability(req.Capabilities.Features, "mesh.easytier")
	req.Capabilities.SupportsP2P = supportsP2P
	memberCaps := protocol.NormalizeCapabilities(req.Capabilities.Features)
	if supportsP2P && !protocol.HasCapability(memberCaps, "mesh.easytier") {
		memberCaps = append(memberCaps, "mesh.easytier")
	}
	if ch.TransportMode == protocol.TransportP2P && !req.Capabilities.SupportsP2P {
		writeErr(w, http.StatusForbidden, "CHANNEL_P2P_ONLY", "This channel requires a native desktop/mobile client supporting EasyTier P2P.")
		return
	}
	if ch.UserLimit > 0 && s.hub.RoomCount(chID) >= ch.UserLimit {
		writeErr(w, http.StatusConflict, "CHANNEL_FULL", "Voice channel is full.")
		return
	}

	rtcCreds := s.rtcCredentials(chID)

	initial := protocol.ActiveSFU
	reason := "default_sfu"
	var ticket *protocol.MeshTicket
	if req.Capabilities.SupportsP2P && s.cfg.EasyTier.Enabled && ch.TransportMode != protocol.TransportServer {
		t, tErr := s.mesh.IssueVoiceTicket(chID, u.ID, req.PrivacyRelayOnly)
		if tErr == nil {
			ticket = &t
			if req.PrivacyRelayOnly {
				initial = protocol.ActiveP2PRelayed
				reason = "privacy_relay_only"
			} else if s.hub.RoomCount(chID)+1 <= ch.P2PMaxPeers && !roomHasWeb(s.hub.RoomMembers(chID)) {
				initial = protocol.ActiveP2PDirect
				reason = "easytier_p2p"
			} else {
				initial = protocol.ActiveSFU
				reason = "fallback_sfu"
			}
		}
	}

	chTier, _ := protocol.NormalizeAudioProfile(ch.AudioProfile)
	member := protocol.VoiceMemberState{
		UserID:           u.ID,
		DisplayName:      u.DisplayName,
		Platform:         req.Capabilities.Platform,
		SupportsP2P:      req.Capabilities.SupportsP2P,
		PrivacyRelay:     req.PrivacyRelayOnly,
		ActiveTransport:  initial,
		AudioTier:        chTier,
		AudioBitrateKbps: protocol.AudioProfileBitrateKbps(chTier),
		Capabilities:     memberCaps,
	}
	if ticket != nil {
		member.VirtualIPv4 = ticket.VirtualIPv4
		member.AudioPort = ticket.AudioPort
	}
	s.hub.JoinVoice(chID, member)

	// If a web user or privacy-mode user enters a P2P auto room, ask existing peers to switch to SFU seamlessly.
	if ch.TransportMode == protocol.TransportAuto && (initial == protocol.ActiveSFU) {
		for _, m := range s.hub.RoomMembers(chID) {
			if m.UserID != u.ID && m.ActiveTransport != protocol.ActiveSFU {
				s.hub.SendToUser(m.UserID, "transport.switch", map[string]any{
					"channelId":       chID,
					"targetTransport": protocol.ActiveSFU,
					"reason":          "web_or_limit_fallback",
					"rtc":             rtcCreds,
				})
			}
		}
	}

	writeJSON(w, http.StatusOK, protocol.JoinChannelResponse{
		ChannelID:        chID,
		InitialTransport: initial,
		Reason:           reason,
		RTC:              rtcCreds,
		MeshTicket:       ticket,
	})
}

func (s *Server) handleLeaveChannel(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	s.hub.LeaveVoice(r.PathValue("channelId"), u.ID, "left")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleJoinGameLan(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	gl, err := s.store.GetGameLanSettings()
	if err != nil || !gl.Enabled || !s.cfg.EasyTier.Enabled {
		writeErr(w, http.StatusForbidden, "MESH_UNAVAILABLE", "Game LAN (EasyTier) is disabled on this server.")
		return
	}
	if u.IsGuest && !gl.AllowGuests {
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "Guests are not allowed to join Game LAN.")
		return
	}
	var req struct {
		RelayOnly bool `json:"relayOnly"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	ticket, err := s.mesh.IssueGameLanTicket(r.PathValue("channelId"), u.ID, gl, req.RelayOnly)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ticket)
}

func (s *Server) handleListMessages(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	msgs, err := s.store.ListMessages(r.PathValue("channelId"), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": msgs})
}

func (s *Server) handleSendMessage(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	chID := r.PathValue("channelId")
	var req struct {
		Content       string   `json:"content"`
		AttachmentIDs []string `json:"attachmentIds"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Content = strings.TrimSpace(req.Content)
	if len(req.Content) > 4000 {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Message content must be at most 4000 characters.")
		return
	}
	if req.Content == "" && len(req.AttachmentIDs) == 0 {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Message content or attachments are required.")
		return
	}
	msg, err := s.store.CreateMessageWithAttachments(chID, u.ID, u.DisplayName, req.Content, req.AttachmentIDs)
	if errors.Is(err, store.ErrAttachmentNotReady) {
		writeErr(w, http.StatusConflict, "ATTACHMENT_NOT_READY", "One or more attachments are still pending upload completion.")
		return
	}
	if errors.Is(err, store.ErrAttachmentAlreadyBound) {
		writeErr(w, http.StatusConflict, "CONFLICT", "One or more attachments are already attached to another message.")
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusBadRequest, "ATTACHMENT_NOT_FOUND", "One or more attachments were not found in this channel.")
		return
	}
	if err != nil {
		if err.Error() == "empty message" {
			writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Message content or attachments are required.")
			return
		}
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	s.hub.Broadcast("message.created", map[string]any{"message": msg})
	s.dispatchMessageHooks(msg)
	writeJSON(w, http.StatusCreated, msg)
}

func (s *Server) handlePinMessage(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	chID := r.PathValue("channelId")
	msgID := r.PathValue("messageId")
	cur, err := s.store.GetMessage(chID, msgID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "MESSAGE_NOT_FOUND", "Message not found.")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	var req struct {
		Pinned *bool `json:"pinned"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	}
	nextPinned := !cur.Pinned
	if req.Pinned != nil {
		nextPinned = *req.Pinned
	}
	updated, err := s.store.SetMessagePinned(chID, msgID, nextPinned)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	s.store.AddAuditLog(u.ID, "message.pin_toggled", "message", msgID, map[string]any{"channelId": chID, "pinned": nextPinned})
	s.hub.Broadcast("message.updated", map[string]any{"message": updated})
	writeJSON(w, http.StatusOK, updated)
}

type allowedFileSpec struct {
	contentType string
	isImage     bool
}

var allowedExtensions = map[string]allowedFileSpec{
	".png":  {contentType: "image/png", isImage: true},
	".jpg":  {contentType: "image/jpeg", isImage: true},
	".jpeg": {contentType: "image/jpeg", isImage: true},
	".gif":  {contentType: "image/gif", isImage: true},
	".webp": {contentType: "image/webp", isImage: true},
	".txt":  {contentType: "text/plain; charset=utf-8", isImage: false},
	".pdf":  {contentType: "application/pdf", isImage: false},
	".zip":  {contentType: "application/zip", isImage: false},
}

func validateFileContent(ext string, data []byte) bool {
	if len(data) == 0 {
		return ext == ".txt"
	}
	head := data
	if len(head) > 512 {
		head = head[:512]
	}
	detected := http.DetectContentType(head)
	switch ext {
	case ".png":
		return detected == "image/png"
	case ".jpg", ".jpeg":
		return detected == "image/jpeg"
	case ".gif":
		return detected == "image/gif"
	case ".webp":
		return detected == "image/webp" || (len(data) >= 12 && string(data[0:4]) == "RIFF" && string(data[8:12]) == "WEBP")
	case ".pdf":
		return detected == "application/pdf" || bytes.HasPrefix(data, []byte("%PDF-"))
	case ".zip":
		return detected == "application/zip" ||
			bytes.HasPrefix(data, []byte("PK\x03\x04")) ||
			bytes.HasPrefix(data, []byte("PK\x05\x06")) ||
			bytes.HasPrefix(data, []byte("PK\x07\x08"))
	case ".txt":
		return strings.HasPrefix(detected, "text/plain")
	default:
		return false
	}
}

func sanitizeFilename(name string) string {
	base := filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	var b strings.Builder
	for _, r := range base {
		if r >= 32 && r != 127 && r != '"' && r != '/' && r != '\\' {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" || out == "." || out == ".." {
		return "file"
	}
	if len(out) > 128 {
		ext := filepath.Ext(out)
		if len(ext) > 16 {
			ext = ""
		}
		out = out[:128-len(ext)] + ext
	}
	return out
}

func (s *Server) handleKick(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	if !auth.IsModerator(actor.Role) {
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "Moderator role required.")
		return
	}
	var req struct {
		ChannelID string `json:"channelId"`
		UserID    string `json:"userId"`
		Reason    string `json:"reason"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if !s.hub.LeaveVoice(req.ChannelID, req.UserID, "kicked") {
		writeErr(w, http.StatusNotFound, "TARGET_NOT_IN_CHANNEL", "User is not in that channel.")
		return
	}
	s.hub.SendToUser(req.UserID, "moderation.kicked", map[string]any{"channelId": req.ChannelID, "reason": req.Reason})
	if s.sfu != nil {
		s.sfu.RemovePeer(req.ChannelID, req.UserID)
	}
	rev, err := s.mesh.RotateVoice(req.ChannelID)
	if err == nil {
		for _, m := range s.hub.RoomMembers(req.ChannelID) {
			if m.SupportsP2P {
				t, tErr := s.mesh.IssueVoiceTicket(req.ChannelID, m.UserID, m.PrivacyRelay)
				if tErr == nil {
					s.hub.SendToUser(m.UserID, "mesh.ticket_rotated", map[string]any{
						"channelId":  req.ChannelID,
						"meshTicket": t,
						"reason":     "moderation_kick",
					})
				}
			}
		}
		s.store.AddAuditLog(actor.ID, "mesh.ticket_rotated", "channel", req.ChannelID, map[string]any{"keyRevision": rev, "trigger": "moderation.kick"})
	}
	s.store.AddAuditLog(actor.ID, "moderation.kick", "user", req.UserID, map[string]any{"channelId": req.ChannelID, "reason": req.Reason})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleServerMute(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	if !auth.IsModerator(actor.Role) {
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "Moderator role required.")
		return
	}
	var req struct {
		ChannelID   string `json:"channelId"`
		UserID      string `json:"userId"`
		ServerMuted bool   `json:"serverMuted"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	s.store.AddAuditLog(actor.ID, "moderation.mute", "user", req.UserID, map[string]any{"channelId": req.ChannelID, "serverMuted": req.ServerMuted})
	if s.sfu != nil {
		s.sfu.SetServerMuted(req.ChannelID, req.UserID, req.ServerMuted)
	}
	if st, ok := s.hub.SetServerMuted(req.ChannelID, req.UserID, req.ServerMuted); ok {
		s.hub.Broadcast("voice.state_updated", st)
	} else {
		s.hub.Broadcast("voice.state_updated", map[string]any{
			"channelId":   req.ChannelID,
			"userId":      req.UserID,
			"serverMuted": req.ServerMuted,
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMove(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	if !auth.IsModerator(actor.Role) {
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "Moderator role required.")
		return
	}
	var req struct {
		ChannelID       string `json:"channelId"`
		TargetChannelID string `json:"targetChannelId"`
		UserID          string `json:"userId"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.UserID == "" || req.TargetChannelID == "" {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "userId and targetChannelId are required.")
		return
	}
	targetCh, err := s.store.GetChannel(req.TargetChannelID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "CHANNEL_NOT_FOUND", "Target channel not found.")
		return
	}
	if targetCh.Kind != "voice" {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Target channel must be a voice channel.")
		return
	}

	fromChID := req.ChannelID
	if fromChID == "" {
		found, ok := s.hub.FindUserVoiceChannel(req.UserID)
		if !ok {
			writeErr(w, http.StatusNotFound, "TARGET_NOT_IN_CHANNEL", "User is not currently in a voice channel.")
			return
		}
		fromChID = found
	}
	member, ok := s.hub.GetVoiceMember(fromChID, req.UserID)
	if !ok {
		writeErr(w, http.StatusNotFound, "TARGET_NOT_IN_CHANNEL", "User is not in that channel.")
		return
	}
	if fromChID == req.TargetChannelID {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if targetCh.UserLimit > 0 && s.hub.RoomCount(req.TargetChannelID) >= targetCh.UserLimit {
		writeErr(w, http.StatusConflict, "CHANNEL_FULL", "Target voice channel is full.")
		return
	}

	rtcCreds := s.rtcCredentials(req.TargetChannelID)
	initial := protocol.ActiveSFU
	var ticket *protocol.MeshTicket
	if member.SupportsP2P && s.cfg.EasyTier.Enabled && targetCh.TransportMode != protocol.TransportServer {
		if t, tErr := s.mesh.IssueVoiceTicket(req.TargetChannelID, member.UserID, member.PrivacyRelay); tErr == nil {
			ticket = &t
			if member.PrivacyRelay {
				initial = protocol.ActiveP2PRelayed
			} else if s.hub.RoomCount(req.TargetChannelID)+1 <= targetCh.P2PMaxPeers && !roomHasWeb(s.hub.RoomMembers(req.TargetChannelID)) {
				initial = protocol.ActiveP2PDirect
			} else {
				initial = protocol.ActiveSFU
			}
		}
	}

	targetTier, _ := protocol.NormalizeAudioProfile(targetCh.AudioProfile)
	if _, moved := s.hub.MoveVoice(fromChID, req.TargetChannelID, req.UserID, func(st protocol.VoiceMemberState) protocol.VoiceMemberState {
		st.ActiveTransport = initial
		if st.AudioTier == "" || protocol.AudioProfileRank(st.AudioTier) > protocol.AudioProfileRank(targetTier) {
			st.AudioTier = targetTier
			st.AudioBitrateKbps = protocol.AudioProfileBitrateKbps(targetTier)
		}
		if ticket != nil {
			st.VirtualIPv4 = ticket.VirtualIPv4
			st.AudioPort = ticket.AudioPort
		} else {
			st.VirtualIPv4 = ""
			st.AudioPort = 0
		}
		return st
	}); !moved {
		writeErr(w, http.StatusNotFound, "TARGET_NOT_IN_CHANNEL", "User is not in that channel.")
		return
	}

	movedPayload := map[string]any{
		"fromChannelId":    fromChID,
		"toChannelId":      req.TargetChannelID,
		"channelId":        req.TargetChannelID,
		"userId":           req.UserID,
		"initialTransport": initial,
		"rtc":              rtcCreds,
	}
	if ticket != nil {
		movedPayload["meshTicket"] = ticket
	}
	s.hub.SendToUser(req.UserID, "moderation.moved", movedPayload)

	// If moving into an auto channel forces SFU fallback, notify existing P2P peers.
	if targetCh.TransportMode == protocol.TransportAuto && initial == protocol.ActiveSFU {
		for _, m := range s.hub.RoomMembers(req.TargetChannelID) {
			if m.UserID != req.UserID && m.ActiveTransport != protocol.ActiveSFU {
				s.hub.SendToUser(m.UserID, "transport.switch", map[string]any{
					"channelId":       req.TargetChannelID,
					"targetTransport": protocol.ActiveSFU,
					"reason":          "web_or_limit_fallback",
					"rtc":             rtcCreds,
				})
			}
		}
	}

	s.store.AddAuditLog(actor.ID, "moderation.move", "user", req.UserID, map[string]any{
		"fromChannelId": fromChID,
		"toChannelId":   req.TargetChannelID,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) evaluateTransport(channelID, requesterID, preferredMode string) []ws.TransportDecision {
	ch, err := s.store.GetChannel(channelID)
	if err != nil {
		return nil
	}
	members := s.hub.RoomMembers(channelID)
	if len(members) == 0 {
		return nil
	}
	rtcCreds := s.rtcCredentials(channelID)
	mode := strings.ToLower(strings.TrimSpace(preferredMode))

	forceSFU := ch.TransportMode == protocol.TransportServer ||
		!s.cfg.EasyTier.Enabled ||
		roomHasWeb(members) ||
		(ch.P2PMaxPeers > 0 && len(members) > ch.P2PMaxPeers) ||
		mode == "server" || mode == "sfu"

	decisions := make([]ws.TransportDecision, 0, len(members))
	for _, m := range members {
		isReq := m.UserID == requesterID
		var target protocol.ActiveTransport
		var reason string
		var ticket *protocol.MeshTicket
		var rtcPtr *protocol.RtcCredentials

		if forceSFU || !m.SupportsP2P {
			target = protocol.ActiveSFU
			if mode == "server" || mode == "sfu" {
				reason = "user_requested_sfu"
			} else if ch.TransportMode == protocol.TransportServer {
				reason = "channel_server_mode"
			} else if roomHasWeb(members) || !m.SupportsP2P {
				reason = "web_or_limit_fallback"
			} else {
				reason = "p2p_limit_fallback"
			}
			rtcCopy := rtcCreds
			rtcPtr = &rtcCopy
		} else if m.PrivacyRelay || (isReq && mode == "p2p_relayed") {
			target = protocol.ActiveP2PRelayed
			reason = "privacy_relay_only"
			if t, tErr := s.mesh.IssueVoiceTicket(channelID, m.UserID, true); tErr == nil {
				ticket = &t
			}
		} else {
			target = protocol.ActiveP2PDirect
			reason = "easytier_p2p"
			if t, tErr := s.mesh.IssueVoiceTicket(channelID, m.UserID, false); tErr == nil {
				ticket = &t
			}
		}

		decisions = append(decisions, ws.TransportDecision{
			UserID:          m.UserID,
			TargetTransport: target,
			Reason:          reason,
			RTC:             rtcPtr,
			MeshTicket:      ticket,
			ForceSend:       isReq,
		})
	}
	return decisions
}

func (s *Server) handleAdminOverview(w http.ResponseWriter, _ *http.Request) {
	var procs []supervisor.Status
	if s.sup != nil {
		procs = s.sup.Statuses()
	}
	channels, _ := s.store.ListChannels()
	writeJSON(w, http.StatusOK, map[string]any{
		"serverInfo":   s.ServerInfo(),
		"onlineUsers":  s.hub.OnlineCount(),
		"channelCount": len(channels),
		"processes":    procs,
		"activeMesh":   s.mesh.ActiveNetworkNames(),
	})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request) {
	st, err := s.adminSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// adminSettings returns stored settings plus the effective plugin registry fields.
func (s *Server) adminSettings() (protocol.ServerSettings, error) {
	st, err := s.store.GetSettings()
	if err != nil {
		return st, err
	}
	plugins := s.PluginSettings()
	st.PluginRegistryURL = plugins.RegistryURL
	st.PluginTrustedKeys = plugins.TrustedPublicKeys
	return st, nil
}

// pluginSettingsPatch captures plugin fields of PATCH /admin/settings; nil
// (absent or null) means "leave unchanged".
type pluginSettingsPatch struct {
	PluginRegistryURL *string   `json:"pluginRegistryUrl"`
	PluginTrustedKeys *[]string `json:"pluginTrustedKeys"`
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON payload.")
		return
	}
	// PATCH semantics: start from the current settings and overlay only the
	// fields present in the request body.
	req, err := s.store.GetSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	var patch pluginSettingsPatch
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON payload.")
		return
	}
	if err := json.Unmarshal(body, &patch); err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON payload.")
		return
	}

	before := s.PluginSettings()
	ov, err := s.store.GetPluginOverrides()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	pluginsChanged := false
	if patch.PluginRegistryURL != nil {
		normalized, err := config.NormalizePluginRegistryURL(*patch.PluginRegistryURL)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "PLUGIN_REGISTRY_URL_INVALID", err.Error())
			return
		}
		// Empty string resets to the official default registry.
		ov.RegistryURL = &normalized
		pluginsChanged = true
	}
	if patch.PluginTrustedKeys != nil {
		keys, err := config.NormalizeTrustedPublicKeys(*patch.PluginTrustedKeys)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
			return
		}
		ov.TrustedPublicKeys = &keys
		pluginsChanged = true
	}

	if err := s.store.UpdateSettings(req); err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if pluginsChanged {
		if err := s.store.UpdatePluginOverrides(ov); err != nil {
			writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
			return
		}
	}
	s.store.AddAuditLog(u.ID, "settings.updated", "server_settings", "1", map[string]any{"registrationMode": req.RegistrationMode, "allowGuest": req.AllowGuest})
	after := s.PluginSettings()
	if pluginsChanged {
		s.store.AddAuditLog(u.ID, "settings.plugins_updated", "server_settings", "1", map[string]any{
			"previousRegistryUrl": before.RegistryURL,
			"registryUrl":         after.RegistryURL,
			"official":            config.IsOfficialPluginRegistry(after.RegistryURL),
			"trustedKeyIds":       pluginKeyIDs(after.TrustedPublicKeys),
			"previousKeyIds":      pluginKeyIDs(before.TrustedPublicKeys),
		})
	}
	out, err := s.adminSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func pluginKeyIDs(keys []string) []string {
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		if _, id, err := config.ParseTrustedPublicKey(k); err == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

func (s *Server) handleGetGameLan(w http.ResponseWriter, _ *http.Request) {
	gl, err := s.store.GetGameLanSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, gl)
}

func (s *Server) handleUpdateGameLan(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var req protocol.GameLanSettings
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.store.UpdateGameLanSettings(req); err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	s.store.AddAuditLog(u.ID, "game_lan.updated", "server_settings", "1", map[string]any{"enabled": req.Enabled, "isolateByChannel": req.IsolateByChannel})
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, _ *http.Request) {
	users, err := s.store.ListUsers()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func isValidRole(r protocol.Role) bool {
	switch r {
	case protocol.RoleOwner, protocol.RoleAdmin, protocol.RoleModerator, protocol.RoleMember, protocol.RoleGuest:
		return true
	default:
		return false
	}
}

func (s *Server) handleAdminCreateUser(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	var req struct {
		Username    string        `json:"username"`
		DisplayName string        `json:"displayName"`
		Password    string        `json:"password"`
		Role        protocol.Role `json:"role"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	if req.Role == "" {
		req.Role = protocol.RoleMember
	}
	if len(req.Username) < 2 || len(req.Username) > 32 || req.DisplayName == "" || len(req.DisplayName) > 48 || len(req.Password) < 8 {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid username (2-32), displayName (1-48), or password (min 8 chars).")
		return
	}
	if !isValidRole(req.Role) || req.Role == protocol.RoleGuest {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid role.")
		return
	}
	if req.Role == protocol.RoleOwner && actor.Role != protocol.RoleOwner {
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "Only an owner can create another owner account.")
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	u, err := s.store.CreateUser(req.Username, req.DisplayName, hash, req.Role, false)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, http.StatusConflict, "USERNAME_TAKEN", "Username already exists.")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	s.store.AddAuditLog(actor.ID, "user.created", "user", u.ID, map[string]any{"username": u.Username, "role": u.Role})
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	userID := r.PathValue("userId")
	cur, err := s.store.GetUserByID(userID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "USER_NOT_FOUND", "User not found.")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	var req struct {
		Role        *protocol.Role `json:"role"`
		DisplayName *string        `json:"displayName"`
		Banned      *bool          `json:"banned"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.DisplayName != nil {
		trimmed := strings.TrimSpace(*req.DisplayName)
		if trimmed == "" || len([]rune(trimmed)) > 48 {
			writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "displayName must be 1-48 chars.")
			return
		}
		req.DisplayName = &trimmed
	}
	if req.Role != nil {
		if !isValidRole(*req.Role) {
			writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid role.")
			return
		}
		if (*req.Role == protocol.RoleOwner || cur.Role == protocol.RoleOwner) && actor.Role != protocol.RoleOwner {
			writeErr(w, http.StatusForbidden, "FORBIDDEN", "Only an owner can modify owner roles.")
			return
		}
	}
	// Protect the last owner from demotion or banning.
	if cur.Role == protocol.RoleOwner {
		demoting := req.Role != nil && *req.Role != protocol.RoleOwner
		banning := req.Banned != nil && *req.Banned
		if demoting || banning {
			ownerCount, countErr := s.store.CountUsersByRole(protocol.RoleOwner)
			if countErr != nil {
				writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", countErr.Error())
				return
			}
			if ownerCount <= 1 {
				writeErr(w, http.StatusConflict, "LAST_OWNER", "Cannot demote or ban the last owner account.")
				return
			}
		}
	}
	updated, err := s.store.UpdateUser(userID, req.Role, req.DisplayName, req.Banned)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	status := "online"
	if req.Banned != nil && *req.Banned {
		status = "offline"
		_ = s.store.RevokeAllUserSessions(userID)
		if chID, inVoice := s.hub.FindUserVoiceChannel(userID); inVoice {
			if s.hub.LeaveVoice(chID, userID, "banned") {
				s.hub.SendToUser(userID, "moderation.kicked", map[string]any{
					"channelId": chID,
					"reason":    "banned",
				})
				if s.mesh != nil {
					_, _ = s.mesh.RotateVoice(chID)
				}
			}
		}
	}
	if req.DisplayName != nil {
		s.hub.UpdateVoiceMemberDisplayName(userID, updated.DisplayName)
	}
	s.hub.Broadcast("presence.updated", map[string]any{
		"userId": userID,
		"status": status,
		"user":   updated,
	})
	s.store.AddAuditLog(actor.ID, "user.updated", "user", userID, map[string]any{
		"role":        updated.Role,
		"displayName": updated.DisplayName,
		"banned":      updated.Banned,
	})
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleAdminLogs(w http.ResponseWriter, r *http.Request) {
	source := r.URL.Query().Get("source")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	lines := s.logs.List(source, limit)
	writeJSON(w, http.StatusOK, map[string]any{"lines": lines})
}

func (s *Server) handleRestartProcess(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	name := r.PathValue("name")
	if s.sup == nil || !s.sup.Restart(name) {
		writeErr(w, http.StatusNotFound, "PROCESS_NOT_FOUND", fmt.Sprintf("Managed process %q not found.", name))
		return
	}
	s.store.AddAuditLog(actor.ID, "process.restarted", "process", name, nil)
	writeJSON(w, http.StatusOK, map[string]any{"status": "restarting", "name": name})
}

func (s *Server) handleAdminBackup(w http.ResponseWriter, r *http.Request) {
	actor := currentUser(r)
	var buf bytes.Buffer
	cfgFallback, _ := yaml.Marshal(&s.cfg)
	if err := s.store.BackupToWriter(&buf, s.cfgPath, cfgFallback); err != nil {
		writeErr(w, http.StatusInternalServerError, "BACKUP_FAILED", err.Error())
		return
	}
	filename := fmt.Sprintf("rushhush-backup-%s.tar.gz", time.Now().UTC().Format("20060102-150405"))
	s.store.AddAuditLog(actor.ID, "backup.created", "system", filename, map[string]any{"size": buf.Len()})
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) handleListInvites(w http.ResponseWriter, _ *http.Request) {
	invs, err := s.store.ListInvites()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"invites": invs})
}

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var req struct {
		MaxUses        int `json:"maxUses"`
		ExpiresInHours int `json:"expiresInHours"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.MaxUses < 0 {
		req.MaxUses = 1
	}
	if req.ExpiresInHours <= 0 {
		req.ExpiresInHours = 168
	}
	inv, err := s.store.CreateInvite(u.ID, req.MaxUses, req.ExpiresInHours)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	s.store.AddAuditLog(u.ID, "invite.created", "invite", inv.Code, map[string]any{"maxUses": inv.MaxUses})
	writeJSON(w, http.StatusCreated, inv)
}

func (s *Server) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	logs, err := s.store.ListAuditLogs(limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func (s *Server) handleCheckUpstreams(w http.ResponseWriter, r *http.Request) {
	only := r.URL.Query().Get("only")
	tag := r.URL.Query().Get("version")
	mirror := r.URL.Query().Get("mirror")
	results := updater.Check(r.Context(), updater.Options{
		DataDir:    s.cfg.Server.DataDir,
		DestDir:    ".",
		MirrorBase: mirror,
	}, only, tag)
	writeJSON(w, http.StatusOK, map[string]any{"components": results})
}

func (s *Server) handleUpdateUpstreams(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var req struct {
		Only       string `json:"only"`
		Version    string `json:"version"`
		MirrorBase string `json:"mirror"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	results, err := updater.Update(r.Context(), updater.Options{
		DataDir:    s.cfg.Server.DataDir,
		DestDir:    ".",
		MirrorBase: req.MirrorBase,
	}, req.Only, req.Version)
	s.store.AddAuditLog(u.ID, "upstream.updated", "runtime", req.Only, map[string]any{"version": req.Version, "error": err != nil})
	status := http.StatusOK
	if err != nil {
		status = http.StatusBadGateway
	}
	writeJSON(w, status, map[string]any{"components": results, "note": "Restart rushhush-server to activate replaced binaries."})
}

func (s *Server) issueAuthResponse(w http.ResponseWriter, status int, u protocol.User, deviceName, platform string) {
	access, err := s.auth.SignAccessToken(u)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	plain, hash, err := auth.NewRefreshToken()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if platform == "" {
		platform = "web"
	}
	if _, err := s.store.CreateSession(u.ID, hash, deviceName, platform, s.cfg.RefreshTTL()); err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	s.setRefreshCookie(w, nil, plain)
	writeJSON(w, status, protocol.AuthResponse{
		User: u,
		Tokens: protocol.TokenPair{
			AccessToken:  access,
			RefreshToken: plain,
			ExpiresInSec: int(s.auth.AccessTTL().Seconds()),
		},
	})
}

func (s *Server) setRefreshCookie(w http.ResponseWriter, _ *http.Request, token string) {
	secure := strings.HasPrefix(strings.ToLower(s.cfg.Server.PublicURL), "https://")
	http.SetCookie(w, &http.Cookie{
		Name:     refreshCookieName,
		Value:    token,
		Path:     "/api/v1/auth",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(s.cfg.RefreshTTL().Seconds()),
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hdr := r.Header.Get("Authorization")
		if !strings.HasPrefix(hdr, "Bearer ") {
			writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "Missing bearer token.")
			return
		}
		claims, err := s.auth.ParseAccessToken(strings.TrimPrefix(hdr, "Bearer "))
		if errors.Is(err, auth.ErrExpiredToken) {
			writeErr(w, http.StatusUnauthorized, "TOKEN_EXPIRED", "Access token expired.")
			return
		}
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid access token.")
			return
		}
		rec, err := s.store.GetUserByID(claims.UserID)
		if err != nil || rec.Banned {
			writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "User unavailable.")
			return
		}
		ctx := context.WithValue(r.Context(), ctxKeyUser{}, rec.User)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		if !auth.IsAdmin(currentUser(r).Role) {
			writeErr(w, http.StatusForbidden, "FORBIDDEN", "Admin role required.")
			return
		}
		next(w, r)
	})
}

func (s *Server) withRateLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.limiter.Allow(clientIP(r)) {
			writeErr(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many requests.")
			return
		}
		next(w, r)
	}
}

func (s *Server) rtcCredentials(channelID string) protocol.RtcCredentials {
	var ice []protocol.ICEServer
	if s.sfu != nil {
		for _, srv := range s.sfu.ClientICEServers() {
			ice = append(ice, protocol.ICEServer{URLs: srv.URLs})
		}
	}
	return protocol.RtcCredentials{
		URL:        "builtin://pion",
		RoomName:   channelID,
		ICEServers: ice,
		ExpiresAt:  time.Now().Add(24 * time.Hour),
	}
}

func currentUser(r *http.Request) protocol.User {
	u, _ := r.Context().Value(ctxKeyUser{}).(protocol.User)
	return u
}

func roomHasWeb(members []protocol.VoiceMemberState) bool {
	for _, m := range members {
		if !m.SupportsP2P {
			return true
		}
	}
	return false
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(dst); err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid JSON payload.")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, protocol.APIError{Code: code, Message: msg})
}

func writeErrWithDetails(w http.ResponseWriter, status int, code, msg string, details map[string]any) {
	writeJSON(w, status, protocol.APIError{Code: code, Message: msg, Details: details})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")

		origin := r.Header.Get("Origin")
		if origin == "http://tauri.localhost" ||
			origin == "https://tauri.localhost" ||
			origin == "tauri://localhost" ||
			origin == "http://127.0.0.1:5173" ||
			origin == "http://localhost:5173" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

type rateLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	entries map[string][]time.Time
}

func newRateLimiter(max int, window time.Duration) *rateLimiter {
	return &rateLimiter{max: max, window: window, entries: make(map[string][]time.Time)}
}

func (rl *rateLimiter) Allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-rl.window)
	list := rl.entries[key]
	kept := list[:0]
	for _, t := range list {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= rl.max {
		rl.entries[key] = kept
		return false
	}
	rl.entries[key] = append(kept, now)
	return true
}
