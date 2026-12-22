package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rushhush/rushhush-server/internal/auth"
	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/mesh"
	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/store"
	"github.com/rushhush/rushhush-server/internal/supervisor"
	"github.com/rushhush/rushhush-server/internal/updater"
	"github.com/rushhush/rushhush-server/internal/webui"
	"github.com/rushhush/rushhush-server/internal/ws"
)

const refreshCookieName = "rh_refresh"

type Server struct {
	cfg     config.Config
	version string
	store   *store.Store
	auth    *auth.Manager
	mesh    *mesh.Manager
	hub     *ws.Hub
	sup     *supervisor.Supervisor
	limiter *rateLimiter
}

type ctxKeyUser struct{}

func New(cfg config.Config, version string, st *store.Store, am *auth.Manager, mm *mesh.Manager, hub *ws.Hub, sup *supervisor.Supervisor) *Server {
	return &Server{
		cfg:     cfg,
		version: version,
		store:   st,
		auth:    am,
		mesh:    mm,
		hub:     hub,
		sup:     sup,
		limiter: newRateLimiter(30, time.Minute),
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

	mux.HandleFunc("POST /api/v1/moderation/kick", s.requireAuth(s.handleKick))
	mux.HandleFunc("POST /api/v1/moderation/mute", s.requireAuth(s.handleServerMute))

	mux.HandleFunc("GET /api/v1/admin/overview", s.requireAdmin(s.handleAdminOverview))
	mux.HandleFunc("GET /api/v1/admin/settings", s.requireAdmin(s.handleGetSettings))
	mux.HandleFunc("PATCH /api/v1/admin/settings", s.requireAdmin(s.handleUpdateSettings))
	mux.HandleFunc("GET /api/v1/admin/game-lan", s.requireAdmin(s.handleGetGameLan))
	mux.HandleFunc("PATCH /api/v1/admin/game-lan", s.requireAdmin(s.handleUpdateGameLan))
	mux.HandleFunc("GET /api/v1/admin/users", s.requireAdmin(s.handleAdminUsers))
	mux.HandleFunc("GET /api/v1/admin/invites", s.requireAdmin(s.handleListInvites))
	mux.HandleFunc("POST /api/v1/admin/invites", s.requireAdmin(s.handleCreateInvite))
	mux.HandleFunc("GET /api/v1/admin/audit-logs", s.requireAdmin(s.handleAuditLogs))
	mux.HandleFunc("GET /api/v1/admin/upstream", s.requireAdmin(s.handleCheckUpstreams))
	mux.HandleFunc("POST /api/v1/admin/upstream/update", s.requireAdmin(s.handleUpdateUpstreams))

	mux.HandleFunc("GET /ws", s.hub.HandleWS)
	if s.cfg.LiveKit.Enabled {
		if target, err := url.Parse("http://" + s.cfg.LiveKit.APIListen); err == nil {
			proxy := httputil.NewSingleHostReverseProxy(target)
			mux.Handle("/rtc", proxy)
			mux.Handle("/rtc/", proxy)
		}
	}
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
	return protocol.ServerInfo{
		Name:                 name,
		Version:              s.version,
		RegistrationMode:     regMode,
		AllowGuest:           allowGuest,
		DefaultTransportMode: defMode,
		P2PEnabled:           s.cfg.EasyTier.Enabled,
		SFUEnabled:           s.cfg.LiveKit.Enabled,
		GameLanEnabled:       gl.Enabled && s.cfg.EasyTier.Enabled,
	}
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	dbState := "up"
	if err := s.store.Ping(ctx); err != nil {
		dbState = "down"
	}
	lkState := "disabled"
	if s.cfg.LiveKit.Enabled {
		lkState = "down"
	}
	etState := "disabled"
	if s.cfg.EasyTier.Enabled {
		etState = "down"
	}
	if s.sup != nil {
		for _, st := range s.sup.Statuses() {
			if st.Name == "livekit" && st.Running {
				lkState = "up"
			}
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
			"livekit":  lkState,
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
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" || (req.Kind != "voice" && req.Kind != "text" && req.Kind != "category") {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid channel name or kind.")
		return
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
			AudioProfile:  req.AudioProfile,
		},
		PasswordHash: pwHash,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	s.store.AddAuditLog(u.ID, "channel.created", "channel", ch.ID, map[string]any{"name": ch.Name, "mode": ch.TransportMode})
	s.hub.Broadcast("channel.created", map[string]any{"channel": ch})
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
	var req struct {
		Name          *string                 `json:"name"`
		UserLimit     *int                    `json:"userLimit"`
		TransportMode *protocol.TransportMode `json:"transportMode"`
		P2PMaxPeers   *int                    `json:"p2pMaxPeers"`
		AudioProfile  *string                 `json:"audioProfile"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Name != nil {
		cur.Name = strings.TrimSpace(*req.Name)
	}
	if req.UserLimit != nil {
		cur.UserLimit = *req.UserLimit
	}
	if req.TransportMode != nil {
		cur.TransportMode = *req.TransportMode
	}
	if req.P2PMaxPeers != nil {
		cur.P2PMaxPeers = *req.P2PMaxPeers
	}
	if req.AudioProfile != nil {
		cur.AudioProfile = *req.AudioProfile
	}
	updated, err := s.store.UpdateChannel(cur)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	s.store.AddAuditLog(u.ID, "channel.updated", "channel", updated.ID, map[string]any{"mode": updated.TransportMode})
	s.hub.Broadcast("channel.updated", map[string]any{"channel": updated})
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteChannel(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if !auth.IsAdmin(u.Role) {
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "Admin role required.")
		return
	}
	chID := r.PathValue("channelId")
	if err := s.store.DeleteChannel(chID); err != nil {
		writeErr(w, http.StatusNotFound, "CHANNEL_NOT_FOUND", "Channel not found.")
		return
	}
	s.store.AddAuditLog(u.ID, "channel.deleted", "channel", chID, nil)
	s.hub.Broadcast("channel.deleted", map[string]any{"channelId": chID})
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
	if ch.PasswordHash != "" {
		var tmp struct {
			Password string `json:"password"`
		}
		_ = json.NewDecoder(r.Body).Decode(&tmp)
		if tmp.Password == "" {
			writeErr(w, http.StatusForbidden, "CHANNEL_PASSWORD_REQUIRED", "Channel password required.")
			return
		}
		if !auth.VerifyPassword(tmp.Password, ch.PasswordHash) {
			writeErr(w, http.StatusForbidden, "CHANNEL_PASSWORD_INVALID", "Invalid channel password.")
			return
		}
	}
	var req struct {
		Password         string `json:"password"`
		PrivacyRelayOnly bool   `json:"privacyRelayOnly"`
		Capabilities     struct {
			SupportsP2P bool   `json:"supportsEasyTierP2p"`
			Platform    string `json:"platform"`
		} `json:"capabilities"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if req.Capabilities.Platform == "" {
		req.Capabilities.Platform = "web"
	}
	if ch.TransportMode == protocol.TransportP2P && !req.Capabilities.SupportsP2P {
		writeErr(w, http.StatusForbidden, "CHANNEL_P2P_ONLY", "This channel requires a native desktop/mobile client supporting EasyTier P2P.")
		return
	}
	if ch.UserLimit > 0 && s.hub.RoomCount(chID) >= ch.UserLimit {
		writeErr(w, http.StatusConflict, "CHANNEL_FULL", "Voice channel is full.")
		return
	}

	lkTok, lkExp, err := s.auth.SignLiveKitToken(u.ID, u.DisplayName, chID, time.Hour)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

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

	member := protocol.VoiceMemberState{
		UserID:          u.ID,
		DisplayName:     u.DisplayName,
		Platform:        req.Capabilities.Platform,
		SupportsP2P:     req.Capabilities.SupportsP2P,
		PrivacyRelay:    req.PrivacyRelayOnly,
		ActiveTransport: initial,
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
				peerTok, peerExp, _ := s.auth.SignLiveKitToken(m.UserID, m.DisplayName, chID, time.Hour)
				s.hub.SendToUser(m.UserID, "transport.switch", map[string]any{
					"channelId":       chID,
					"targetTransport": protocol.ActiveSFU,
					"reason":          "web_or_limit_fallback",
					"rtc": protocol.RtcCredentials{
						URL:       s.livekitWSURL(),
						Token:     peerTok,
						RoomName:  chID,
						ExpiresAt: peerExp,
					},
				})
			}
		}
	}

	writeJSON(w, http.StatusOK, protocol.JoinChannelResponse{
		ChannelID:        chID,
		InitialTransport: initial,
		Reason:           reason,
		RTC: protocol.RtcCredentials{
			URL:       s.livekitWSURL(),
			Token:     lkTok,
			RoomName:  chID,
			ExpiresAt: lkExp,
		},
		MeshTicket: ticket,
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
	var req struct {
		Content string `json:"content"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	req.Content = strings.TrimSpace(req.Content)
	if req.Content == "" || len(req.Content) > 4000 {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Message content must be 1-4000 characters.")
		return
	}
	msg, err := s.store.CreateMessage(r.PathValue("channelId"), u.ID, u.DisplayName, req.Content)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	s.hub.Broadcast("message.created", map[string]any{"message": msg})
	writeJSON(w, http.StatusCreated, msg)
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
	s.hub.Broadcast("voice.state_updated", map[string]any{
		"channelId":   req.ChannelID,
		"userId":      req.UserID,
		"serverMuted": req.ServerMuted,
	})
	w.WriteHeader(http.StatusNoContent)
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
	st, err := s.store.GetSettings()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var req protocol.ServerSettings
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.store.UpdateSettings(req); err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	s.store.AddAuditLog(u.ID, "settings.updated", "server_settings", "1", map[string]any{"registrationMode": req.RegistrationMode, "allowGuest": req.AllowGuest})
	writeJSON(w, http.StatusOK, req)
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

func (s *Server) livekitWSURL() string {
	return "/rtc"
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

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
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
