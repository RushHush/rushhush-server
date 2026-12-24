package ws

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/pion/webrtc/v4"
	"github.com/rushhush/rushhush-server/internal/auth"
	"github.com/rushhush/rushhush-server/internal/id"
	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/sfu"
	"github.com/rushhush/rushhush-server/internal/store"
)

type client struct {
	conn         *websocket.Conn
	user         protocol.User
	platform     string
	supportsP2P  bool
	capabilities map[string]bool
	privacyOnly  bool
	send         chan []byte
}

type TransportDecision struct {
	UserID          string
	TargetTransport protocol.ActiveTransport
	Reason          string
	RTC             *protocol.RtcCredentials
	MeshTicket      *protocol.MeshTicket
	ForceSend       bool
}

type TransportEvaluator func(channelID, requesterID, preferredMode string) []TransportDecision

type GameLanSession struct {
	ChannelID   string `json:"channelId"`
	NetworkName string `json:"networkName"`
	VirtualIPv4 string `json:"virtualIpv4"`
	AudioPort   int    `json:"audioPort"`
}

type Hub struct {
	store              *store.Store
	auth               *auth.Manager
	sfu                *sfu.SFU
	serverInfo         func() protocol.ServerInfo
	transportEvaluator TransportEvaluator
	mu                 sync.RWMutex
	clients            map[*client]struct{}
	userClients        map[string]map[*client]struct{}
	voiceRooms         map[string]map[string]protocol.VoiceMemberState
	gameLanSessions    map[string]GameLanSession
	// mediaStreams: channelID -> userID -> streamKind -> published screen stream.
	mediaStreams map[string]map[string]map[protocol.StreamKind]protocol.MediaStreamState
	seq          atomic.Uint64
}

func (h *Hub) AttachSFU(engine *sfu.SFU) {
	h.sfu = engine
	if engine != nil {
		engine.SetStreamHandler(h.handleSFUStreamEvent)
	}
}

func (h *Hub) SetTransportEvaluator(fn TransportEvaluator) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.transportEvaluator = fn
}

func NewHub(st *store.Store, am *auth.Manager, infoFn func() protocol.ServerInfo) *Hub {
	return &Hub{
		store:        st,
		auth:         am,
		serverInfo:   infoFn,
		clients:      make(map[*client]struct{}),
		userClients:     make(map[string]map[*client]struct{}),
		voiceRooms:      make(map[string]map[string]protocol.VoiceMemberState),
		gameLanSessions: make(map[string]GameLanSession),
		mediaStreams:    make(map[string]map[string]map[protocol.StreamKind]protocol.MediaStreamState),
	}
}

func (h *Hub) HandleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // same-origin enforced in production; dev proxy allowed
	})
	if err != nil {
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "")

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	authCtx, authCancel := context.WithTimeout(ctx, 5*time.Second)
	_, raw, err := conn.Read(authCtx)
	authCancel()
	if err != nil {
		_ = conn.Close(4001, "auth timeout")
		return
	}

	var hello struct {
		ID      string `json:"id"`
		Type    string `json:"type"`
		Payload struct {
			AccessToken  string   `json:"accessToken"`
			Platform     string   `json:"platform"`
			SupportsP2P  bool     `json:"supportsEasyTierP2p"`
			Capabilities []string `json:"capabilities"`
			PrivacyOnly  bool     `json:"privacyRelayOnly"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &hello); err != nil || hello.Type != "auth.hello" {
		_ = conn.Close(4001, "expected auth.hello")
		return
	}
	claims, err := h.auth.ParseAccessToken(hello.Payload.AccessToken)
	if err != nil {
		_ = conn.Close(4001, "invalid token")
		return
	}
	rec, err := h.store.GetUserByID(claims.UserID)
	if err != nil || rec.Banned {
		_ = conn.Close(4001, "user unavailable")
		return
	}

	normCaps := protocol.NormalizeCapabilities(hello.Payload.Capabilities)
	caps := make(map[string]bool, len(normCaps)+1)
	for _, capName := range normCaps {
		caps[capName] = true
	}
	supportsP2P := hello.Payload.SupportsP2P || caps["mesh.easytier"]
	if supportsP2P {
		caps["mesh.easytier"] = true
	}

	c := &client{
		conn:         conn,
		user:         rec.User,
		platform:     hello.Payload.Platform,
		supportsP2P:  supportsP2P,
		capabilities: caps,
		privacyOnly:  hello.Payload.PrivacyOnly,
		send:         make(chan []byte, 64),
	}
	if c.platform == "" {
		c.platform = "web"
	}

	h.register(c)
	defer h.unregister(c)

	go h.writeLoop(ctx, c)
	h.sendSnapshot(c)
	h.Broadcast("presence.updated", map[string]any{
		"userId": c.user.ID,
		"status": "online",
		"user":   c.user,
	})

	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		h.handleMessage(c, data)
	}
}

func (h *Hub) register(c *client) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.clients[c] = struct{}{}
	if h.userClients[c.user.ID] == nil {
		h.userClients[c.user.ID] = make(map[*client]struct{})
	}
	h.userClients[c.user.ID][c] = struct{}{}
}

func (h *Hub) unregister(c *client) {
	h.mu.Lock()
	delete(h.clients, c)
	if set, ok := h.userClients[c.user.ID]; ok {
		delete(set, c)
		if len(set) == 0 {
			delete(h.userClients, c.user.ID)
		}
	}
	_, stillOnline := h.userClients[c.user.ID]
	var leftChannels []string
	var eval TransportEvaluator
	if !stillOnline {
		delete(h.gameLanSessions, c.user.ID)
		for chID, room := range h.voiceRooms {
			if _, ok := room[c.user.ID]; ok {
				delete(room, c.user.ID)
				leftChannels = append(leftChannels, chID)
			}
		}
		eval = h.transportEvaluator
	}
	h.mu.Unlock()

	if !stillOnline {
		h.Broadcast("presence.updated", map[string]any{
			"userId": c.user.ID,
			"status": "offline",
		})
		for _, chID := range leftChannels {
			if h.sfu != nil {
				h.sfu.RemovePeer(chID, c.user.ID)
			}
			h.dropUserMedia(chID, c.user.ID)
			h.Broadcast("voice.member_left", map[string]any{
				"channelId": chID,
				"userId":    c.user.ID,
				"reason":    "disconnect",
			})
			if eval != nil && h.RoomCount(chID) > 0 {
				h.ApplyTransportDecisions(chID, eval(chID, "", ""))
			}
		}
	}
}

func (h *Hub) writeLoop(ctx context.Context, c *client) {
	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-c.send:
			if !ok {
				return
			}
			wCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := c.conn.Write(wCtx, websocket.MessageText, msg)
			cancel()
			if err != nil {
				return
			}
		}
	}
}

func (h *Hub) handleMessage(c *client, raw []byte) {
	var env struct {
		ID      string          `json:"id"`
		Type    string          `json:"type"`
		Payload json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return
	}
	switch env.Type {
	case "session.capabilities_update":
		var p struct {
			Capabilities []string `json:"capabilities"`
		}
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return
		}
		normCaps := protocol.NormalizeCapabilities(p.Capabilities)
		newCaps := make(map[string]bool, len(normCaps))
		for _, capName := range normCaps {
			newCaps[capName] = true
		}
		newSupportsP2P := newCaps["mesh.easytier"]

		type affectedRoom struct {
			channelID string
			state     protocol.VoiceMemberState
		}
		var affected []affectedRoom
		h.mu.Lock()
		oldReceiveScreen := c.capabilities[protocol.CapabilityMediaScreen]
		newReceiveScreen := newCaps[protocol.CapabilityMediaScreen]
		c.capabilities = newCaps
		c.supportsP2P = newSupportsP2P
		for chID, room := range h.voiceRooms {
			if st, ok := room[c.user.ID]; ok {
				st.SupportsP2P = newSupportsP2P
				if len(normCaps) > 0 {
					st.Capabilities = append([]string(nil), normCaps...)
				} else {
					st.Capabilities = nil
				}
				room[c.user.ID] = st
				affected = append(affected, affectedRoom{channelID: chID, state: st})
			}
		}
		eval := h.transportEvaluator
		h.mu.Unlock()

		for _, item := range affected {
			h.Broadcast("voice.state_updated", sanitizeVoiceMember(item.state))
			if h.sfu != nil && oldReceiveScreen != newReceiveScreen {
				h.sfu.SetReceiveScreen(item.channelID, c.user.ID, newReceiveScreen)
			}
			if eval != nil {
				h.ApplyTransportDecisions(item.channelID, eval(item.channelID, c.user.ID, ""))
			}
		}
	case "sys.ping":
		var p struct {
			ClientTS int64 `json:"clientTs"`
		}
		_ = json.Unmarshal(env.Payload, &p)
		h.sendToClient(c, "sys.pong", map[string]any{
			"clientTs": p.ClientTS,
			"serverTs": time.Now().UnixMilli(),
		})
	case "voice.update_state":
		var p struct {
			ChannelID        string  `json:"channelId"`
			Muted            *bool   `json:"muted"`
			Deafened         *bool   `json:"deafened"`
			AudioTier        *string `json:"audioTier"`
			AudioBitrateKbps *int    `json:"audioBitrateKbps"`
		}
		if err := json.Unmarshal(env.Payload, &p); err != nil || p.ChannelID == "" {
			return
		}
		h.mu.Lock()
		room := h.voiceRooms[p.ChannelID]
		if st, ok := room[c.user.ID]; ok {
			if p.Muted != nil {
				st.Muted = *p.Muted
			}
			if p.Deafened != nil {
				st.Deafened = *p.Deafened
			}
			if p.AudioTier != nil {
				if norm, valid := protocol.NormalizeAudioProfile(*p.AudioTier); valid {
					st.AudioTier = norm
					if p.AudioBitrateKbps != nil && *p.AudioBitrateKbps >= 16 && *p.AudioBitrateKbps <= 256 {
						st.AudioBitrateKbps = *p.AudioBitrateKbps
					} else {
						st.AudioBitrateKbps = protocol.AudioProfileBitrateKbps(norm)
					}
				}
			} else if p.AudioBitrateKbps != nil && *p.AudioBitrateKbps >= 16 && *p.AudioBitrateKbps <= 256 {
				st.AudioBitrateKbps = *p.AudioBitrateKbps
			}
			room[c.user.ID] = st
			h.mu.Unlock()
			h.Broadcast("voice.state_updated", sanitizeVoiceMember(st))
			return
		}
		h.mu.Unlock()
	case "game_lan.status":
		var p struct {
			Active      bool   `json:"active"`
			ChannelID   string `json:"channelId"`
			NetworkName string `json:"networkName"`
			VirtualIPv4 string `json:"virtualIpv4"`
			AudioPort   int    `json:"audioPort"`
		}
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return
		}
		bareIP := strings.TrimSpace(p.VirtualIPv4)
		if idx := strings.IndexByte(bareIP, '/'); idx >= 0 {
			bareIP = bareIP[:idx]
		}
		port := p.AudioPort
		if p.Active && port <= 0 {
			port = 19100
		}
		type affectedRoom struct {
			channelID string
			state     protocol.VoiceMemberState
		}
		var affected []affectedRoom
		h.mu.Lock()
		var sess GameLanSession
		active := p.Active && p.ChannelID != ""
		if active {
			sess = GameLanSession{
				ChannelID:   p.ChannelID,
				NetworkName: p.NetworkName,
				VirtualIPv4: bareIP,
				AudioPort:   port,
			}
			h.gameLanSessions[c.user.ID] = sess
		} else {
			delete(h.gameLanSessions, c.user.ID)
		}
		for chID, room := range h.voiceRooms {
			if st, ok := room[c.user.ID]; ok {
				applyGameLanToMember(&st, chID, sess, active)
				room[c.user.ID] = st
				affected = append(affected, affectedRoom{channelID: chID, state: st})
			}
		}
		eval := h.transportEvaluator
		h.mu.Unlock()

		for _, item := range affected {
			h.Broadcast("voice.state_updated", sanitizeVoiceMember(item.state))
			if eval != nil {
				h.ApplyTransportDecisions(item.channelID, eval(item.channelID, c.user.ID, ""))
			}
		}
	case "voice.transport_status":
		var p struct {
			ChannelID       string                   `json:"channelId"`
			ActiveTransport protocol.ActiveTransport `json:"activeTransport"`
			RTTMs           int                      `json:"rttMs"`
		}
		if err := json.Unmarshal(env.Payload, &p); err != nil || p.ChannelID == "" {
			return
		}
		h.mu.Lock()
		room := h.voiceRooms[p.ChannelID]
		if st, ok := room[c.user.ID]; ok {
			st.ActiveTransport = p.ActiveTransport
			st.RTTMs = p.RTTMs
			room[c.user.ID] = st
			h.mu.Unlock()
			h.Broadcast("voice.state_updated", sanitizeVoiceMember(st))
			return
		}
		h.mu.Unlock()
	case "voice.request_transport":
		var p struct {
			ChannelID        string `json:"channelId"`
			PreferredMode    string `json:"preferredMode"`
			PrivacyRelayOnly *bool  `json:"privacyRelayOnly"`
		}
		if err := json.Unmarshal(env.Payload, &p); err != nil || p.ChannelID == "" {
			return
		}
		h.mu.Lock()
		room := h.voiceRooms[p.ChannelID]
		st, ok := room[c.user.ID]
		if !ok {
			h.mu.Unlock()
			return
		}
		privacyChanged := false
		if p.PrivacyRelayOnly != nil && st.PrivacyRelay != *p.PrivacyRelayOnly {
			st.PrivacyRelay = *p.PrivacyRelayOnly
			room[c.user.ID] = st
			privacyChanged = true
		}
		eval := h.transportEvaluator
		h.mu.Unlock()

		if privacyChanged {
			h.Broadcast("voice.state_updated", sanitizeVoiceMember(st))
		}
		if eval == nil {
			return
		}
		h.ApplyTransportDecisions(p.ChannelID, eval(p.ChannelID, c.user.ID, p.PreferredMode))
	case "sfu.offer":
		var p struct {
			ChannelID string `json:"channelId"`
			SDP       string `json:"sdp"`
		}
		if err := json.Unmarshal(env.Payload, &p); err != nil || p.ChannelID == "" || p.SDP == "" || h.sfu == nil {
			return
		}
		h.mu.RLock()
		_, inRoom := h.voiceRooms[p.ChannelID][c.user.ID]
		opts := sfu.PeerOptions{ReceiveScreen: c.capabilities[protocol.CapabilityMediaScreen]}
		h.mu.RUnlock()
		if !inRoom {
			return
		}
		if err := h.sfu.HandleOfferWithOptions(p.ChannelID, c.user.ID, p.SDP, opts); err != nil {
			log.Printf("[ws] sfu.offer failed user=%s ch=%s: %v", c.user.ID, p.ChannelID, err)
			h.sendToClient(c, "sfu.error", map[string]any{"channelId": p.ChannelID, "message": err.Error()})
		}
	case "sfu.answer":
		var p struct {
			ChannelID string `json:"channelId"`
			SDP       string `json:"sdp"`
		}
		if err := json.Unmarshal(env.Payload, &p); err != nil || p.ChannelID == "" || p.SDP == "" || h.sfu == nil {
			return
		}
		if err := h.sfu.HandleAnswer(p.ChannelID, c.user.ID, p.SDP); err != nil {
			log.Printf("[ws] sfu.answer failed user=%s ch=%s: %v", c.user.ID, p.ChannelID, err)
		}
	case "sfu.candidate":
		var p struct {
			ChannelID string                  `json:"channelId"`
			Candidate webrtc.ICECandidateInit `json:"candidate"`
		}
		if err := json.Unmarshal(env.Payload, &p); err != nil || p.ChannelID == "" || h.sfu == nil {
			return
		}
		if err := h.sfu.HandleCandidate(p.ChannelID, c.user.ID, p.Candidate); err != nil {
			log.Printf("[ws] sfu.candidate failed user=%s ch=%s: %v", c.user.ID, p.ChannelID, err)
		}
	case "sfu.leave":
		var p struct {
			ChannelID string `json:"channelId"`
		}
		if err := json.Unmarshal(env.Payload, &p); err != nil || p.ChannelID == "" || h.sfu == nil {
			return
		}
		h.sfu.RemovePeer(p.ChannelID, c.user.ID)
		h.dropUserMedia(p.ChannelID, c.user.ID)
	case "media.publish", "media.unpublish":
		h.handleMediaPublish(c, env.Type, env.Payload)
	case "media.state":
		var p struct {
			ChannelID string `json:"channelId"`
		}
		if err := json.Unmarshal(env.Payload, &p); err != nil || p.ChannelID == "" {
			return
		}
		h.mu.RLock()
		_, inRoom := h.voiceRooms[p.ChannelID][c.user.ID]
		h.mu.RUnlock()
		if !inRoom {
			h.sendMediaError(c, p.ChannelID, "", "not_in_voice_channel", "join the voice channel before querying media state")
			return
		}
		h.sendToClient(c, "media.state", h.mediaStatePayload(p.ChannelID))
	}
}

func (h *Hub) sendSnapshot(c *client) {
	channels, _ := h.store.ListChannels()
	h.mu.RLock()
	online := make([]protocol.User, 0, len(h.userClients))
	seen := map[string]bool{}
	for cl := range h.clients {
		if !seen[cl.user.ID] {
			seen[cl.user.ID] = true
			online = append(online, cl.user)
		}
	}
	states := make(map[string][]protocol.VoiceMemberState, len(h.voiceRooms))
	for chID, room := range h.voiceRooms {
		list := make([]protocol.VoiceMemberState, 0, len(room))
		for _, st := range room {
			list = append(list, sanitizeVoiceMember(st))
		}
		states[chID] = list
	}
	h.mu.RUnlock()

	h.sendToClient(c, "session.snapshot", map[string]any{
		"serverInfo":  h.serverInfo(),
		"me":          c.user,
		"channels":    channels,
		"onlineUsers": online,
		"voiceStates": states,
	})
}

func applyGameLanToMember(st *protocol.VoiceMemberState, channelID string, sess GameLanSession, ok bool) {
	if ok && sess.ChannelID != "" {
		st.GameLanChannelID = sess.ChannelID
		if sess.ChannelID == channelID {
			st.GameLanActive = true
			st.VirtualIPv4 = sess.VirtualIPv4
			st.AudioPort = sess.AudioPort
			return
		}
	} else {
		st.GameLanChannelID = ""
	}
	st.GameLanActive = false
	st.VirtualIPv4 = ""
	st.AudioPort = 0
}

func (h *Hub) GetGameLanSession(userID string) (GameLanSession, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	sess, ok := h.gameLanSessions[userID]
	return sess, ok
}

func (h *Hub) JoinVoice(channelID string, st protocol.VoiceMemberState) {
	h.mu.Lock()
	// Remove from any previous voice channel for single-voice-session clarity.
	var prev []string
	for ch, room := range h.voiceRooms {
		if ch != channelID {
			if _, ok := room[st.UserID]; ok {
				delete(room, st.UserID)
				prev = append(prev, ch)
			}
		}
	}
	if sess, ok := h.gameLanSessions[st.UserID]; ok {
		applyGameLanToMember(&st, channelID, sess, true)
	} else {
		applyGameLanToMember(&st, channelID, GameLanSession{}, false)
	}
	if h.voiceRooms[channelID] == nil {
		h.voiceRooms[channelID] = make(map[string]protocol.VoiceMemberState)
	}
	h.voiceRooms[channelID][st.UserID] = st
	eval := h.transportEvaluator
	h.mu.Unlock()

	for _, ch := range prev {
		if h.sfu != nil {
			h.sfu.RemovePeer(ch, st.UserID)
		}
		h.dropUserMedia(ch, st.UserID)
		h.Broadcast("voice.member_left", map[string]any{
			"channelId": ch,
			"userId":    st.UserID,
			"reason":    "switched",
		})
		if eval != nil && h.RoomCount(ch) > 0 {
			h.ApplyTransportDecisions(ch, eval(ch, "", ""))
		}
	}
	publicSt := sanitizeVoiceMember(st)
	h.Broadcast("voice.member_joined", map[string]any{
		"channelId": channelID,
		"member":    publicSt,
	})
	h.sendMediaStateIfAny(st.UserID, channelID)
}

func (h *Hub) FindUserVoiceChannel(userID string) (string, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for chID, room := range h.voiceRooms {
		if _, ok := room[userID]; ok {
			return chID, true
		}
	}
	return "", false
}

func (h *Hub) GetVoiceMember(channelID, userID string) (protocol.VoiceMemberState, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	room := h.voiceRooms[channelID]
	st, ok := room[userID]
	return st, ok
}

func (h *Hub) MoveVoice(fromChannelID, toChannelID, userID string, update func(protocol.VoiceMemberState) protocol.VoiceMemberState) (protocol.VoiceMemberState, bool) {
	h.mu.Lock()
	srcRoom := h.voiceRooms[fromChannelID]
	st, ok := srcRoom[userID]
	if !ok {
		h.mu.Unlock()
		return protocol.VoiceMemberState{}, false
	}
	delete(srcRoom, userID)
	if update != nil {
		st = update(st)
	}
	if sess, hasLan := h.gameLanSessions[userID]; hasLan {
		applyGameLanToMember(&st, toChannelID, sess, true)
	} else {
		applyGameLanToMember(&st, toChannelID, GameLanSession{}, false)
	}
	if h.voiceRooms[toChannelID] == nil {
		h.voiceRooms[toChannelID] = make(map[string]protocol.VoiceMemberState)
	}
	h.voiceRooms[toChannelID][userID] = st
	eval := h.transportEvaluator
	h.mu.Unlock()

	if h.sfu != nil {
		h.sfu.RemovePeer(fromChannelID, userID)
	}
	h.dropUserMedia(fromChannelID, userID)
	h.Broadcast("voice.member_left", map[string]any{
		"channelId": fromChannelID,
		"userId":    userID,
		"reason":    "moved",
	})
	h.Broadcast("voice.member_joined", map[string]any{
		"channelId": toChannelID,
		"member":    sanitizeVoiceMember(st),
	})
	h.sendMediaStateIfAny(userID, toChannelID)
	if eval != nil {
		if h.RoomCount(fromChannelID) > 0 {
			h.ApplyTransportDecisions(fromChannelID, eval(fromChannelID, "", ""))
		}
		if h.RoomCount(toChannelID) > 0 {
			h.ApplyTransportDecisions(toChannelID, eval(toChannelID, "", ""))
		}
	}
	return st, true
}

func sanitizeVoiceMember(st protocol.VoiceMemberState) protocol.VoiceMemberState {
	if st.PrivacyRelay {
		st.VirtualIPv4 = ""
		st.AudioPort = 0
	}
	return st
}

func (h *Hub) ApplyTransportDecisions(channelID string, decisions []TransportDecision) {
	for _, d := range decisions {
		h.mu.Lock()
		r := h.voiceRooms[channelID]
		ms, exists := r[d.UserID]
		changed := false
		if exists {
			if ms.ActiveTransport != d.TargetTransport {
				ms.ActiveTransport = d.TargetTransport
				changed = true
			}
			if d.MeshTicket != nil {
				ms.VirtualIPv4 = d.MeshTicket.VirtualIPv4
				ms.AudioPort = d.MeshTicket.AudioPort
			}
			r[d.UserID] = ms
		}
		h.mu.Unlock()

		if !exists || (!changed && !d.ForceSend) {
			continue
		}
		payload := map[string]any{
			"channelId":       channelID,
			"targetTransport": d.TargetTransport,
			"reason":          d.Reason,
		}
		if d.RTC != nil {
			payload["rtc"] = d.RTC
		}
		if d.MeshTicket != nil {
			payload["meshTicket"] = d.MeshTicket
		}
		h.SendToUser(d.UserID, "transport.switch", payload)
		h.Broadcast("voice.state_updated", sanitizeVoiceMember(ms))
	}
}

func (h *Hub) LeaveVoice(channelID, userID, reason string) bool {
	h.mu.Lock()
	room := h.voiceRooms[channelID]
	_, ok := room[userID]
	if ok {
		delete(room, userID)
	}
	eval := h.transportEvaluator
	h.mu.Unlock()
	if ok {
		if h.sfu != nil {
			h.sfu.RemovePeer(channelID, userID)
		}
		h.dropUserMedia(channelID, userID)
		h.Broadcast("voice.member_left", map[string]any{
			"channelId": channelID,
			"userId":    userID,
			"reason":    reason,
		})
		if eval != nil && h.RoomCount(channelID) > 0 {
			h.ApplyTransportDecisions(channelID, eval(channelID, "", ""))
		}
	}
	return ok
}

func (h *Hub) SetServerMuted(channelID, userID string, muted bool) (protocol.VoiceMemberState, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	room := h.voiceRooms[channelID]
	st, ok := room[userID]
	if !ok {
		return protocol.VoiceMemberState{}, false
	}
	st.ServerMuted = muted
	room[userID] = st
	return st, true
}

func (h *Hub) UpdateVoiceMemberDisplayName(userID, displayName string) {
	var updated []protocol.VoiceMemberState
	h.mu.Lock()
	for _, room := range h.voiceRooms {
		if st, ok := room[userID]; ok {
			st.DisplayName = displayName
			room[userID] = st
			updated = append(updated, st)
		}
	}
	h.mu.Unlock()
	for _, st := range updated {
		h.Broadcast("voice.state_updated", sanitizeVoiceMember(st))
	}
}

func (h *Hub) RoomCount(channelID string) int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.voiceRooms[channelID])
}

func (h *Hub) RoomMembers(channelID string) []protocol.VoiceMemberState {
	h.mu.RLock()
	defer h.mu.RUnlock()
	room := h.voiceRooms[channelID]
	out := make([]protocol.VoiceMemberState, 0, len(room))
	for _, st := range room {
		out = append(out, st)
	}
	return out
}

func (h *Hub) OnlineCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.userClients)
}

func (h *Hub) Broadcast(eventType string, payload any) {
	data := h.marshal(eventType, payload)
	h.mu.RLock()
	defer h.mu.RUnlock()
	for cl := range h.clients {
		select {
		case cl.send <- data:
		default:
			log.Printf("[ws] dropped event %s for slow client %s", eventType, cl.user.ID)
		}
	}
}

func (h *Hub) SendToUser(userID, eventType string, payload any) {
	data := h.marshal(eventType, payload)
	h.mu.RLock()
	defer h.mu.RUnlock()
	for cl := range h.userClients[userID] {
		select {
		case cl.send <- data:
		default:
		}
	}
}

func (h *Hub) BroadcastToRoom(channelID, eventType string, payload any) {
	members := h.RoomMembers(channelID)
	for _, m := range members {
		h.SendToUser(m.UserID, eventType, payload)
	}
}

func (h *Hub) sendToClient(c *client, eventType string, payload any) {
	data := h.marshal(eventType, payload)
	select {
	case c.send <- data:
	default:
	}
}

func (h *Hub) marshal(eventType string, payload any) []byte {
	env := protocol.WsEnvelope{
		ID:      id.New("ev"),
		Type:    eventType,
		TS:      time.Now().UnixMilli(),
		Seq:     h.seq.Add(1),
		Payload: payload,
	}
	b, _ := json.Marshal(env)
	return b
}
