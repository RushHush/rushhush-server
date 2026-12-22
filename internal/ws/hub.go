package ws

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/rushhush/rushhush-server/internal/auth"
	"github.com/rushhush/rushhush-server/internal/id"
	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/store"
)

type client struct {
	conn        *websocket.Conn
	user        protocol.User
	platform    string
	supportsP2P bool
	privacyOnly bool
	send        chan []byte
}

type Hub struct {
	store       *store.Store
	auth        *auth.Manager
	serverInfo  func() protocol.ServerInfo
	mu          sync.RWMutex
	clients     map[*client]struct{}
	userClients map[string]map[*client]struct{}
	voiceRooms  map[string]map[string]protocol.VoiceMemberState
	seq         atomic.Uint64
}

func NewHub(st *store.Store, am *auth.Manager, infoFn func() protocol.ServerInfo) *Hub {
	return &Hub{
		store:       st,
		auth:        am,
		serverInfo:  infoFn,
		clients:     make(map[*client]struct{}),
		userClients: make(map[string]map[*client]struct{}),
		voiceRooms:  make(map[string]map[string]protocol.VoiceMemberState),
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
			AccessToken string `json:"accessToken"`
			Platform    string `json:"platform"`
			SupportsP2P bool   `json:"supportsEasyTierP2p"`
			PrivacyOnly bool   `json:"privacyRelayOnly"`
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

	c := &client{
		conn:        conn,
		user:        rec.User,
		platform:    hello.Payload.Platform,
		supportsP2P: hello.Payload.SupportsP2P,
		privacyOnly: hello.Payload.PrivacyOnly,
		send:        make(chan []byte, 64),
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
	if !stillOnline {
		for chID, room := range h.voiceRooms {
			if _, ok := room[c.user.ID]; ok {
				delete(room, c.user.ID)
				leftChannels = append(leftChannels, chID)
			}
		}
	}
	h.mu.Unlock()

	if !stillOnline {
		h.Broadcast("presence.updated", map[string]any{
			"userId": c.user.ID,
			"status": "offline",
		})
		for _, chID := range leftChannels {
			h.Broadcast("voice.member_left", map[string]any{
				"channelId": chID,
				"userId":    c.user.ID,
				"reason":    "disconnect",
			})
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
			ChannelID string `json:"channelId"`
			Muted     bool   `json:"muted"`
			Deafened  bool   `json:"deafened"`
		}
		if err := json.Unmarshal(env.Payload, &p); err != nil || p.ChannelID == "" {
			return
		}
		h.mu.Lock()
		room := h.voiceRooms[p.ChannelID]
		if st, ok := room[c.user.ID]; ok {
			st.Muted = p.Muted
			st.Deafened = p.Deafened
			room[c.user.ID] = st
			h.mu.Unlock()
			h.Broadcast("voice.state_updated", st)
			return
		}
		h.mu.Unlock()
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
			h.Broadcast("voice.state_updated", st)
			return
		}
		h.mu.Unlock()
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
			list = append(list, st)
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
	if h.voiceRooms[channelID] == nil {
		h.voiceRooms[channelID] = make(map[string]protocol.VoiceMemberState)
	}
	h.voiceRooms[channelID][st.UserID] = st
	h.mu.Unlock()

	for _, ch := range prev {
		h.Broadcast("voice.member_left", map[string]any{
			"channelId": ch,
			"userId":    st.UserID,
			"reason":    "switched",
		})
	}
	publicSt := st
	if st.PrivacyRelay {
		publicSt.VirtualIPv4 = ""
		publicSt.AudioPort = 0
	}
	h.Broadcast("voice.member_joined", map[string]any{
		"channelId": channelID,
		"member":    publicSt,
	})
}

func (h *Hub) LeaveVoice(channelID, userID, reason string) bool {
	h.mu.Lock()
	room := h.voiceRooms[channelID]
	_, ok := room[userID]
	if ok {
		delete(room, userID)
	}
	h.mu.Unlock()
	if ok {
		h.Broadcast("voice.member_left", map[string]any{
			"channelId": channelID,
			"userId":    userID,
			"reason":    reason,
		})
	}
	return ok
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
