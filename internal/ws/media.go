package ws

import (
	"encoding/json"
	"sort"
	"time"

	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/sfu"
)

// Media signaling (Phase 2C, screen-share prerequisite).
//
// Client -> server:
//
//	media.publish   { channelId, streamKind, trackId? }  announce a screen stream
//	media.unpublish { channelId, streamKind }            stop forwarding one stream
//	media.state     { channelId }                        request the room's stream list
//
// Server -> client:
//
//	media.state { channelId, streams: [MediaStreamState] }  sent to the voice room on
//	            every change, to a joining member when non-empty, and in reply to a request
//	media.error { channelId, streamKind?, code, message }
//
// Only screen_video / screen_audio are published explicitly; the legacy
// microphone "audio" stream is implicit for every SFU voice member and keeps
// its existing lifecycle (sfu.offer / voice.update_state).

func (h *Hub) handleMediaPublish(c *client, eventType string, raw json.RawMessage) {
	var p struct {
		ChannelID  string `json:"channelId"`
		StreamKind string `json:"streamKind"`
		TrackID    string `json:"trackId"`
	}
	if err := json.Unmarshal(raw, &p); err != nil || p.ChannelID == "" {
		return
	}
	kind, ok := protocol.ParseStreamKind(p.StreamKind)
	if !ok || !kind.IsScreen() {
		h.sendMediaError(c, p.ChannelID, p.StreamKind, "invalid_stream_kind",
			"streamKind must be screen_video or screen_audio (audio is implicit for voice members)")
		return
	}
	h.mu.RLock()
	_, inRoom := h.voiceRooms[p.ChannelID][c.user.ID]
	h.mu.RUnlock()
	if !inRoom {
		h.sendMediaError(c, p.ChannelID, string(kind), "not_in_voice_channel", "join the voice channel before publishing media")
		return
	}
	if h.sfu == nil {
		h.sendMediaError(c, p.ChannelID, string(kind), "sfu_unavailable", "the embedded SFU is disabled on this server")
		return
	}

	var changed bool
	if eventType == "media.publish" {
		forwarding := h.sfu.PublishStream(p.ChannelID, c.user.ID, kind)
		changed = h.upsertMediaStream(p.ChannelID, c.user.ID, kind, func(st *protocol.MediaStreamState) {
			if p.TrackID != "" {
				st.SourceTrackID = p.TrackID
			}
			if forwarding {
				st.Forwarding = true
			}
		})
	} else {
		h.sfu.UnpublishStream(p.ChannelID, c.user.ID, kind)
		changed = h.removeMediaStream(p.ChannelID, c.user.ID, kind)
	}
	if changed {
		h.broadcastMediaState(p.ChannelID)
	}
}

// handleSFUStreamEvent mirrors live SFU screen tracks into the room media state.
func (h *Hub) handleSFUStreamEvent(ev sfu.StreamEvent) {
	if !ev.StreamKind.IsScreen() {
		return
	}
	var changed bool
	if ev.Active {
		changed = h.upsertMediaStream(ev.ChannelID, ev.UserID, ev.StreamKind, func(st *protocol.MediaStreamState) {
			st.Forwarding = true
			if ev.Codec != "" {
				st.Codec = ev.Codec
			}
		})
	} else {
		changed = h.removeMediaStream(ev.ChannelID, ev.UserID, ev.StreamKind)
	}
	if changed {
		h.broadcastMediaState(ev.ChannelID)
	}
}

// upsertMediaStream creates or updates a stream entry for a current voice member.
// It reports whether the stored state changed.
func (h *Hub) upsertMediaStream(channelID, userID string, kind protocol.StreamKind, mutate func(*protocol.MediaStreamState)) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, inRoom := h.voiceRooms[channelID][userID]; !inRoom {
		return false
	}
	byUser := h.mediaStreams[channelID]
	if byUser == nil {
		byUser = make(map[string]map[protocol.StreamKind]protocol.MediaStreamState)
		h.mediaStreams[channelID] = byUser
	}
	byKind := byUser[userID]
	if byKind == nil {
		byKind = make(map[protocol.StreamKind]protocol.MediaStreamState)
		byUser[userID] = byKind
	}
	prev, existed := byKind[kind]
	st := prev
	if !existed {
		key := sfu.TrackKey{SourceUserID: userID, StreamKind: kind}
		st = protocol.MediaStreamState{
			UserID:     userID,
			StreamKind: kind,
			TrackID:    key.TrackID(),
			StreamID:   key.StreamID(),
			StartedAt:  time.Now().UnixMilli(),
		}
	}
	mutate(&st)
	byKind[kind] = st
	return !existed || st != prev
}

func (h *Hub) removeMediaStream(channelID, userID string, kind protocol.StreamKind) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	byKind := h.mediaStreams[channelID][userID]
	if _, ok := byKind[kind]; !ok {
		return false
	}
	delete(byKind, kind)
	h.pruneMediaLocked(channelID, userID)
	return true
}

func (h *Hub) pruneMediaLocked(channelID, userID string) {
	byUser := h.mediaStreams[channelID]
	if len(byUser[userID]) == 0 {
		delete(byUser, userID)
	}
	if len(byUser) == 0 {
		delete(h.mediaStreams, channelID)
	}
}

// dropUserMedia removes every stream a user published in a channel (leave,
// disconnect, move, switch, sfu.leave) and notifies the room if anything changed.
func (h *Hub) dropUserMedia(channelID, userID string) {
	h.mu.Lock()
	_, had := h.mediaStreams[channelID][userID]
	if had {
		delete(h.mediaStreams[channelID], userID)
		h.pruneMediaLocked(channelID, userID)
	}
	h.mu.Unlock()
	if had {
		h.broadcastMediaState(channelID)
	}
}

// MediaStreams returns the published streams of a voice room sorted by user and kind.
func (h *Hub) MediaStreams(channelID string) []protocol.MediaStreamState {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]protocol.MediaStreamState, 0)
	for _, byKind := range h.mediaStreams[channelID] {
		for _, st := range byKind {
			out = append(out, st)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UserID != out[j].UserID {
			return out[i].UserID < out[j].UserID
		}
		return out[i].StreamKind < out[j].StreamKind
	})
	return out
}

func (h *Hub) mediaStatePayload(channelID string) map[string]any {
	return map[string]any{
		"channelId": channelID,
		"streams":   h.MediaStreams(channelID),
	}
}

func (h *Hub) broadcastMediaState(channelID string) {
	h.BroadcastToRoom(channelID, "media.state", h.mediaStatePayload(channelID))
}

func (h *Hub) sendMediaStateIfAny(userID, channelID string) {
	if streams := h.MediaStreams(channelID); len(streams) > 0 {
		h.SendToUser(userID, "media.state", map[string]any{
			"channelId": channelID,
			"streams":   streams,
		})
	}
}

func (h *Hub) sendMediaError(c *client, channelID, streamKind, code, message string) {
	payload := map[string]any{
		"channelId": channelID,
		"code":      code,
		"message":   message,
	}
	if streamKind != "" {
		payload["streamKind"] = streamKind
	}
	h.sendToClient(c, "media.error", payload)
}
