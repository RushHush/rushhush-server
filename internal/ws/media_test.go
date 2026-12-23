package ws

import (
	"encoding/json"
	"testing"

	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/sfu"
)

type testEnvelope struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

type mediaStatePayload struct {
	ChannelID string                      `json:"channelId"`
	Streams   []protocol.MediaStreamState `json:"streams"`
}

func newTestHub(t *testing.T, withSFU bool) *Hub {
	t.Helper()
	h := NewHub(nil, nil, func() protocol.ServerInfo { return protocol.ServerInfo{} })
	if withSFU {
		engine, err := sfu.New(sfu.Config{UDPPort: 0}, h.SendToUser, h.BroadcastToRoom)
		if err != nil {
			t.Fatalf("new sfu: %v", err)
		}
		t.Cleanup(func() { _ = engine.Close() })
		h.AttachSFU(engine)
	}
	return h
}

func newTestClient(h *Hub, userID string, caps ...string) *client {
	c := &client{
		user:         protocol.User{ID: userID, DisplayName: userID},
		platform:     "desktop",
		capabilities: map[string]bool{},
		send:         make(chan []byte, 256),
	}
	for _, capName := range caps {
		c.capabilities[capName] = true
	}
	h.register(c)
	return c
}

func send(t *testing.T, h *Hub, c *client, eventType string, payload any) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"id": "t", "type": eventType, "payload": payload})
	if err != nil {
		t.Fatal(err)
	}
	h.handleMessage(c, raw)
}

// drain returns all queued events of a client.
func drain(c *client) []testEnvelope {
	var out []testEnvelope
	for {
		select {
		case raw := <-c.send:
			var env testEnvelope
			_ = json.Unmarshal(raw, &env)
			out = append(out, env)
		default:
			return out
		}
	}
}

func lastOfType(t *testing.T, events []testEnvelope, eventType string, dst any) bool {
	t.Helper()
	found := false
	for _, ev := range events {
		if ev.Type == eventType {
			if err := json.Unmarshal(ev.Payload, dst); err != nil {
				t.Fatalf("decode %s: %v", eventType, err)
			}
			found = true
		}
	}
	return found
}

func countOfType(events []testEnvelope, eventType string) int {
	n := 0
	for _, ev := range events {
		if ev.Type == eventType {
			n++
		}
	}
	return n
}

func join(h *Hub, channelID, userID string) {
	h.JoinVoice(channelID, protocol.VoiceMemberState{UserID: userID, DisplayName: userID, ActiveTransport: protocol.ActiveSFU})
}

func TestMediaPublishUnpublishAndStateBroadcast(t *testing.T) {
	h := newTestHub(t, true)
	alice := newTestClient(h, "alice", protocol.CapabilityMediaScreen)
	bob := newTestClient(h, "bob")
	outsider := newTestClient(h, "eve")
	join(h, "ch1", "alice")
	join(h, "ch1", "bob")
	drain(alice)
	drain(bob)
	drain(outsider)

	send(t, h, alice, "media.publish", map[string]any{"channelId": "ch1", "streamKind": "screen_video", "trackId": "local-screen"})
	var st mediaStatePayload
	bobEvents := drain(bob)
	if !lastOfType(t, bobEvents, "media.state", &st) {
		t.Fatalf("bob did not receive media.state: %+v", bobEvents)
	}
	if st.ChannelID != "ch1" || len(st.Streams) != 1 {
		t.Fatalf("unexpected media.state %+v", st)
	}
	got := st.Streams[0]
	if got.UserID != "alice" || got.StreamKind != protocol.StreamKindScreenVideo || got.TrackID != "screen_video-alice" ||
		got.StreamID != "screen-alice" || got.SourceTrackID != "local-screen" || got.Forwarding || got.StartedAt == 0 {
		t.Fatalf("unexpected stream entry %+v", got)
	}
	if countOfType(drain(alice), "media.state") != 1 {
		t.Fatal("publisher should also receive the room media.state")
	}
	if countOfType(drain(outsider), "media.state") != 0 {
		t.Fatal("media.state must only be broadcast to the voice room")
	}

	// Re-publishing the same stream is idempotent (no extra broadcast).
	send(t, h, alice, "media.publish", map[string]any{"channelId": "ch1", "streamKind": "screen_video", "trackId": "local-screen"})
	if n := countOfType(drain(bob), "media.state"); n != 0 {
		t.Fatalf("idempotent publish broadcast %d media.state events", n)
	}

	send(t, h, alice, "media.publish", map[string]any{"channelId": "ch1", "streamKind": " SCREEN_AUDIO "})
	if !lastOfType(t, drain(bob), "media.state", &st) || len(st.Streams) != 2 ||
		st.Streams[0].StreamKind != protocol.StreamKindScreenAudio || st.Streams[1].StreamKind != protocol.StreamKindScreenVideo {
		t.Fatalf("expected two sorted streams, got %+v", st)
	}

	// media.state request returns the snapshot to the requester only.
	drain(alice)
	send(t, h, bob, "media.state", map[string]any{"channelId": "ch1"})
	if !lastOfType(t, drain(bob), "media.state", &st) || len(st.Streams) != 2 {
		t.Fatalf("media.state reply = %+v", st)
	}
	if countOfType(drain(alice), "media.state") != 0 {
		t.Fatal("media.state request must only answer the requester")
	}

	// Unpublishing one stream keeps the other.
	send(t, h, alice, "media.unpublish", map[string]any{"channelId": "ch1", "streamKind": "screen_video"})
	if !lastOfType(t, drain(bob), "media.state", &st) || len(st.Streams) != 1 || st.Streams[0].StreamKind != protocol.StreamKindScreenAudio {
		t.Fatalf("after unpublish got %+v", st)
	}
	send(t, h, alice, "media.unpublish", map[string]any{"channelId": "ch1", "streamKind": "screen_video"})
	if countOfType(drain(bob), "media.state") != 0 {
		t.Fatal("unpublishing an absent stream must not broadcast")
	}

	// Late joiner gets the current state on join.
	carol := newTestClient(h, "carol")
	drain(carol)
	join(h, "ch1", "carol")
	if !lastOfType(t, drain(carol), "media.state", &st) || len(st.Streams) != 1 {
		t.Fatalf("late joiner media.state = %+v", st)
	}

	// Leaving voice clears the user's streams and notifies the room.
	drain(bob)
	h.LeaveVoice("ch1", "alice", "leave")
	if !lastOfType(t, drain(bob), "media.state", &st) || len(st.Streams) != 0 {
		t.Fatalf("expected empty media.state after leave, got %+v", st)
	}
	if len(h.MediaStreams("ch1")) != 0 {
		t.Fatal("hub kept media state for a departed member")
	}
}

func TestMediaPublishValidation(t *testing.T) {
	h := newTestHub(t, true)
	alice := newTestClient(h, "alice")
	join(h, "ch1", "alice")
	drain(alice)

	expectErr := func(label, code string) {
		t.Helper()
		var p struct {
			ChannelID string `json:"channelId"`
			Code      string `json:"code"`
		}
		events := drain(alice)
		if !lastOfType(t, events, "media.error", &p) || p.Code != code || p.ChannelID == "" {
			t.Fatalf("%s: expected media.error %s, got %+v", label, code, events)
		}
		if countOfType(events, "media.state") != 0 {
			t.Fatalf("%s: unexpected media.state", label)
		}
	}

	send(t, h, alice, "media.publish", map[string]any{"channelId": "ch1", "streamKind": "audio"})
	expectErr("implicit audio", "invalid_stream_kind")
	send(t, h, alice, "media.publish", map[string]any{"channelId": "ch1", "streamKind": "camera"})
	expectErr("unknown kind", "invalid_stream_kind")
	send(t, h, alice, "media.unpublish", map[string]any{"channelId": "ch1", "streamKind": ""})
	expectErr("empty kind", "invalid_stream_kind")
	send(t, h, alice, "media.publish", map[string]any{"channelId": "ch2", "streamKind": "screen_video"})
	expectErr("not in room", "not_in_voice_channel")
	send(t, h, alice, "media.state", map[string]any{"channelId": "ch2"})
	expectErr("state not in room", "not_in_voice_channel")

	noSFU := newTestHub(t, false)
	bob := newTestClient(noSFU, "bob")
	join(noSFU, "ch1", "bob")
	drain(bob)
	send(t, noSFU, bob, "media.publish", map[string]any{"channelId": "ch1", "streamKind": "screen_video"})
	var p struct {
		Code string `json:"code"`
	}
	if !lastOfType(t, drain(bob), "media.error", &p) || p.Code != "sfu_unavailable" {
		t.Fatalf("expected sfu_unavailable, got %+v", p)
	}
	if len(h.MediaStreams("ch1")) != 0 || len(noSFU.MediaStreams("ch1")) != 0 {
		t.Fatal("invalid publishes must not create media state")
	}
}

func TestSFUStreamEventsDriveMediaState(t *testing.T) {
	h := newTestHub(t, true)
	alice := newTestClient(h, "alice")
	bob := newTestClient(h, "bob")
	join(h, "ch1", "alice")
	join(h, "ch1", "bob")
	drain(alice)
	drain(bob)

	// Live RTP for a stream that was never announced creates a forwarding entry.
	h.handleSFUStreamEvent(sfu.StreamEvent{ChannelID: "ch1", UserID: "alice", StreamKind: protocol.StreamKindScreenVideo, Active: true, Codec: "video/VP8"})
	var st mediaStatePayload
	if !lastOfType(t, drain(bob), "media.state", &st) || len(st.Streams) != 1 || !st.Streams[0].Forwarding || st.Streams[0].Codec != "video/VP8" {
		t.Fatalf("expected forwarding entry, got %+v", st)
	}
	// Announcing it afterwards only adds metadata.
	send(t, h, alice, "media.publish", map[string]any{"channelId": "ch1", "streamKind": "screen_video", "trackId": "t1"})
	if !lastOfType(t, drain(bob), "media.state", &st) || st.Streams[0].SourceTrackID != "t1" || !st.Streams[0].Forwarding {
		t.Fatalf("expected merged entry, got %+v", st)
	}

	// Legacy audio and non-members are ignored.
	h.handleSFUStreamEvent(sfu.StreamEvent{ChannelID: "ch1", UserID: "alice", StreamKind: protocol.StreamKindAudio, Active: true})
	h.handleSFUStreamEvent(sfu.StreamEvent{ChannelID: "ch1", UserID: "mallory", StreamKind: protocol.StreamKindScreenVideo, Active: true})
	if countOfType(drain(bob), "media.state") != 0 || len(h.MediaStreams("ch1")) != 1 {
		t.Fatalf("unexpected state change: %+v", h.MediaStreams("ch1"))
	}

	// Track end removes the entry.
	h.handleSFUStreamEvent(sfu.StreamEvent{ChannelID: "ch1", UserID: "alice", StreamKind: protocol.StreamKindScreenVideo, Active: false})
	if !lastOfType(t, drain(bob), "media.state", &st) || len(st.Streams) != 0 {
		t.Fatalf("expected empty state after stream end, got %+v", st)
	}
}

func TestMediaStateClearedOnDisconnectAndMove(t *testing.T) {
	h := newTestHub(t, true)
	alice := newTestClient(h, "alice")
	bob := newTestClient(h, "bob")
	join(h, "ch1", "alice")
	join(h, "ch1", "bob")
	send(t, h, alice, "media.publish", map[string]any{"channelId": "ch1", "streamKind": "screen_video"})
	if len(h.MediaStreams("ch1")) != 1 {
		t.Fatal("publish failed")
	}

	// Moving to another channel drops the streams from the old room.
	drain(bob)
	if _, ok := h.MoveVoice("ch1", "ch2", "alice", nil); !ok {
		t.Fatal("move failed")
	}
	var st mediaStatePayload
	if !lastOfType(t, drain(bob), "media.state", &st) || len(st.Streams) != 0 || len(h.MediaStreams("ch1")) != 0 {
		t.Fatalf("expected streams cleared after move, got %+v", st)
	}

	// Disconnect (last WS session) clears the streams in the current room.
	join(h, "ch2", "bob")
	send(t, h, alice, "media.publish", map[string]any{"channelId": "ch2", "streamKind": "screen_audio"})
	if len(h.MediaStreams("ch2")) != 1 {
		t.Fatal("publish in ch2 failed")
	}
	drain(bob)
	h.unregister(alice)
	if !lastOfType(t, drain(bob), "media.state", &st) || len(st.Streams) != 0 || len(h.MediaStreams("ch2")) != 0 {
		t.Fatalf("expected streams cleared after disconnect, got %+v", st)
	}

	// sfu.leave also clears.
	carol := newTestClient(h, "carol")
	join(h, "ch2", "carol")
	send(t, h, carol, "media.publish", map[string]any{"channelId": "ch2", "streamKind": "screen_video"})
	send(t, h, carol, "sfu.leave", map[string]any{"channelId": "ch2"})
	if len(h.MediaStreams("ch2")) != 0 {
		t.Fatal("expected streams cleared after sfu.leave")
	}
}

func TestCapabilitiesUpdateTogglesScreenReception(t *testing.T) {
	// Regression guard: toggling media.screen must not disturb existing voice state handling.
	h := newTestHub(t, true)
	alice := newTestClient(h, "alice")
	join(h, "ch1", "alice")
	drain(alice)
	send(t, h, alice, "session.capabilities_update", map[string]any{"capabilities": []string{"media.screen"}})
	if !alice.capabilities[protocol.CapabilityMediaScreen] {
		t.Fatal("capability not applied")
	}
	var st protocol.VoiceMemberState
	if !lastOfType(t, drain(alice), "voice.state_updated", &st) || !protocol.HasCapability(st.Capabilities, "media.screen") {
		t.Fatalf("expected voice.state_updated with media.screen, got %+v", st)
	}
	send(t, h, alice, "session.capabilities_update", map[string]any{"capabilities": []string{}})
	if alice.capabilities[protocol.CapabilityMediaScreen] {
		t.Fatal("capability not cleared")
	}
}
