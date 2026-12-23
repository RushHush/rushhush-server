package sfu

import (
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/rtp"
	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"
)

// ---- multi-track test harness ------------------------------------------------

type mtSigMsg struct {
	userID    string
	eventType string
	payload   map[string]any
}

type mtTrackSpec struct {
	video    bool
	id       string
	streamID string
}

type mtClient struct {
	uid     string
	pc      *webrtc.PeerConnection
	tracks  map[string]*webrtc.TrackLocalStaticSample // keyed by local track id
	senders map[string]*webrtc.RTPSender

	mu        sync.Mutex
	recv      map[string]*atomic.Int64 // keyed by remote (forwarded) track id
	streamIDs map[string]string
	kinds     map[string]webrtc.RTPCodecType
}

func (c *mtClient) counter(trackID string) *atomic.Int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.recv[trackID]
	if n == nil {
		n = &atomic.Int64{}
		c.recv[trackID] = n
	}
	return n
}

func (c *mtClient) count(trackID string) int64 { return c.counter(trackID).Load() }

func (c *mtClient) remoteTrackIDs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.kinds))
	for id := range c.kinds {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func (c *mtClient) remoteInfo(trackID string) (string, webrtc.RTPCodecType, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	kind, ok := c.kinds[trackID]
	return c.streamIDs[trackID], kind, ok
}

type mtHarness struct {
	t       *testing.T
	ch      string
	engine  *SFU
	msgs    chan mtSigMsg
	stop    chan struct{}
	mu      sync.RWMutex
	clients map[string]*mtClient

	evMu   sync.Mutex
	events []StreamEvent
}

func newMTHarness(t *testing.T) *mtHarness {
	t.Helper()
	h := &mtHarness{
		t:       t,
		ch:      "ch_mt",
		msgs:    make(chan mtSigMsg, 1024),
		stop:    make(chan struct{}),
		clients: map[string]*mtClient{},
	}
	engine, err := New(
		Config{UDPPort: 0},
		func(userID, eventType string, payload any) {
			h.msgs <- mtSigMsg{userID: userID, eventType: eventType, payload: payload.(map[string]any)}
		},
		func(channelID, eventType string, payload any) {},
	)
	if err != nil {
		t.Fatalf("new sfu: %v", err)
	}
	engine.SetStreamHandler(func(ev StreamEvent) {
		h.evMu.Lock()
		h.events = append(h.events, ev)
		h.evMu.Unlock()
	})
	h.engine = engine
	go h.relay()
	t.Cleanup(func() {
		close(h.stop)
		h.mu.RLock()
		for _, c := range h.clients {
			_ = c.pc.Close()
		}
		h.mu.RUnlock()
		_ = engine.Close()
	})
	return h
}

func (h *mtHarness) relay() {
	for {
		select {
		case <-h.stop:
			return
		case m := <-h.msgs:
			h.mu.RLock()
			c := h.clients[m.userID]
			h.mu.RUnlock()
			if c == nil {
				continue
			}
			switch m.eventType {
			case "sfu.answer":
				_ = c.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: m.payload["sdp"].(string)})
			case "sfu.offer":
				if err := c.pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: m.payload["sdp"].(string)}); err != nil {
					continue // impolite client ignores glare; the server re-offers
				}
				ans, err := c.pc.CreateAnswer(nil)
				if err != nil {
					continue
				}
				if err := c.pc.SetLocalDescription(ans); err == nil {
					_ = h.engine.HandleAnswer(h.ch, m.userID, ans.SDP)
				}
			case "sfu.candidate":
				_ = c.pc.AddICECandidate(m.payload["candidate"].(webrtc.ICECandidateInit))
			}
		}
	}
}

func (h *mtHarness) newClient(uid string, specs ...mtTrackSpec) *mtClient {
	h.t.Helper()
	pc, err := webrtc.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		h.t.Fatalf("client pc %s: %v", uid, err)
	}
	c := &mtClient{
		uid:       uid,
		pc:        pc,
		tracks:    map[string]*webrtc.TrackLocalStaticSample{},
		senders:   map[string]*webrtc.RTPSender{},
		recv:      map[string]*atomic.Int64{},
		streamIDs: map[string]string{},
		kinds:     map[string]webrtc.RTPCodecType{},
	}
	for _, spec := range specs {
		h.addTrack(c, spec)
	}
	pc.OnTrack(func(remote *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		id := remote.ID()
		c.mu.Lock()
		c.streamIDs[id] = remote.StreamID()
		c.kinds[id] = remote.Kind()
		c.mu.Unlock()
		n := c.counter(id)
		go func() {
			for {
				if _, _, rErr := remote.ReadRTP(); rErr != nil {
					return
				}
				n.Add(1)
			}
		}()
	})
	pc.OnICECandidate(func(cand *webrtc.ICECandidate) {
		if cand != nil {
			_ = h.engine.HandleCandidate(h.ch, uid, cand.ToJSON())
		}
	})
	h.mu.Lock()
	h.clients[uid] = c
	h.mu.Unlock()
	return c
}

func (h *mtHarness) addTrack(c *mtClient, spec mtTrackSpec) *webrtc.RTPSender {
	h.t.Helper()
	capability := webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeOpus, ClockRate: 48000, Channels: 2}
	if spec.video {
		capability = webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000}
	}
	track, err := webrtc.NewTrackLocalStaticSample(capability, spec.id, spec.streamID)
	if err != nil {
		h.t.Fatalf("client track %s/%s: %v", c.uid, spec.id, err)
	}
	sender, err := c.pc.AddTrack(track)
	if err != nil {
		h.t.Fatalf("client addtrack %s/%s: %v", c.uid, spec.id, err)
	}
	c.tracks[spec.id] = track
	c.senders[spec.id] = sender
	return sender
}

func (h *mtHarness) offer(c *mtClient, opts PeerOptions) {
	h.t.Helper()
	offer, err := c.pc.CreateOffer(nil)
	if err != nil {
		h.t.Fatalf("offer %s: %v", c.uid, err)
	}
	if err := c.pc.SetLocalDescription(offer); err != nil {
		h.t.Fatalf("set local %s: %v", c.uid, err)
	}
	if err := h.engine.HandleOfferWithOptions(h.ch, c.uid, offer.SDP, opts); err != nil {
		h.t.Fatalf("handle offer %s: %v", c.uid, err)
	}
}

func (h *mtHarness) waitFor(label string, cond func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.t.Fatalf("timed out waiting for %s", label)
}

func (h *mtHarness) waitConnected(c *mtClient) {
	h.t.Helper()
	h.waitFor(c.uid+" connected", func() bool { return c.pc.ConnectionState() == webrtc.PeerConnectionStateConnected })
}

func (h *mtHarness) waitPackets(c *mtClient, trackID string, min int64) {
	h.t.Helper()
	h.waitFor(c.uid+" <- "+trackID, func() bool { return c.count(trackID) >= min })
}

// startSending pumps samples on every local track of c until the test ends.
func (h *mtHarness) startSending(c *mtClient, trackIDs ...string) {
	for _, id := range trackIDs {
		track := c.tracks[id]
		video := track.Codec().MimeType == webrtc.MimeTypeVP8
		go func() {
			interval := 20 * time.Millisecond
			data := []byte{0xf8, 0xff, 0xfe, 0x01, 0x02, 0x03}
			if video {
				interval = 33 * time.Millisecond
				data = make([]byte, 300)
				data[0] = 0x10 // VP8 payload, keyframe-ish
			}
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-h.stop:
					return
				case <-ticker.C:
					_ = track.WriteSample(media.Sample{Data: data, Duration: interval})
				}
			}
		}()
	}
}

func (h *mtHarness) hasEvent(uid string, kind StreamKind, active bool) bool {
	h.evMu.Lock()
	defer h.evMu.Unlock()
	for _, ev := range h.events {
		if ev.ChannelID == h.ch && ev.UserID == uid && ev.StreamKind == kind && ev.Active == active {
			return true
		}
	}
	return false
}

func (h *mtHarness) eventCodec(uid string, kind StreamKind) string {
	h.evMu.Lock()
	defer h.evMu.Unlock()
	for _, ev := range h.events {
		if ev.UserID == uid && ev.StreamKind == kind && ev.Active {
			return ev.Codec
		}
	}
	return ""
}

func (h *mtHarness) peerKeys(uid string) map[TrackKey]bool {
	p := h.engine.getPeer(h.ch, uid)
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[TrackKey]bool, len(p.localTracks))
	for k := range p.localTracks {
		out[k] = true
	}
	return out
}

// assertStalls verifies no further packets arrive on trackID once in-flight packets drained.
func (h *mtHarness) assertStalls(c *mtClient, trackID string) {
	h.t.Helper()
	time.Sleep(300 * time.Millisecond)
	before := c.count(trackID)
	time.Sleep(500 * time.Millisecond)
	if after := c.count(trackID); after != before {
		h.t.Fatalf("%s still receiving %s: %d -> %d", c.uid, trackID, before, after)
	}
}

var (
	aliceMic         = mtTrackSpec{id: "mic-alice", streamID: "stream-alice"}
	aliceScreenVideo = mtTrackSpec{video: true, id: "screen_video", streamID: "screen-alice"}
	aliceScreenAudio = mtTrackSpec{id: "screen_audio", streamID: "screen-alice"}
)

// joinScreenSharer joins alice publishing audio + screen_video + screen_audio.
func (h *mtHarness) joinScreenSharer() *mtClient {
	h.t.Helper()
	alice := h.newClient("alice", aliceMic, aliceScreenVideo, aliceScreenAudio)
	h.offer(alice, PeerOptions{ReceiveScreen: true})
	h.waitConnected(alice)
	h.startSending(alice, "mic-alice", "screen_video", "screen_audio")
	return alice
}

func (h *mtHarness) joinAudioOnly(uid string, opts PeerOptions) *mtClient {
	h.t.Helper()
	c := h.newClient(uid, mtTrackSpec{id: "mic-" + uid, streamID: "stream-" + uid})
	h.offer(c, opts)
	h.waitConnected(c)
	h.startSending(c, "mic-"+uid)
	return c
}

// ---- tests -------------------------------------------------------------------

func TestInferStreamKind(t *testing.T) {
	cases := []struct {
		codecType webrtc.RTPCodecType
		trackID   string
		streamID  string
		want      StreamKind
	}{
		{webrtc.RTPCodecTypeAudio, "mic-alice", "stream-alice", StreamKindAudio},
		{webrtc.RTPCodecTypeAudio, "audio-local", "rushhush-local", StreamKindAudio}, // legacy desktop
		{webrtc.RTPCodecTypeAudio, "3f1c9a2e-9b1d-4d8e-8f61-0c2b9f1e7a10", "6a7e", StreamKindAudio},
		{webrtc.RTPCodecTypeAudio, "", "", StreamKindAudio},
		{webrtc.RTPCodecTypeAudio, "screen_audio", "screen-alice", StreamKindScreenAudio},
		{webrtc.RTPCodecTypeAudio, "sys-audio", "Screen-Alice", StreamKindScreenAudio},
		{webrtc.RTPCodecTypeAudio, "Screen-Audio-1", "x", StreamKindScreenAudio},
		{webrtc.RTPCodecTypeVideo, "screen_video", "screen-alice", StreamKindScreenVideo},
		{webrtc.RTPCodecTypeVideo, "anything", "", StreamKindScreenVideo},
	}
	for _, tc := range cases {
		if got := InferStreamKind(tc.codecType, tc.trackID, tc.streamID); got != tc.want {
			t.Errorf("InferStreamKind(%s,%q,%q)=%s want %s", tc.codecType, tc.trackID, tc.streamID, got, tc.want)
		}
	}
}

func TestTrackKeyIdentifiers(t *testing.T) {
	cases := []struct {
		key               TrackKey
		trackID, streamID string
	}{
		{TrackKey{"alice", StreamKindAudio}, "audio-alice", "alice"}, // legacy ids unchanged
		{TrackKey{"alice", StreamKindScreenVideo}, "screen_video-alice", "screen-alice"},
		{TrackKey{"alice", StreamKindScreenAudio}, "screen_audio-alice", "screen-alice"},
	}
	for _, tc := range cases {
		if tc.key.TrackID() != tc.trackID || tc.key.StreamID() != tc.streamID {
			t.Errorf("%+v ids=(%s,%s) want (%s,%s)", tc.key, tc.key.TrackID(), tc.key.StreamID(), tc.trackID, tc.streamID)
		}
	}
}

func TestSDPSessionIdentity(t *testing.T) {
	sdp := "v=0\r\na=ice-ufrag:abcd\r\na=fingerprint:sha-256 AA:BB\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=ice-ufrag:abcd\r\n"
	fp, ufrag := sdpSessionIdentity(sdp)
	if fp != "sha-256 aa:bb" || ufrag != "abcd" {
		t.Fatalf("got fp=%q ufrag=%q", fp, ufrag)
	}
	if fp, ufrag := sdpSessionIdentity("v=0\r\n"); fp != "" || ufrag != "" {
		t.Fatalf("expected empty identity, got %q %q", fp, ufrag)
	}
}

func TestStripHeaderExtensions(t *testing.T) {
	pkt := &rtp.Packet{Header: rtp.Header{Version: 2, PayloadType: 96}, Payload: []byte{1, 2, 3}}
	if err := pkt.Header.SetExtension(3, []byte{0x10}); err != nil {
		t.Fatal(err)
	}
	stripHeaderExtensions(pkt)
	if pkt.Header.Extension || len(pkt.Header.Extensions) != 0 || pkt.Header.ExtensionProfile != 0 {
		t.Fatalf("extensions not stripped: %+v", pkt.Header)
	}
	raw, err := pkt.Marshal()
	if err != nil {
		t.Fatalf("marshal stripped packet: %v", err)
	}
	var back rtp.Packet
	if err := back.Unmarshal(raw); err != nil || back.Header.Extension || len(back.Payload) != 3 {
		t.Fatalf("round trip failed: err=%v hdr=%+v", err, back.Header)
	}
	// Interceptors (e.g. TWCC) can still add their own extension afterwards.
	if err := pkt.Header.SetExtension(5, []byte{0x01, 0x02}); err != nil || !pkt.Header.Extension {
		t.Fatalf("re-adding extension failed: %v", err)
	}
}

func TestMultiTrackForwardingByStreamKind(t *testing.T) {
	h := newMTHarness(t)
	alice := h.joinScreenSharer()
	bob := h.joinAudioOnly("bob", PeerOptions{ReceiveScreen: true})
	carol := h.joinAudioOnly("carol", PeerOptions{}) // legacy audio-only subscriber

	// Bob (opted in) receives every (alice, kind) track with the right ids/kinds.
	for _, id := range []string{"audio-alice", "screen_video-alice", "screen_audio-alice", "audio-carol"} {
		h.waitPackets(bob, id, 3)
	}
	for id, want := range map[string]struct {
		stream string
		kind   webrtc.RTPCodecType
	}{
		"audio-alice":        {"alice", webrtc.RTPCodecTypeAudio},
		"screen_video-alice": {"screen-alice", webrtc.RTPCodecTypeVideo},
		"screen_audio-alice": {"screen-alice", webrtc.RTPCodecTypeAudio},
	} {
		stream, kind, ok := bob.remoteInfo(id)
		if !ok || stream != want.stream || kind != want.kind {
			t.Fatalf("bob track %s: stream=%q kind=%s ok=%v, want stream=%q kind=%s", id, stream, kind, ok, want.stream, want.kind)
		}
	}

	// Alice and Carol get everyone's legacy audio.
	h.waitPackets(alice, "audio-bob", 3)
	h.waitPackets(alice, "audio-carol", 3)
	h.waitPackets(carol, "audio-alice", 3)
	h.waitPackets(carol, "audio-bob", 3)

	// Carol never opted in: no screen tracks in her SDP or sender set.
	for _, id := range carol.remoteTrackIDs() {
		if strings.HasPrefix(id, "screen") {
			t.Fatalf("legacy client carol unexpectedly received %s (tracks=%v)", id, carol.remoteTrackIDs())
		}
	}
	for key := range h.peerKeys("carol") {
		if key.StreamKind.IsScreen() {
			t.Fatalf("legacy peer carol has screen sender %+v", key)
		}
	}
	if keys := h.peerKeys("bob"); !keys[TrackKey{"alice", StreamKindScreenVideo}] || !keys[TrackKey{"alice", StreamKindScreenAudio}] || !keys[TrackKey{"alice", StreamKindAudio}] {
		t.Fatalf("bob missing alice senders: %v", keys)
	}

	got := h.engine.PublishedStreams(h.ch, "alice")
	if len(got) != 2 || got[0] != StreamKindScreenAudio || got[1] != StreamKindScreenVideo {
		t.Fatalf("PublishedStreams(alice)=%v", got)
	}
	if !h.hasEvent("alice", StreamKindScreenVideo, true) || !h.hasEvent("alice", StreamKindScreenAudio, true) {
		t.Fatalf("expected active stream events, got %+v", h.events)
	}
	if c := h.eventCodec("alice", StreamKindScreenVideo); !strings.EqualFold(c, webrtc.MimeTypeVP8) {
		t.Fatalf("screen_video codec=%q", c)
	}
	if h.hasEvent("alice", StreamKindAudio, true) || h.hasEvent("bob", StreamKindAudio, true) {
		t.Fatalf("legacy audio must not emit stream events: %+v", h.events)
	}
}

func TestUnpublishSingleStreamKeepsOtherStreams(t *testing.T) {
	h := newMTHarness(t)
	h.joinScreenSharer()
	bob := h.joinAudioOnly("bob", PeerOptions{ReceiveScreen: true})
	for _, id := range []string{"audio-alice", "screen_video-alice", "screen_audio-alice"} {
		h.waitPackets(bob, id, 3)
	}

	if !h.engine.UnpublishStream(h.ch, "alice", StreamKindScreenVideo) {
		t.Fatal("UnpublishStream(screen_video) returned false")
	}
	if h.engine.UnpublishStream(h.ch, "alice", StreamKindScreenVideo) {
		t.Fatal("second UnpublishStream should be a no-op")
	}
	if h.engine.UnpublishStream(h.ch, "alice", StreamKindAudio) {
		t.Fatal("legacy audio is implicit and cannot be unpublished")
	}
	keys := h.peerKeys("bob")
	if keys[TrackKey{"alice", StreamKindScreenVideo}] {
		t.Fatalf("screen_video sender still attached to bob: %v", keys)
	}
	if !keys[TrackKey{"alice", StreamKindScreenAudio}] || !keys[TrackKey{"alice", StreamKindAudio}] {
		t.Fatalf("other alice streams were detached: %v", keys)
	}
	if got := h.engine.PublishedStreams(h.ch, "alice"); len(got) != 1 || got[0] != StreamKindScreenAudio {
		t.Fatalf("PublishedStreams after unpublish=%v", got)
	}

	h.assertStalls(bob, "screen_video-alice")
	audioBefore, screenAudioBefore := bob.count("audio-alice"), bob.count("screen_audio-alice")
	h.waitPackets(bob, "audio-alice", audioBefore+5)
	h.waitPackets(bob, "screen_audio-alice", screenAudioBefore+5)

	// Re-publishing re-attaches the still-live remote track.
	videoBefore := bob.count("screen_video-alice")
	if !h.engine.PublishStream(h.ch, "alice", StreamKindScreenVideo) {
		t.Fatal("PublishStream(screen_video) returned false")
	}
	h.waitPackets(bob, "screen_video-alice", videoBefore+3)
}

func TestPeerRemovalCleansUpAllStreamKinds(t *testing.T) {
	h := newMTHarness(t)
	h.joinScreenSharer()
	bob := h.joinAudioOnly("bob", PeerOptions{ReceiveScreen: true})
	for _, id := range []string{"audio-alice", "screen_video-alice", "screen_audio-alice"} {
		h.waitPackets(bob, id, 3)
	}

	h.engine.RemovePeer(h.ch, "alice")
	if n := h.engine.RoomPeerCount(h.ch); n != 1 {
		t.Fatalf("expected 1 peer after removal, got %d", n)
	}
	for key := range h.peerKeys("bob") {
		if key.SourceUserID == "alice" {
			t.Fatalf("bob still has alice sender %+v", key)
		}
	}
	h.waitFor("alice stream end events", func() bool {
		return h.hasEvent("alice", StreamKindScreenVideo, false) && h.hasEvent("alice", StreamKindScreenAudio, false)
	})
	if got := h.engine.PublishedStreams(h.ch, "alice"); len(got) != 0 {
		t.Fatalf("removed peer still publishes %v", got)
	}
	h.assertStalls(bob, "screen_video-alice")
	h.assertStalls(bob, "audio-alice")
}

func TestServerMutedBlocksAudioAndScreenAudioOnly(t *testing.T) {
	h := newMTHarness(t)
	h.joinScreenSharer()
	bob := h.joinAudioOnly("bob", PeerOptions{ReceiveScreen: true})
	for _, id := range []string{"audio-alice", "screen_video-alice", "screen_audio-alice"} {
		h.waitPackets(bob, id, 3)
	}

	h.engine.SetServerMuted(h.ch, "alice", true)
	h.assertStalls(bob, "audio-alice")
	h.assertStalls(bob, "screen_audio-alice")
	h.waitPackets(bob, "screen_video-alice", bob.count("screen_video-alice")+5)

	h.engine.SetServerMuted(h.ch, "alice", false)
	h.waitPackets(bob, "audio-alice", bob.count("audio-alice")+3)
	h.waitPackets(bob, "screen_audio-alice", bob.count("screen_audio-alice")+3)
}

func TestSetReceiveScreenTogglesScreenTracks(t *testing.T) {
	h := newMTHarness(t)
	h.joinScreenSharer()
	carol := h.joinAudioOnly("carol", PeerOptions{})
	h.waitPackets(carol, "audio-alice", 3)
	if keys := h.peerKeys("carol"); len(keys) != 1 {
		t.Fatalf("legacy carol should only have alice audio, got %v", keys)
	}

	h.engine.SetReceiveScreen(h.ch, "carol", true)
	h.waitPackets(carol, "screen_video-alice", 3)
	h.waitPackets(carol, "screen_audio-alice", 3)

	h.engine.SetReceiveScreen(h.ch, "carol", false)
	keys := h.peerKeys("carol")
	if len(keys) != 1 || !keys[TrackKey{"alice", StreamKindAudio}] {
		t.Fatalf("expected only alice audio after opting out, got %v", keys)
	}
	h.assertStalls(carol, "screen_video-alice")
	h.waitPackets(carol, "audio-alice", carol.count("audio-alice")+3)
}

func TestInPlaceRenegotiationAddsAndRemovesScreenTrack(t *testing.T) {
	h := newMTHarness(t)
	alice := h.joinAudioOnly("alice", PeerOptions{ReceiveScreen: true})
	bob := h.joinAudioOnly("bob", PeerOptions{ReceiveScreen: true})
	h.waitPackets(bob, "audio-alice", 3)
	h.waitPackets(alice, "audio-bob", 3)
	stable := func() bool { return alice.pc.SignalingState() == webrtc.SignalingStateStable }
	h.waitFor("alice stable", stable)
	original := h.engine.getPeer(h.ch, "alice")

	// Alice starts a screen share on her existing PeerConnection.
	sender := h.addTrack(alice, aliceScreenVideo)
	h.offer(alice, PeerOptions{ReceiveScreen: true})
	if h.engine.getPeer(h.ch, "alice") != original || h.engine.RoomPeerCount(h.ch) != 2 {
		t.Fatal("same-PC renegotiation must not replace the peer")
	}
	h.startSending(alice, "screen_video")
	h.waitPackets(bob, "screen_video-alice", 3)
	h.waitFor("screen_video active event", func() bool { return h.hasEvent("alice", StreamKindScreenVideo, true) })

	// Alice stops sharing: removing the track ends the remote stream server-side.
	h.waitFor("alice stable", stable)
	if err := alice.pc.RemoveTrack(sender); err != nil {
		t.Fatalf("remove track: %v", err)
	}
	h.offer(alice, PeerOptions{ReceiveScreen: true})
	h.waitFor("screen_video end event", func() bool { return h.hasEvent("alice", StreamKindScreenVideo, false) })
	h.waitFor("bob screen sender detached", func() bool { return !h.peerKeys("bob")[TrackKey{"alice", StreamKindScreenVideo}] })
	if h.engine.getPeer(h.ch, "alice") != original {
		t.Fatal("peer replaced while stopping the screen share")
	}
	h.waitPackets(bob, "audio-alice", bob.count("audio-alice")+5)
}
