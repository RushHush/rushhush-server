package sfu

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/interceptor"
	"github.com/pion/rtcp"
	"github.com/pion/rtp"
	"github.com/pion/webrtc/v4"
	"github.com/rushhush/rushhush-server/internal/protocol"
)

// Config configures the embedded pure-Go Pion WebRTC SFU.
type Config struct {
	UDPPort     int
	PublicIP    string
	STUNServers []string
}

// ICEServer matches the browser RTCIceServer JSON shape.
type ICEServer struct {
	URLs []string `json:"urls"`
}

// SendFunc sends a signaling event to a specific user's active WebSocket sessions.
type SendFunc func(userID, eventType string, payload any)

// BroadcastRoomFunc broadcasts a signaling event to all members of a voice room.
type BroadcastRoomFunc func(channelID, eventType string, payload any)

// StreamKind identifies a logical media stream (audio | screen_video | screen_audio).
type StreamKind = protocol.StreamKind

// Stream kinds forwarded by the SFU.
const (
	StreamKindAudio       = protocol.StreamKindAudio
	StreamKindScreenVideo = protocol.StreamKindScreenVideo
	StreamKindScreenAudio = protocol.StreamKindScreenAudio
)

// TrackKey identifies one forwarded track: a source user's stream of a given kind.
type TrackKey struct {
	SourceUserID string
	StreamKind   StreamKind
}

// TrackID is the track id subscribers see for this key. The legacy microphone
// track keeps its historical "audio-<userId>" id.
func (k TrackKey) TrackID() string {
	return string(k.StreamKind) + "-" + k.SourceUserID
}

// StreamID is the msid stream id subscribers see for this key. The legacy
// microphone track keeps stream id == source userId (clients map audio to the
// user by stream id); screen_video and screen_audio share "screen-<userId>" so
// they can be played in sync and are never mixed into the user's voice.
func (k TrackKey) StreamID() string {
	if k.StreamKind.IsScreen() {
		return "screen-" + k.SourceUserID
	}
	return k.SourceUserID
}

// InferStreamKind maps an incoming remote track to a StreamKind:
//   - any video track is screen_video (the only video kind supported);
//   - an audio track whose track id or msid stream id contains "screen"
//     (e.g. track "screen_audio", stream "screen-<userId>") is screen_audio;
//   - every other audio track is the legacy microphone stream "audio".
func InferStreamKind(codecType webrtc.RTPCodecType, trackID, streamID string) StreamKind {
	if codecType == webrtc.RTPCodecTypeVideo {
		return StreamKindScreenVideo
	}
	if hasScreenToken(trackID) || hasScreenToken(streamID) {
		return StreamKindScreenAudio
	}
	return StreamKindAudio
}

func hasScreenToken(id string) bool {
	return strings.Contains(strings.ToLower(id), "screen")
}

// PeerOptions tunes a subscriber PeerConnection.
type PeerOptions struct {
	// ReceiveScreen opts the peer into receiving other members' screen_video and
	// screen_audio tracks. Legacy audio-only clients leave it false so the
	// server never adds video or extra audio m-lines to their SDP.
	ReceiveScreen bool
}

// StreamEvent reports a screen stream starting (first RTP received) or ending
// (remote track ended, peer closed/removed). It is never emitted for the
// implicit legacy "audio" stream.
type StreamEvent struct {
	ChannelID  string
	UserID     string
	StreamKind StreamKind
	Active     bool
	Codec      string // negotiated MIME type, e.g. "video/VP8"
}

// StreamHandler receives StreamEvents. It is invoked without any SFU lock held.
type StreamHandler func(StreamEvent)

// SFU is an embedded pure-Go selective forwarding unit powered by Pion WebRTC.
// It forwards the legacy Opus microphone track of every member plus optional
// screen_video / screen_audio tracks, keyed by (sourceUserID, StreamKind).
//
// Lock ordering: SFU.mu is always acquired before sfuPeer.mu, never the reverse.
type SFU struct {
	cfg           Config
	api           *webrtc.API
	udpConn       *net.UDPConn
	iceServers    []webrtc.ICEServer
	sendToUser    SendFunc
	broadcastRoom BroadcastRoomFunc
	streamHandler atomic.Pointer[StreamHandler]

	mu         sync.RWMutex
	rooms      map[string]*sfuRoom
	stopCh     chan struct{}
	closeOnce  sync.Once
	audioExtID atomic.Uint32
}

type sfuRoom struct {
	id             string
	peers          map[string]*sfuPeer
	virtualSources map[string]*VirtualAudioTrack
	lastSpeakers   string
}

// publishedTrack is a screen stream received from a source peer.
type publishedTrack struct {
	key    TrackKey
	src    *sfuPeer
	codec  webrtc.RTPCodecCapability
	ssrc   webrtc.SSRC
	active atomic.Bool // false after media.unpublish or once the remote track ended

	lastKeyframeReqMs atomic.Int64
}

// peerSender is a track the SFU forwards TO a peer.
type peerSender struct {
	key    TrackKey
	track  *webrtc.TrackLocalStaticRTP
	sender *webrtc.RTPSender
	pub    *publishedTrack // nil for the eagerly created legacy audio track
}

type senderSpec struct {
	key   TrackKey
	codec webrtc.RTPCodecCapability
	pub   *publishedTrack
}

type sfuPeer struct {
	userID    string
	channelID string
	pc        *webrtc.PeerConnection

	mu                 sync.Mutex
	localTracks        map[TrackKey]*peerSender       // tracks forwarded to this peer
	published          map[StreamKind]*publishedTrack // screen streams published by this peer
	forwardedOnce      map[string]bool                // keyed by dst userID + "/" + kind
	writeErrLogged     map[string]bool                // keyed by dst userID + "/" + kind
	pendingCandidates  []webrtc.ICECandidateInit
	remoteDescSet      bool
	renegotiatePending bool
	remoteFingerprint  string
	remoteICEUfrag     string

	connected       atomic.Bool
	serverMuted     atomic.Bool
	receiveScreen   atomic.Bool
	speakingUntilMs atomic.Int64
	closed          atomic.Bool
}

const (
	opusClockRate         = 48000
	keyframeMinIntervalMs = 500
)

func opusCapability() webrtc.RTPCodecCapability {
	return webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeOpus, ClockRate: opusClockRate, Channels: 2}
}

func legacyAudioSpec(sourceUserID string) senderSpec {
	return senderSpec{key: TrackKey{SourceUserID: sourceUserID, StreamKind: StreamKindAudio}, codec: opusCapability()}
}

// New creates a new embedded Pion WebRTC SFU instance.
func New(cfg Config, sendToUser SendFunc, broadcastRoom BroadcastRoomFunc) (*SFU, error) {
	me := &webrtc.MediaEngine{}
	if err := me.RegisterCodec(webrtc.RTPCodecParameters{
		RTPCodecCapability: webrtc.RTPCodecCapability{
			MimeType:    webrtc.MimeTypeOpus,
			ClockRate:   opusClockRate,
			Channels:    2,
			SDPFmtpLine: "minptime=10;useinbandfec=1",
		},
		PayloadType: 111,
	}, webrtc.RTPCodecTypeAudio); err != nil {
		return nil, fmt.Errorf("register opus codec: %w", err)
	}
	// Video codecs are only negotiated when a client offers video (screen_video
	// publishers) or opted into receiving screen tracks; audio-only SDP is unchanged.
	videoFeedback := []webrtc.RTCPFeedback{
		{Type: "goog-remb"},
		{Type: "ccm", Parameter: "fir"},
		{Type: "nack"},
		{Type: "nack", Parameter: "pli"},
	}
	for _, codec := range []webrtc.RTPCodecParameters{
		{
			RTPCodecCapability: webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000, RTCPFeedback: videoFeedback},
			PayloadType:        96,
		},
		{
			RTPCodecCapability: webrtc.RTPCodecCapability{
				MimeType:     webrtc.MimeTypeH264,
				ClockRate:    90000,
				SDPFmtpLine:  "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f",
				RTCPFeedback: videoFeedback,
			},
			PayloadType: 102,
		},
	} {
		if err := me.RegisterCodec(codec, webrtc.RTPCodecTypeVideo); err != nil {
			return nil, fmt.Errorf("register %s codec: %w", codec.MimeType, err)
		}
	}
	if err := me.RegisterHeaderExtension(
		webrtc.RTPHeaderExtensionCapability{URI: "urn:ietf:params:rtp-hdrext:ssrc-audio-level"},
		webrtc.RTPCodecTypeAudio,
	); err != nil {
		return nil, fmt.Errorf("register audio-level extension: %w", err)
	}

	ir := &interceptor.Registry{}
	if err := webrtc.RegisterDefaultInterceptors(me, ir); err != nil {
		return nil, fmt.Errorf("register default interceptors: %w", err)
	}

	se := webrtc.SettingEngine{}
	var udpConn *net.UDPConn
	if cfg.UDPPort > 0 {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: cfg.UDPPort})
		if err != nil {
			return nil, fmt.Errorf("bind sfu udp mux port %d: %w", cfg.UDPPort, err)
		}
		udpConn = conn
		se.SetICEUDPMux(webrtc.NewICEUDPMux(nil, conn))
	}
	if cfg.PublicIP != "" {
		se.SetNAT1To1IPs([]string{cfg.PublicIP}, webrtc.ICECandidateTypeHost)
	}

	api := webrtc.NewAPI(
		webrtc.WithMediaEngine(me),
		webrtc.WithInterceptorRegistry(ir),
		webrtc.WithSettingEngine(se),
	)

	var iceServers []webrtc.ICEServer
	if len(cfg.STUNServers) > 0 {
		iceServers = append(iceServers, webrtc.ICEServer{URLs: cfg.STUNServers})
	}

	s := &SFU{
		cfg:           cfg,
		api:           api,
		udpConn:       udpConn,
		iceServers:    iceServers,
		sendToUser:    sendToUser,
		broadcastRoom: broadcastRoom,
		rooms:         make(map[string]*sfuRoom),
		stopCh:        make(chan struct{}),
	}
	go s.speakerLoop()
	return s, nil
}

// SetStreamHandler registers a callback for screen stream start/end events.
// Passing nil removes the handler.
func (s *SFU) SetStreamHandler(fn StreamHandler) {
	if fn == nil {
		s.streamHandler.Store(nil)
		return
	}
	s.streamHandler.Store(&fn)
}

func (s *SFU) emitStream(ev StreamEvent) {
	if h := s.streamHandler.Load(); h != nil {
		(*h)(ev)
	}
}

// ClientICEServers returns STUN/ICE servers to hand to joining clients.
func (s *SFU) ClientICEServers() []ICEServer {
	if len(s.cfg.STUNServers) == 0 {
		return []ICEServer{}
	}
	return []ICEServer{{URLs: append([]string(nil), s.cfg.STUNServers...)}}
}

// Close shuts down all active rooms, PeerConnections, and the UDP mux socket.
func (s *SFU) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.stopCh)
		s.mu.Lock()
		var toClose []*sfuPeer
		var toCloseVirtual []*VirtualAudioTrack
		for _, r := range s.rooms {
			for _, p := range r.peers {
				toClose = append(toClose, p)
			}
			for _, vs := range r.virtualSources {
				toCloseVirtual = append(toCloseVirtual, vs)
			}
		}
		s.rooms = make(map[string]*sfuRoom)
		s.mu.Unlock()
		for _, vs := range toCloseVirtual {
			vs.closed.Store(true)
			vs.speakingUntilMs.Store(0)
		}
		for _, p := range toClose {
			p.closed.Store(true)
			_ = p.pc.Close()
		}
		if s.udpConn != nil {
			err = s.udpConn.Close()
		}
	})
	return err
}

// RoomPeerCount returns the number of active WebRTC peers in a voice room.
func (s *SFU) RoomPeerCount(channelID string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if r := s.rooms[channelID]; r != nil {
		return len(r.peers)
	}
	return 0
}

// HandleOffer handles a legacy audio-only client's SDP offer (no screen tracks
// are ever offered to it). See HandleOfferWithOptions.
func (s *SFU) HandleOffer(channelID, userID, sdp string) error {
	return s.HandleOfferWithOptions(channelID, userID, sdp, PeerOptions{})
}

// HandleOfferWithOptions handles a client's SDP offer over WebSocket.
//
// An offer from a brand-new PeerConnection (or an ICE restart) replaces the
// user's existing peer, exactly like the legacy behaviour. An offer carrying
// the same DTLS fingerprint and ICE ufrag as the current remote description is
// an in-place renegotiation of the existing PeerConnection (e.g. a client
// adding or removing screen-share tracks mid-call) and is answered without
// tearing the session down.
func (s *SFU) HandleOfferWithOptions(channelID, userID, sdp string, opts PeerOptions) error {
	if channelID == "" || userID == "" || sdp == "" {
		return fmt.Errorf("missing channelId, userId, or sdp")
	}

	s.mu.Lock()
	room := s.rooms[channelID]
	if room == nil {
		room = &sfuRoom{id: channelID, peers: make(map[string]*sfuPeer)}
		s.rooms[channelID] = room
	}
	if vs := room.virtualSources[userID]; vs != nil && !vs.closed.Load() {
		s.mu.Unlock()
		return fmt.Errorf("userId %q is reserved by an active virtual audio source", userID)
	}
	existing := room.peers[userID]
	s.mu.Unlock()

	if existing != nil && !existing.closed.Load() {
		if existing.matchesRemoteSession(sdp) {
			return s.handleInPlaceOffer(existing, sdp, opts)
		}
		log.Printf("[sfu] replacing existing peer user=%s room=%s on new offer", userID, channelID)
		s.removePeerInternal(channelID, userID, existing)
	}

	pc, err := s.api.NewPeerConnection(webrtc.Configuration{ICEServers: s.iceServers})
	if err != nil {
		return fmt.Errorf("create peer connection: %w", err)
	}

	peer := &sfuPeer{
		userID:         userID,
		channelID:      channelID,
		pc:             pc,
		localTracks:    make(map[TrackKey]*peerSender),
		published:      make(map[StreamKind]*publishedTrack),
		forwardedOnce:  make(map[string]bool),
		writeErrLogged: make(map[string]bool),
	}
	peer.receiveScreen.Store(opts.ReceiveScreen)

	pc.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil || peer.closed.Load() {
			return
		}
		s.sendToUser(userID, "sfu.candidate", map[string]any{
			"channelId": channelID,
			"candidate": c.ToJSON(),
		})
	})

	pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		log.Printf("[sfu] peer=%s room=%s state=%s", userID, channelID, state)
		switch state {
		case webrtc.PeerConnectionStateConnected:
			peer.connected.Store(true)
			// Never renegotiate synchronously inside a Pion callback.
			go s.onPeerConnected(peer)
		case webrtc.PeerConnectionStateFailed, webrtc.PeerConnectionStateClosed:
			if !peer.closed.Load() {
				log.Printf("[sfu] peer %s in %s state=%s, cleaning up", userID, channelID, state)
				go s.RemovePeerIfSame(channelID, userID, peer)
			}
		}
	})

	pc.OnTrack(func(remote *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		log.Printf("[sfu] track received user=%s room=%s kind=%s codec=%s id=%s stream=%s",
			userID, channelID, remote.Kind(), remote.Codec().MimeType, remote.ID(), remote.StreamID())
		s.fanOutTrack(peer, remote)
	})

	// Register peer in room.
	s.mu.Lock()
	if room = s.rooms[channelID]; room == nil {
		room = &sfuRoom{id: channelID, peers: make(map[string]*sfuPeer)}
		s.rooms[channelID] = room
	}
	old := room.peers[userID]
	room.peers[userID] = peer
	s.mu.Unlock()

	if old != nil && old != peer {
		old.closed.Store(true)
		_ = old.pc.Close()
	}

	// Answer the initial offer first so the client's transceiver is established,
	// then attach existing peers' tracks and renegotiate (deferred until connected).
	if err := s.answerPeer(peer, sdp); err != nil {
		s.RemovePeerIfSame(channelID, userID, peer)
		return err
	}

	if s.addSenderTracks(peer, s.collectSpecs(peer, true)) {
		s.renegotiate(peer)
	}
	return nil
}

func (s *SFU) answerPeer(peer *sfuPeer, sdp string) error {
	peer.mu.Lock()
	defer peer.mu.Unlock()

	if err := peer.pc.SetRemoteDescription(webrtc.SessionDescription{
		Type: webrtc.SDPTypeOffer,
		SDP:  sdp,
	}); err != nil {
		return fmt.Errorf("set remote offer: %w", err)
	}
	peer.remoteDescSet = true
	peer.remoteFingerprint, peer.remoteICEUfrag = sdpSessionIdentity(sdp)
	s.flushCandidatesLocked(peer)

	answer, err := peer.pc.CreateAnswer(nil)
	if err != nil {
		return fmt.Errorf("create answer: %w", err)
	}
	if err := peer.pc.SetLocalDescription(answer); err != nil {
		return fmt.Errorf("set local answer: %w", err)
	}
	s.sendToUser(peer.userID, "sfu.answer", map[string]any{
		"channelId": peer.channelID,
		"sdp":       answer.SDP,
	})
	return nil
}

// handleInPlaceOffer applies a client-initiated renegotiation on an existing
// PeerConnection. On glare the server is the polite peer: it rolls back its own
// pending offer, answers the client, and re-offers afterwards.
func (s *SFU) handleInPlaceOffer(peer *sfuPeer, sdp string, opts PeerOptions) error {
	peer.mu.Lock()
	if peer.pc.SignalingState() == webrtc.SignalingStateHaveLocalOffer {
		if err := peer.pc.SetLocalDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeRollback}); err != nil {
			peer.mu.Unlock()
			return fmt.Errorf("rollback local offer: %w", err)
		}
		peer.renegotiatePending = true
	}
	if err := peer.pc.SetRemoteDescription(webrtc.SessionDescription{
		Type: webrtc.SDPTypeOffer,
		SDP:  sdp,
	}); err != nil {
		peer.mu.Unlock()
		return fmt.Errorf("set remote renegotiation offer: %w", err)
	}
	s.flushCandidatesLocked(peer)
	answer, err := peer.pc.CreateAnswer(nil)
	if err != nil {
		peer.mu.Unlock()
		return fmt.Errorf("create renegotiation answer: %w", err)
	}
	if err := peer.pc.SetLocalDescription(answer); err != nil {
		peer.mu.Unlock()
		return fmt.Errorf("set local renegotiation answer: %w", err)
	}
	needReneg := peer.renegotiatePending
	peer.renegotiatePending = false
	peer.mu.Unlock()

	log.Printf("[sfu] in-place renegotiation answered user=%s room=%s", peer.userID, peer.channelID)
	s.sendToUser(peer.userID, "sfu.answer", map[string]any{
		"channelId": peer.channelID,
		"sdp":       answer.SDP,
	})

	if s.setReceiveScreen(peer, opts.ReceiveScreen) {
		needReneg = true
	}
	if needReneg {
		s.renegotiate(peer)
	}
	return nil
}

func (p *sfuPeer) matchesRemoteSession(sdp string) bool {
	fp, ufrag := sdpSessionIdentity(sdp)
	if fp == "" || ufrag == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.remoteDescSet && fp == p.remoteFingerprint && ufrag == p.remoteICEUfrag
}

// sdpSessionIdentity extracts the first DTLS fingerprint and ICE ufrag of an
// SDP. A renegotiation from the same PeerConnection (without ICE restart)
// keeps both; a new PeerConnection always has a new certificate.
func sdpSessionIdentity(sdp string) (fingerprint, ufrag string) {
	for _, line := range strings.Split(sdp, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case fingerprint == "" && strings.HasPrefix(line, "a=fingerprint:"):
			fingerprint = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "a=fingerprint:")))
		case ufrag == "" && strings.HasPrefix(line, "a=ice-ufrag:"):
			ufrag = strings.TrimSpace(strings.TrimPrefix(line, "a=ice-ufrag:"))
		}
		if fingerprint != "" && ufrag != "" {
			break
		}
	}
	return fingerprint, ufrag
}

// HandleAnswer applies a client's SDP answer in response to a server renegotiation offer.
func (s *SFU) HandleAnswer(channelID, userID, sdp string) error {
	peer := s.getPeer(channelID, userID)
	if peer == nil || peer.closed.Load() {
		return nil
	}
	peer.mu.Lock()
	if err := peer.pc.SetRemoteDescription(webrtc.SessionDescription{
		Type: webrtc.SDPTypeAnswer,
		SDP:  sdp,
	}); err != nil {
		peer.mu.Unlock()
		return fmt.Errorf("set remote answer: %w", err)
	}
	peer.remoteDescSet = true
	s.flushCandidatesLocked(peer)
	needReneg := peer.renegotiatePending
	peer.renegotiatePending = false
	var videoPubs []*publishedTrack
	for _, ps := range peer.localTracks {
		if ps.pub != nil && ps.key.StreamKind == StreamKindScreenVideo {
			videoPubs = append(videoPubs, ps.pub)
		}
	}
	peer.mu.Unlock()
	log.Printf("[sfu] renegotiate answer applied user=%s room=%s", userID, channelID)

	// A subscriber that just (re)negotiated screen video needs a fresh keyframe.
	for _, pub := range videoPubs {
		s.requestKeyframe(pub)
	}
	if needReneg {
		s.renegotiate(peer)
	}
	return nil
}

// HandleCandidate adds (or queues) a trickle ICE candidate from a client.
func (s *SFU) HandleCandidate(channelID, userID string, cand webrtc.ICECandidateInit) error {
	peer := s.getPeer(channelID, userID)
	if peer == nil || peer.closed.Load() {
		return nil
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if !peer.remoteDescSet {
		peer.pendingCandidates = append(peer.pendingCandidates, cand)
		return nil
	}
	if err := peer.pc.AddICECandidate(cand); err != nil {
		return err
	}
	return nil
}

// SetServerMuted immediately blocks or resumes RTP forwarding of a user's
// audio-bearing streams: the microphone "audio" stream AND "screen_audio" (so a
// server-muted member cannot bypass moderation through screen-share audio).
// "screen_video" is not affected.
func (s *SFU) SetServerMuted(channelID, userID string, muted bool) {
	s.mu.RLock()
	room := s.rooms[channelID]
	var peer *sfuPeer
	var vs *VirtualAudioTrack
	if room != nil {
		peer = room.peers[userID]
		vs = room.virtualSources[userID]
	}
	s.mu.RUnlock()
	if peer != nil {
		peer.serverMuted.Store(muted)
		if muted {
			peer.speakingUntilMs.Store(0)
		}
		return
	}
	if vs != nil {
		vs.serverMuted.Store(muted)
		if muted {
			vs.speakingUntilMs.Store(0)
		}
	}
}

// SetReceiveScreen toggles whether a peer receives other members' screen
// tracks (e.g. after a session.capabilities_update), renegotiating if needed.
func (s *SFU) SetReceiveScreen(channelID, userID string, enabled bool) {
	peer := s.getPeer(channelID, userID)
	if peer == nil || peer.closed.Load() {
		return
	}
	if s.setReceiveScreen(peer, enabled) {
		s.renegotiate(peer)
	}
}

// setReceiveScreen returns true when the peer's sender set changed.
func (s *SFU) setReceiveScreen(peer *sfuPeer, enabled bool) bool {
	if peer.receiveScreen.Swap(enabled) == enabled {
		return false
	}
	if enabled {
		return s.addSenderTracks(peer, s.collectSpecs(peer, false))
	}
	return s.removeSendersWhere(peer, func(ps *peerSender) bool { return ps.key.StreamKind.IsScreen() })
}

// PublishStream (re)activates forwarding of a user's screen stream after
// media.publish. It reports whether the SFU currently receives a live track of
// that kind from the user. Forwarding normally starts automatically as soon as
// the track's RTP arrives; this only matters after a prior UnpublishStream.
func (s *SFU) PublishStream(channelID, userID string, kind StreamKind) bool {
	if !kind.IsScreen() {
		return false
	}
	src := s.getPeer(channelID, userID)
	if src == nil || src.closed.Load() {
		return false
	}
	src.mu.Lock()
	pub := src.published[kind]
	src.mu.Unlock()
	if pub == nil {
		return false
	}
	if !pub.active.Swap(true) {
		spec := senderSpec{key: pub.key, codec: pub.codec, pub: pub}
		for _, other := range s.otherPeers(src) {
			if s.addSenderTrack(other, spec) {
				s.renegotiate(other)
			}
		}
	}
	return true
}

// UnpublishStream stops forwarding one screen stream of a user to every
// subscriber (media.unpublish) and removes the forwarded tracks, while the
// user's other streams keep flowing. It reports whether anything changed.
func (s *SFU) UnpublishStream(channelID, userID string, kind StreamKind) bool {
	if !kind.IsScreen() {
		return false
	}
	src := s.getPeer(channelID, userID)
	if src == nil {
		return false
	}
	src.mu.Lock()
	pub := src.published[kind]
	src.mu.Unlock()
	if pub == nil || !pub.active.Swap(false) {
		return false
	}
	s.detachPublished(src, pub)
	return true
}

// PublishedStreams returns the screen stream kinds currently forwarded for a user.
func (s *SFU) PublishedStreams(channelID, userID string) []StreamKind {
	peer := s.getPeer(channelID, userID)
	if peer == nil || peer.closed.Load() {
		return nil
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	var kinds []StreamKind
	for kind, pub := range peer.published {
		if pub.active.Load() {
			kinds = append(kinds, kind)
		}
	}
	sort.Slice(kinds, func(i, j int) bool { return kinds[i] < kinds[j] })
	return kinds
}

// RemovePeer closes a user's PeerConnection and removes all of their tracks from all peers in the room.
func (s *SFU) RemovePeer(channelID, userID string) {
	s.removePeerInternal(channelID, userID, nil)
}

// RemovePeerIfSame removes a peer only if it is still the active entry for (channelID, userID).
func (s *SFU) RemovePeerIfSame(channelID, userID string, target *sfuPeer) {
	s.removePeerInternal(channelID, userID, target)
}

func (s *SFU) removePeerInternal(channelID, userID string, target *sfuPeer) {
	s.mu.Lock()
	room := s.rooms[channelID]
	if room == nil {
		s.mu.Unlock()
		return
	}
	peer := room.peers[userID]
	if peer == nil || (target != nil && peer != target) {
		s.mu.Unlock()
		return
	}
	delete(room.peers, userID)
	others := make([]*sfuPeer, 0, len(room.peers))
	for _, p := range room.peers {
		others = append(others, p)
	}
	if len(room.peers) == 0 && len(room.virtualSources) == 0 {
		delete(s.rooms, channelID)
	}
	s.mu.Unlock()

	peer.closed.Store(true)
	_ = peer.pc.Close()

	for _, other := range others {
		if s.removeSendersWhere(other, func(ps *peerSender) bool { return ps.key.SourceUserID == userID }) {
			s.renegotiate(other)
		}
	}
}

func (s *SFU) getPeer(channelID, userID string) *sfuPeer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if r := s.rooms[channelID]; r != nil {
		return r.peers[userID]
	}
	return nil
}

// otherPeers returns the live peers in src's room other than src's user.
func (s *SFU) otherPeers(src *sfuPeer) []*sfuPeer {
	s.mu.RLock()
	defer s.mu.RUnlock()
	room := s.rooms[src.channelID]
	if room == nil {
		return nil
	}
	out := make([]*sfuPeer, 0, len(room.peers))
	for _, p := range room.peers {
		if p.userID != src.userID && !p.closed.Load() {
			out = append(out, p)
		}
	}
	return out
}

// collectSpecs lists the tracks dst should receive from the other room members:
// the legacy audio track of every member (when includeAudio) plus their active
// screen streams (when dst opted into screen reception).
func (s *SFU) collectSpecs(dst *sfuPeer, includeAudio bool) []senderSpec {
	wantScreen := dst.receiveScreen.Load()
	s.mu.RLock()
	defer s.mu.RUnlock()
	room := s.rooms[dst.channelID]
	if room == nil {
		return nil
	}
	var specs []senderSpec
	for otherID, other := range room.peers {
		if otherID == dst.userID || other.closed.Load() {
			continue
		}
		if includeAudio {
			specs = append(specs, legacyAudioSpec(otherID))
		}
		if wantScreen {
			other.mu.Lock()
			for _, pub := range other.published {
				if pub.active.Load() {
					specs = append(specs, senderSpec{key: pub.key, codec: pub.codec, pub: pub})
				}
			}
			other.mu.Unlock()
		}
	}
	if includeAudio {
		for srcID, vs := range room.virtualSources {
			if srcID == dst.userID || vs.closed.Load() {
				continue
			}
			specs = append(specs, legacyAudioSpec(srcID))
		}
	}
	return specs
}

func (s *SFU) flushCandidatesLocked(peer *sfuPeer) {
	for _, c := range peer.pendingCandidates {
		_ = peer.pc.AddICECandidate(c)
	}
	peer.pendingCandidates = nil
}

func (s *SFU) addSenderTracks(dst *sfuPeer, specs []senderSpec) bool {
	added := false
	for _, spec := range specs {
		if s.addSenderTrack(dst, spec) {
			added = true
		}
	}
	return added
}

func (s *SFU) addSenderTrack(dst *sfuPeer, spec senderSpec) bool {
	if dst.closed.Load() {
		return false
	}
	if spec.key.StreamKind.IsScreen() {
		if !dst.receiveScreen.Load() || spec.pub == nil || !spec.pub.active.Load() || spec.pub.src.closed.Load() {
			return false
		}
	}
	dst.mu.Lock()
	defer dst.mu.Unlock()
	if _, exists := dst.localTracks[spec.key]; exists {
		return false
	}
	localTrack, err := webrtc.NewTrackLocalStaticRTP(spec.codec, spec.key.TrackID(), spec.key.StreamID())
	if err != nil {
		log.Printf("[sfu] create local track failed: %v", err)
		return false
	}
	sender, err := dst.pc.AddTrack(localTrack)
	if err != nil {
		log.Printf("[sfu] add track %s to %s failed: %v", spec.key.TrackID(), dst.userID, err)
		return false
	}
	ps := &peerSender{key: spec.key, track: localTrack, sender: sender, pub: spec.pub}
	dst.localTracks[spec.key] = ps
	go s.readSenderRTCP(ps)
	return true
}

// readSenderRTCP drains RTCP from a forwarded track (preventing buffer buildup
// and feeding NACK handling) and relays keyframe requests for screen video
// back to the publisher.
func (s *SFU) readSenderRTCP(ps *peerSender) {
	buf := make([]byte, 1500)
	relayKeyframes := ps.pub != nil && ps.key.StreamKind == StreamKindScreenVideo
	for {
		n, _, err := ps.sender.Read(buf)
		if err != nil {
			return
		}
		if !relayKeyframes {
			continue
		}
		pkts, err := rtcp.Unmarshal(buf[:n])
		if err != nil {
			continue
		}
		for _, pkt := range pkts {
			switch pkt.(type) {
			case *rtcp.PictureLossIndication, *rtcp.FullIntraRequest:
				s.requestKeyframe(ps.pub)
			}
		}
	}
}

// requestKeyframe asks a screen-video publisher for a keyframe (rate limited).
func (s *SFU) requestKeyframe(pub *publishedTrack) {
	if pub == nil || pub.src.closed.Load() || !pub.active.Load() {
		return
	}
	now := time.Now().UnixMilli()
	last := pub.lastKeyframeReqMs.Load()
	if now-last < keyframeMinIntervalMs || !pub.lastKeyframeReqMs.CompareAndSwap(last, now) {
		return
	}
	_ = pub.src.pc.WriteRTCP([]rtcp.Packet{&rtcp.PictureLossIndication{MediaSSRC: uint32(pub.ssrc)}})
}

// removeSendersWhere removes every forwarded track of dst matching pred.
func (s *SFU) removeSendersWhere(dst *sfuPeer, pred func(*peerSender) bool) bool {
	if dst.closed.Load() {
		return false
	}
	dst.mu.Lock()
	defer dst.mu.Unlock()
	removed := false
	for key, ps := range dst.localTracks {
		if !pred(ps) {
			continue
		}
		delete(dst.localTracks, key)
		_ = dst.pc.RemoveTrack(ps.sender)
		removed = true
	}
	return removed
}

// detachPublished removes the forwarded tracks fed by pub from every subscriber.
func (s *SFU) detachPublished(src *sfuPeer, pub *publishedTrack) {
	for _, other := range s.otherPeers(src) {
		if s.removeSendersWhere(other, func(ps *peerSender) bool { return ps.pub == pub }) {
			s.renegotiate(other)
		}
	}
}

// endPublishedTrack cleans up after a screen track's RTP loop ended.
func (s *SFU) endPublishedTrack(src *sfuPeer, pub *publishedTrack) {
	pub.active.Store(false)
	src.mu.Lock()
	current := src.published[pub.key.StreamKind] == pub
	if current {
		delete(src.published, pub.key.StreamKind)
	}
	src.mu.Unlock()

	s.detachPublished(src, pub)
	if !current {
		return // superseded by a newer track of the same kind
	}
	// If the user already reconnected with a new PeerConnection that publishes
	// the same kind again, this stale end must not clobber the new stream state.
	if cur := s.getPeer(src.channelID, src.userID); cur != nil && cur != src {
		cur.mu.Lock()
		_, republished := cur.published[pub.key.StreamKind]
		cur.mu.Unlock()
		if republished {
			return
		}
	}
	log.Printf("[sfu] stream ended user=%s room=%s kind=%s", src.userID, src.channelID, pub.key.StreamKind)
	s.emitStream(StreamEvent{
		ChannelID:  src.channelID,
		UserID:     src.userID,
		StreamKind: pub.key.StreamKind,
		Active:     false,
		Codec:      pub.codec.MimeType,
	})
}

func (s *SFU) onPeerConnected(peer *sfuPeer) {
	if peer.closed.Load() {
		return
	}
	added := s.addSenderTracks(peer, s.collectSpecs(peer, true))

	peer.mu.Lock()
	pending := peer.renegotiatePending
	if added || pending {
		peer.renegotiatePending = false
	}
	peer.mu.Unlock()

	if added || pending {
		s.renegotiate(peer)
	}
}

// renegotiate sends a server offer to peer, or marks it pending until the peer
// is connected and its signaling state is stable. It must never be invoked
// synchronously from inside a Pion callback.
func (s *SFU) renegotiate(peer *sfuPeer) {
	if peer.closed.Load() {
		return
	}
	peer.mu.Lock()
	if !peer.connected.Load() || peer.pc.SignalingState() != webrtc.SignalingStateStable {
		peer.renegotiatePending = true
		peer.mu.Unlock()
		return
	}
	trackCount := len(peer.localTracks)
	offer, err := peer.pc.CreateOffer(nil)
	if err != nil {
		peer.mu.Unlock()
		log.Printf("[sfu] create renegotiation offer failed for %s: %v", peer.userID, err)
		return
	}
	if err := peer.pc.SetLocalDescription(offer); err != nil {
		peer.mu.Unlock()
		log.Printf("[sfu] set local offer failed for %s: %v", peer.userID, err)
		return
	}
	peer.mu.Unlock()

	log.Printf("[sfu] renegotiate offer sent user=%s room=%s tracks=%d", peer.userID, peer.channelID, trackCount)
	s.sendToUser(peer.userID, "sfu.offer", map[string]any{
		"channelId": peer.channelID,
		"sdp":       offer.SDP,
	})
}

func (s *SFU) fanOutTrack(src *sfuPeer, remote *webrtc.TrackRemote) {
	kind := InferStreamKind(remote.Kind(), remote.ID(), remote.StreamID())
	key := TrackKey{SourceUserID: src.userID, StreamKind: kind}
	codecName := remote.Codec().MimeType

	spec := legacyAudioSpec(src.userID)
	var pub *publishedTrack
	if kind.IsScreen() {
		c := remote.Codec().RTPCodecCapability
		pub = &publishedTrack{
			key: key,
			src: src,
			codec: webrtc.RTPCodecCapability{
				MimeType:    c.MimeType,
				ClockRate:   c.ClockRate,
				Channels:    c.Channels,
				SDPFmtpLine: c.SDPFmtpLine,
			},
			ssrc: remote.SSRC(),
		}
		pub.active.Store(true)
		src.mu.Lock()
		prev := src.published[kind]
		src.published[kind] = pub
		src.mu.Unlock()
		if prev != nil {
			prev.active.Store(false)
			s.detachPublished(src, prev)
		}
		spec = senderSpec{key: key, codec: pub.codec, pub: pub}
		defer s.endPublishedTrack(src, pub)
		if !src.closed.Load() {
			s.emitStream(StreamEvent{
				ChannelID:  src.channelID,
				UserID:     src.userID,
				StreamKind: kind,
				Active:     true,
				Codec:      codecName,
			})
		}
	}

	// Ensure all existing peers in the room receive this track.
	for _, other := range s.otherPeers(src) {
		if s.addSenderTrack(other, spec) {
			s.renegotiate(other)
		}
	}
	if pub != nil && kind == StreamKindScreenVideo {
		s.requestKeyframe(pub)
	}

	type forwardTarget struct {
		userID string
		track  *webrtc.TrackLocalStaticRTP
	}

	for {
		pkt, _, err := remote.ReadRTP()
		if err != nil {
			if err != io.EOF && !src.closed.Load() {
				log.Printf("[sfu] read rtp ended user=%s room=%s kind=%s: %v", src.userID, src.channelID, kind, err)
			}
			return
		}
		if kind.IsAudio() && src.serverMuted.Load() {
			continue
		}
		if pub != nil {
			if !pub.active.Load() {
				continue
			}
			// Header-extension IDs are negotiated per PeerConnection; forwarding the
			// publisher's IDs could be misread by subscribers. Screen passthrough
			// does not need them (legacy audio forwarding is left untouched).
			stripHeaderExtensions(pkt)
		}

		// Detect active speaker from RFC 6464 audio-level header extension when present.
		if kind == StreamKindAudio && isPacketSpeaking(pkt) {
			src.speakingUntilMs.Store(time.Now().UnixMilli() + 450)
		}

		s.mu.RLock()
		room := s.rooms[src.channelID]
		var targets []forwardTarget
		if room != nil {
			for _, other := range room.peers {
				if other.userID == src.userID || other.closed.Load() {
					continue
				}
				other.mu.Lock()
				if ps := other.localTracks[key]; ps != nil && ps.pub == pub {
					targets = append(targets, forwardTarget{userID: other.userID, track: ps.track})
				}
				other.mu.Unlock()
			}
		}
		s.mu.RUnlock()

		for _, t := range targets {
			cp := *pkt
			logKey := t.userID + "/" + string(kind)
			if wErr := t.track.WriteRTP(&cp); wErr == nil {
				src.mu.Lock()
				first := !src.forwardedOnce[logKey]
				if first {
					src.forwardedOnce[logKey] = true
				}
				src.mu.Unlock()
				if first {
					log.Printf("[sfu] forwarding %s src=%s -> dst=%s room=%s", kind, src.userID, t.userID, src.channelID)
				}
			} else if !errors.Is(wErr, io.ErrClosedPipe) {
				src.mu.Lock()
				firstErr := !src.writeErrLogged[logKey]
				if firstErr {
					src.writeErrLogged[logKey] = true
				}
				src.mu.Unlock()
				if firstErr {
					log.Printf("[sfu] write rtp failed %s src=%s -> dst=%s room=%s: %v", kind, src.userID, t.userID, src.channelID, wErr)
				}
			}
		}
	}
}

func stripHeaderExtensions(pkt *rtp.Packet) {
	if pkt.Header.Extension || len(pkt.Header.Extensions) > 0 {
		pkt.Header.Extension = false
		pkt.Header.Extensions = nil
		pkt.Header.ExtensionProfile = 0
	}
}

func isPacketSpeaking(pkt *rtp.Packet) bool {
	for _, id := range pkt.GetExtensionIDs() {
		raw := pkt.GetExtension(id)
		if len(raw) == 1 {
			var ext rtp.AudioLevelExtension
			if err := ext.Unmarshal(raw); err == nil {
				// RFC 6464: 0 is loudest (0 dBov), 127 is silent. Voice threshold ~55 dBov.
				return ext.Level < 55
			}
		}
	}
	return len(pkt.Payload) > 3 // ignore Opus DTX silence frames
}

func (s *SFU) speakerLoop() {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			now := time.Now().UnixMilli()
			type update struct {
				channelID  string
				speakerIDs []string
			}
			var updates []update

			s.mu.Lock()
			for chID, room := range s.rooms {
				var ids []string
				for uid, p := range room.peers {
					if !p.serverMuted.Load() && p.speakingUntilMs.Load() > now {
						ids = append(ids, uid)
					}
				}
				for uid, vs := range room.virtualSources {
					if !vs.closed.Load() && !vs.serverMuted.Load() && vs.speakingUntilMs.Load() > now {
						ids = append(ids, uid)
					}
				}
				sort.Strings(ids)
				sig := strings.Join(ids, ",")
				if sig != room.lastSpeakers {
					room.lastSpeakers = sig
					if ids == nil {
						ids = []string{}
					}
					updates = append(updates, update{channelID: chID, speakerIDs: ids})
				}
			}
			s.mu.Unlock()

			for _, u := range updates {
				s.broadcastRoom(u.channelID, "sfu.speakers", map[string]any{
					"channelId":  u.channelID,
					"speakerIds": u.speakerIDs,
				})
			}
		}
	}
}
