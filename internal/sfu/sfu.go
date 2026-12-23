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
	"github.com/pion/rtp"
	"github.com/pion/webrtc/v4"
)

// Config configures the embedded pure-Go Pion WebRTC audio SFU.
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

// SFU is an embedded pure-Go Opus audio selective forwarding unit powered by Pion WebRTC.
type SFU struct {
	cfg           Config
	api           *webrtc.API
	udpConn       *net.UDPConn
	iceServers    []webrtc.ICEServer
	sendToUser    SendFunc
	broadcastRoom BroadcastRoomFunc

	mu         sync.RWMutex
	rooms      map[string]*sfuRoom
	stopCh     chan struct{}
	closeOnce  sync.Once
	audioExtID atomic.Uint32
}

type sfuRoom struct {
	id           string
	peers        map[string]*sfuPeer
	lastSpeakers string
}

type peerSender struct {
	track  *webrtc.TrackLocalStaticRTP
	sender *webrtc.RTPSender
}

type sfuPeer struct {
	userID    string
	channelID string
	pc        *webrtc.PeerConnection

	mu                 sync.Mutex
	localTracks        map[string]*peerSender // keyed by source userID
	forwardedOnce      map[string]bool        // keyed by dst userID
	writeErrLogged     map[string]bool        // keyed by dst userID
	pendingCandidates  []webrtc.ICECandidateInit
	remoteDescSet      bool
	renegotiatePending bool

	connected       atomic.Bool
	serverMuted     atomic.Bool
	speakingUntilMs atomic.Int64
	closed          atomic.Bool
}

const opusClockRate = 48000

// New creates a new embedded Pion WebRTC audio SFU instance.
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
		for _, r := range s.rooms {
			for _, p := range r.peers {
				toClose = append(toClose, p)
			}
		}
		s.rooms = make(map[string]*sfuRoom)
		s.mu.Unlock()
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

// HandleOffer handles a client's initial (or ICE-restart) SDP offer over WebSocket.
func (s *SFU) HandleOffer(channelID, userID, sdp string) error {
	if channelID == "" || userID == "" || sdp == "" {
		return fmt.Errorf("missing channelId, userId, or sdp")
	}

	s.mu.Lock()
	room := s.rooms[channelID]
	if room == nil {
		room = &sfuRoom{id: channelID, peers: make(map[string]*sfuPeer)}
		s.rooms[channelID] = room
	}
	existing := room.peers[userID]
	s.mu.Unlock()

	if existing != nil && !existing.closed.Load() {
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
		localTracks:    make(map[string]*peerSender),
		forwardedOnce:  make(map[string]bool),
		writeErrLogged: make(map[string]bool),
	}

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
			go s.onPeerConnected(peer)
		case webrtc.PeerConnectionStateFailed, webrtc.PeerConnectionStateClosed:
			if !peer.closed.Load() {
				log.Printf("[sfu] peer %s in %s state=%s, cleaning up", userID, channelID, state)
				s.RemovePeerIfSame(channelID, userID, peer)
			}
		}
	})

	pc.OnTrack(func(remote *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		if remote.Kind() != webrtc.RTPCodecTypeAudio {
			return
		}
		log.Printf("[sfu] track received user=%s room=%s codec=%s", userID, channelID, remote.Codec().MimeType)
		s.fanOutTrack(peer, remote)
	})

	// Register peer in room and attach tracks from already-connected peers.
	s.mu.Lock()
	if room = s.rooms[channelID]; room == nil {
		room = &sfuRoom{id: channelID, peers: make(map[string]*sfuPeer)}
		s.rooms[channelID] = room
	}
	old := room.peers[userID]
	room.peers[userID] = peer
	existingIDs := make([]string, 0, len(room.peers))
	for otherID, other := range room.peers {
		if otherID != userID && !other.closed.Load() {
			existingIDs = append(existingIDs, otherID)
		}
	}
	s.mu.Unlock()

	if old != nil && old != peer {
		old.closed.Store(true)
		_ = old.pc.Close()
	}

	// Answer the initial offer first so the client's transceiver is established,
	// then attach existing peers' tracks and renegotiate.
	if err := s.answerPeer(peer, sdp); err != nil {
		s.RemovePeerIfSame(channelID, userID, peer)
		return err
	}

	if len(existingIDs) > 0 {
		added := false
		for _, otherID := range existingIDs {
			if s.addSenderTrack(peer, otherID) {
				added = true
			}
		}
		if added {
			s.renegotiate(peer)
		}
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
	peer.mu.Unlock()
	log.Printf("[sfu] renegotiate answer applied user=%s room=%s", userID, channelID)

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

// SetServerMuted immediately blocks or resumes RTP packet forwarding for a user.
func (s *SFU) SetServerMuted(channelID, userID string, muted bool) {
	if peer := s.getPeer(channelID, userID); peer != nil {
		peer.serverMuted.Store(muted)
		if muted {
			peer.speakingUntilMs.Store(0)
		}
	}
}

// RemovePeer closes a user's PeerConnection and removes their track from all peers in the room.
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
	if len(room.peers) == 0 {
		delete(s.rooms, channelID)
	}
	s.mu.Unlock()

	peer.closed.Store(true)
	_ = peer.pc.Close()

	for _, other := range others {
		if s.removeSenderTrack(other, userID) {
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

func (s *SFU) flushCandidatesLocked(peer *sfuPeer) {
	for _, c := range peer.pendingCandidates {
		_ = peer.pc.AddICECandidate(c)
	}
	peer.pendingCandidates = nil
}

func (s *SFU) addSenderTrack(dst *sfuPeer, sourceUserID string) bool {
	if dst.closed.Load() {
		return false
	}
	dst.mu.Lock()
	defer dst.mu.Unlock()
	if _, exists := dst.localTracks[sourceUserID]; exists {
		return false
	}
	localTrack, err := webrtc.NewTrackLocalStaticRTP(
		webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeOpus, ClockRate: opusClockRate, Channels: 2},
		"audio-"+sourceUserID,
		sourceUserID, // stream ID == sourceUserID so clients map audio to the exact user
	)
	if err != nil {
		log.Printf("[sfu] create local track failed: %v", err)
		return false
	}
	sender, err := dst.pc.AddTrack(localTrack)
	if err != nil {
		log.Printf("[sfu] add track to %s failed: %v", dst.userID, err)
		return false
	}
	dst.localTracks[sourceUserID] = &peerSender{track: localTrack, sender: sender}

	// Drain RTCP packets to prevent buffer buildup and enable NACK/PLI handling.
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, rErr := sender.Read(buf); rErr != nil {
				return
			}
		}
	}()
	return true
}

func (s *SFU) removeSenderTrack(dst *sfuPeer, sourceUserID string) bool {
	if dst.closed.Load() {
		return false
	}
	dst.mu.Lock()
	defer dst.mu.Unlock()
	ps, ok := dst.localTracks[sourceUserID]
	if !ok {
		return false
	}
	delete(dst.localTracks, sourceUserID)
	_ = dst.pc.RemoveTrack(ps.sender)
	return true
}

func (s *SFU) onPeerConnected(peer *sfuPeer) {
	if peer.closed.Load() {
		return
	}
	s.mu.RLock()
	room := s.rooms[peer.channelID]
	var existingIDs []string
	if room != nil {
		for otherID, other := range room.peers {
			if otherID != peer.userID && !other.closed.Load() {
				existingIDs = append(existingIDs, otherID)
			}
		}
	}
	s.mu.RUnlock()

	added := false
	for _, otherID := range existingIDs {
		if s.addSenderTrack(peer, otherID) {
			added = true
		}
	}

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
	// Ensure all existing peers in the room receive this new track.
	s.mu.RLock()
	room := s.rooms[src.channelID]
	var others []*sfuPeer
	if room != nil {
		for _, p := range room.peers {
			if p.userID != src.userID && !p.closed.Load() {
				others = append(others, p)
			}
		}
	}
	s.mu.RUnlock()

	for _, other := range others {
		if s.addSenderTrack(other, src.userID) {
			s.renegotiate(other)
		}
	}

	type forwardTarget struct {
		userID string
		track  *webrtc.TrackLocalStaticRTP
	}

	for {
		pkt, _, err := remote.ReadRTP()
		if err != nil {
			if err != io.EOF && !src.closed.Load() {
				log.Printf("[sfu] read rtp ended user=%s room=%s: %v", src.userID, src.channelID, err)
			}
			return
		}
		if src.serverMuted.Load() {
			continue
		}

		// Detect active speaker from RFC 6464 audio-level header extension when present.
		if isPacketSpeaking(pkt) {
			src.speakingUntilMs.Store(time.Now().UnixMilli() + 450)
		}

		s.mu.RLock()
		room = s.rooms[src.channelID]
		var targets []forwardTarget
		if room != nil {
			for _, other := range room.peers {
				if other.userID == src.userID || other.closed.Load() {
					continue
				}
				other.mu.Lock()
				if ps := other.localTracks[src.userID]; ps != nil {
					targets = append(targets, forwardTarget{userID: other.userID, track: ps.track})
				}
				other.mu.Unlock()
			}
		}
		s.mu.RUnlock()

		for _, t := range targets {
			cp := *pkt
			if wErr := t.track.WriteRTP(&cp); wErr == nil {
				src.mu.Lock()
				first := !src.forwardedOnce[t.userID]
				if first {
					src.forwardedOnce[t.userID] = true
				}
				src.mu.Unlock()
				if first {
					log.Printf("[sfu] forwarding audio src=%s -> dst=%s room=%s", src.userID, t.userID, src.channelID)
				}
			} else if !errors.Is(wErr, io.ErrClosedPipe) {
				src.mu.Lock()
				firstErr := !src.writeErrLogged[t.userID]
				if firstErr {
					src.writeErrLogged[t.userID] = true
				}
				src.mu.Unlock()
				if firstErr {
					log.Printf("[sfu] write rtp failed src=%s -> dst=%s room=%s: %v", src.userID, t.userID, src.channelID, wErr)
				}
			}
		}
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
