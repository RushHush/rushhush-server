package sfu

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/rtp"
	"github.com/pion/webrtc/v4"
)

const (
	// DefaultOpusSampleStep is 20ms at 48 kHz (960 samples).
	DefaultOpusSampleStep uint32 = 960
	// MaxVirtualAudioPayloadBytes bounds individual Opus payloads injected into a virtual track.
	MaxVirtualAudioPayloadBytes = 1480
	// opusPayloadType matches the payload type registered in SFU.New.
	opusPayloadType uint8 = 111
)

var (
	// ErrVirtualSourceExists is returned when a virtual audio source is already registered
	// for the given (channelID, sourceUserID) pair.
	ErrVirtualSourceExists = errors.New("sfu: virtual audio source already exists")
	// ErrVirtualSourceClosed is returned when writing to a closed or unregistered virtual source.
	ErrVirtualSourceClosed = errors.New("sfu: virtual audio source is closed")
	// ErrInvalidOpusPacket is returned for nil, malformed, or oversized RTP/Opus inputs.
	ErrInvalidOpusPacket = errors.New("sfu: invalid opus packet")
)

// VirtualAudioTrack represents a server-side virtual member audio track (for example
// a sidecar music bot with sourceUserID "bot:music") fanned out through the SFU using
// the exact same TrackKey{SourceUserID, StreamKindAudio} contract as a normal member.
type VirtualAudioTrack struct {
	sfu       *SFU
	channelID string
	key       TrackKey

	closed          atomic.Bool
	serverMuted     atomic.Bool
	speakingUntilMs atomic.Int64

	sampleMu sync.Mutex
	ssrc     uint32
	seq      uint16
	ts       uint32

	logMu          sync.Mutex
	forwardedOnce  map[string]bool
	writeErrLogged map[string]bool
}

// ChannelID returns the voice channel this virtual source is attached to.
func (v *VirtualAudioTrack) ChannelID() string { return v.channelID }

// SourceUserID returns the virtual member ID (e.g. "bot:music").
func (v *VirtualAudioTrack) SourceUserID() string { return v.key.SourceUserID }

// Key returns the forwarded TrackKey used by SFU subscribers.
func (v *VirtualAudioTrack) Key() TrackKey { return v.key }

// Closed reports whether this virtual source has been unregistered or closed.
func (v *VirtualAudioTrack) Closed() bool { return v.closed.Load() }

// Close unregisters this virtual source from its SFU room. It is idempotent.
func (v *VirtualAudioTrack) Close() {
	if v == nil || v.sfu == nil {
		return
	}
	v.sfu.unregisterVirtualAudioSourceIfSame(v.channelID, v.key.SourceUserID, v)
}

// WriteOpusRTP fans out a 48 kHz Opus RTP packet to all peers subscribed to this virtual track.
// The caller's packet struct is never mutated, and any RTP header extensions are stripped before
// forwarding because extension IDs are negotiated per PeerConnection.
func (v *VirtualAudioTrack) WriteOpusRTP(pkt *rtp.Packet) error {
	if v == nil || v.closed.Load() {
		return ErrVirtualSourceClosed
	}
	if pkt == nil || len(pkt.Payload) == 0 || len(pkt.Payload) > MaxVirtualAudioPayloadBytes {
		return ErrInvalidOpusPacket
	}
	if v.serverMuted.Load() {
		return nil
	}

	cp := *pkt
	if cp.Header.Version == 0 {
		cp.Header.Version = 2
	}
	if cp.Header.Version != 2 {
		return ErrInvalidOpusPacket
	}
	if cp.Header.PayloadType == 0 {
		cp.Header.PayloadType = opusPayloadType
	}
	if cp.Header.SSRC == 0 {
		cp.Header.SSRC = v.ssrc
	}
	stripHeaderExtensions(&cp)

	if isPacketSpeaking(&cp) {
		v.speakingUntilMs.Store(time.Now().UnixMilli() + 450)
	}

	type forwardTarget struct {
		userID string
		track  *webrtc.TrackLocalStaticRTP
	}

	v.sfu.mu.RLock()
	room := v.sfu.rooms[v.channelID]
	var targets []forwardTarget
	if room != nil {
		for _, other := range room.peers {
			if other.userID == v.key.SourceUserID || other.closed.Load() {
				continue
			}
			other.mu.Lock()
			if ps := other.localTracks[v.key]; ps != nil && ps.pub == nil {
				targets = append(targets, forwardTarget{userID: other.userID, track: ps.track})
			}
			other.mu.Unlock()
		}
	}
	v.sfu.mu.RUnlock()

	for _, t := range targets {
		perPeer := cp
		if wErr := t.track.WriteRTP(&perPeer); wErr == nil {
			v.logMu.Lock()
			first := !v.forwardedOnce[t.userID]
			if first {
				v.forwardedOnce[t.userID] = true
			}
			v.logMu.Unlock()
			if first {
				log.Printf("[sfu] forwarding virtual %s src=%s -> dst=%s room=%s",
					v.key.StreamKind, v.key.SourceUserID, t.userID, v.channelID)
			}
		} else if !errors.Is(wErr, io.ErrClosedPipe) {
			v.logMu.Lock()
			firstErr := !v.writeErrLogged[t.userID]
			if firstErr {
				v.writeErrLogged[t.userID] = true
			}
			v.logMu.Unlock()
			if firstErr {
				log.Printf("[sfu] write virtual rtp failed %s src=%s -> dst=%s room=%s: %v",
					v.key.StreamKind, v.key.SourceUserID, t.userID, v.channelID, wErr)
			}
		}
	}
	return nil
}

// WriteOpusSample wraps a raw Opus frame in an RFC 3550 RTP packet with monotonic
// sequence number and timestamp progression, then forwards it via WriteOpusRTP.
// If timestampStep is 0, DefaultOpusSampleStep (960 samples = 20ms at 48 kHz) is used.
func (v *VirtualAudioTrack) WriteOpusSample(payload []byte, timestampStep uint32) error {
	if v == nil || v.closed.Load() {
		return ErrVirtualSourceClosed
	}
	if len(payload) == 0 || len(payload) > MaxVirtualAudioPayloadBytes {
		return ErrInvalidOpusPacket
	}
	if timestampStep == 0 {
		timestampStep = DefaultOpusSampleStep
	}

	v.sampleMu.Lock()
	seq := v.seq
	ts := v.ts
	ssrc := v.ssrc
	v.seq++
	v.ts += timestampStep
	v.sampleMu.Unlock()

	pkt := &rtp.Packet{
		Header: rtp.Header{
			Version:        2,
			PayloadType:    opusPayloadType,
			SequenceNumber: seq,
			Timestamp:      ts,
			SSRC:           ssrc,
		},
		Payload: payload,
	}
	return v.WriteOpusRTP(pkt)
}

// RegisterVirtualAudioSource registers a virtual audio source (e.g. a server sidecar music bot)
// in channelID under sourceUserID using the standard TrackKey{sourceUserID, StreamKindAudio}.
// Existing peers in the room receive a renegotiation offer to subscribe to the new audio track,
// and peers joining later pick it up automatically via collectSpecs.
func (s *SFU) RegisterVirtualAudioSource(channelID, sourceUserID string) (*VirtualAudioTrack, error) {
	if channelID == "" || sourceUserID == "" {
		return nil, fmt.Errorf("sfu: channelID and sourceUserID are required")
	}

	ssrc := randomNonZeroUint32()
	vs := &VirtualAudioTrack{
		sfu:            s,
		channelID:      channelID,
		key:            TrackKey{SourceUserID: sourceUserID, StreamKind: StreamKindAudio},
		ssrc:           ssrc,
		forwardedOnce:  make(map[string]bool),
		writeErrLogged: make(map[string]bool),
	}

	s.mu.Lock()
	room := s.rooms[channelID]
	if room == nil {
		room = &sfuRoom{
			id:             channelID,
			peers:          make(map[string]*sfuPeer),
			virtualSources: make(map[string]*VirtualAudioTrack),
		}
		s.rooms[channelID] = room
	} else if room.virtualSources == nil {
		room.virtualSources = make(map[string]*VirtualAudioTrack)
	}
	if _, exists := room.peers[sourceUserID]; exists {
		s.mu.Unlock()
		return nil, fmt.Errorf("sfu: sourceUserID %q is already in use by a WebRTC peer", sourceUserID)
	}
	if prev := room.virtualSources[sourceUserID]; prev != nil && !prev.closed.Load() {
		s.mu.Unlock()
		return nil, fmt.Errorf("%w: %s/%s", ErrVirtualSourceExists, channelID, sourceUserID)
	}
	room.virtualSources[sourceUserID] = vs
	others := make([]*sfuPeer, 0, len(room.peers))
	for _, p := range room.peers {
		if p.userID != sourceUserID && !p.closed.Load() {
			others = append(others, p)
		}
	}
	s.mu.Unlock()

	spec := legacyAudioSpec(sourceUserID)
	for _, other := range others {
		if s.addSenderTrack(other, spec) {
			s.renegotiate(other)
		}
	}
	log.Printf("[sfu] virtual audio source registered src=%s room=%s peers=%d", sourceUserID, channelID, len(others))
	return vs, nil
}

// UnregisterVirtualAudioSource removes a virtual audio source from channelID and detaches its
// forwarded track from all peers in the room. It is idempotent.
func (s *SFU) UnregisterVirtualAudioSource(channelID, sourceUserID string) {
	s.unregisterVirtualAudioSourceIfSame(channelID, sourceUserID, nil)
}

func (s *SFU) unregisterVirtualAudioSourceIfSame(channelID, sourceUserID string, target *VirtualAudioTrack) {
	if channelID == "" || sourceUserID == "" {
		return
	}

	s.mu.Lock()
	room := s.rooms[channelID]
	if room == nil || room.virtualSources == nil {
		s.mu.Unlock()
		return
	}
	vs := room.virtualSources[sourceUserID]
	if vs == nil || (target != nil && vs != target) {
		s.mu.Unlock()
		return
	}
	delete(room.virtualSources, sourceUserID)
	others := make([]*sfuPeer, 0, len(room.peers))
	for _, p := range room.peers {
		if !p.closed.Load() {
			others = append(others, p)
		}
	}
	if len(room.peers) == 0 && len(room.virtualSources) == 0 {
		delete(s.rooms, channelID)
	}
	s.mu.Unlock()

	vs.closed.Store(true)
	vs.speakingUntilMs.Store(0)

	targetKey := vs.key
	for _, other := range others {
		if s.removeSendersWhere(other, func(ps *peerSender) bool {
			return ps.key == targetKey && ps.pub == nil
		}) {
			s.renegotiate(other)
		}
	}
	log.Printf("[sfu] virtual audio source unregistered src=%s room=%s peers=%d", sourceUserID, channelID, len(others))
}

// VirtualSourceCount returns the number of active virtual audio sources in a voice room.
func (s *SFU) VirtualSourceCount(channelID string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if r := s.rooms[channelID]; r != nil {
		return len(r.virtualSources)
	}
	return 0
}

// HasVirtualSource reports whether sourceUserID is currently registered as a virtual audio source in channelID.
func (s *SFU) HasVirtualSource(channelID, sourceUserID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if r := s.rooms[channelID]; r != nil && r.virtualSources != nil {
		vs := r.virtualSources[sourceUserID]
		return vs != nil && !vs.closed.Load()
	}
	return false
}

func randomNonZeroUint32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err == nil {
		if v := binary.BigEndian.Uint32(b[:]); v != 0 {
			return v
		}
	}
	return 0x52484d53 // fallback non-zero constant ("RHMS")
}
